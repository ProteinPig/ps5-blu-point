# PS5 Blu-Point (DHCPv6 Pre-Authentication Remote Code Execution)

Pre-authentication remote code execution chain for the PlayStation 5, exploiting vulnerabilities in the DHCPv6 client within `libSceNet.sprx`. Works from the local network with no user interaction beyond the PS5 initiating a network connection.

https://github.com/user-attachments/assets/3fa6a87e-b61e-4d9c-bab6-b09c4fc2942c

**Patched in PS5 system software 14.42.** The OOB read and stack overflow are both fixed. This release is for educational and archival purposes — if your PS5 is on 14.42 or later, these vulnerabilities no longer exist.

> **Firmware 14.00: full chain to HEN works in this fork** (branch `motosquid-native-gpu-stable`). Relapse is patched on 14.00, so the kernel step is replaced by a native GPU fd-table growth chain (`--native-gpu-growth`: 2048 → 4096 → 8192) plus an on-boot Solicit filter (`MOTO_BOOT_DELAY`), ending in **AniketosHEN 2.1 `HEN_LIVE` (`shellui:true`) without kstuff**. Measured on retail 14.00 (on-boot manual, `MOTO_BOOT_DELAY=12`, `MOTO_LEVELS=2048,4096,8192`): **HEN_LIVE 9/10** in the last 10-run tanda (6× level 2048, 3× rescue at 4096, 1 HEN-FAIL). Runs where no usable free-list tail exists at any growth level stop cleanly (SIN-COLA, no crash) — that heap lottery depends on the boot. See [Firmware 14.00 — full chain to HEN](#firmware-1400--full-chain-to-hen-on-boot).

> **System stability is not guaranteed.** The exploit hijacks a DHCPv6 timer callback inside `libSceNet`'s timer manager thread and corrupts the timer chain and session list via heap unlink. While `repair_net_state` zeroes the corrupted data structures and releases the sceNetSync(3) mutex, the hijacked thread either halts in an infinite sleep or exits via `scePthreadExit`, and the network stack internals remain in a non-standard state. PSN sign-in, "Test Internet Connection", and network-heavy operations after exploitation may behave unexpectedly or crash. A full power cycle restores normal operation.

## proteinpig fork changes

> Branch layout: `main` tracks Gl0ttis/ps5-blu-point upstream. This branch
> (`14.00-native-gpu`) is our working branch: christiangildev/ps5-blu-point
> `main` @ `725a71b` (14.00 native-GPU chain + R11ck) plus the changes below.

Fork of [christiangildev/ps5-blu-point](https://github.com/christiangildev/ps5-blu-point)
`main` @ `725a71b`, focused on the **14.00 native-GPU jailbreak chain** and
transport/trigger robustness.

Docker deployment lives in this same repo (branch `14.00-native-gpu`):
`Dockerfile`, `docker-compose.yml`, `entrypoint.sh`, `.env.example`,
`payloads/` — `cp .env.example .env && docker compose up -d --build`.

### Post-jailbreak ELF injection (jailbreak-only, no HEN)

- `MOTO_POST_ELF=/path/to/elf` — after `verifyOk` + `jxOk` (and post phases),
  send this ELF to the elfldr socksrv (TCP 9021) instead of the HEN
  bootstrapper (`auto_send_hen` is skipped). `MOTO_POST_ELF_WAIT` (default 30)
  is the stdout read timeout; `MOTO_POST_ELF_WAIT_PORT` (default 25) is how
  long to wait for 9021 to accept.
- The R11ck event-loop restart now also runs in jailbreak-only mode
  (`if hen_ok or post_elf_ok`).

### RA / shared-LAN scoping

- `--ra-dst <addr>` — unicast Router Advertisements to one address (default
  `ff02::1`). Set to the PS5 link-local on a shared LAN so only the console
  is woken by the RA.
- `--ra-profile {auto,low,full}` — `low` = M=1 O=1, lifetime 0, no prefix;
  `full` = the original RA with the `2001:0d20::/64` prefix. `auto` (default)
  starts low and switches to full after 20 s without a Solicit.
- `poc.send_ra_cleanup(rounds=3)` + env `MOTO_CLEANUP_RA=1` — after a
  successful jailbreak (after the R11ck restart), withdraw the advertised RA
  (M=0 O=0 lifetime 0, prefix lifetime 0).
- `MOTO_SKIP_JAILBROKEN` (default 1) — before answering a Solicit, check
  whether 9021 is open (already jailbroken) and skip. Now applies in both
  single and `--forever` mode (was `--forever` only).

- `--target-mac <MAC>` + `--transport {auto,udp,raw}` — AF_PACKET raw L2
  DHCPv6 transport (`RawDhcp6Socket`, ported from openwrt-ps5blu). `auto`
  uses raw when `--target-mac` is set. Filters inbound frames by source MAC
  (stronger replacement for the ClientID-based `--peer-mac`), sends/receives
  DHCPv6 over AF_PACKET (no UDP/547 bind) and fragments the 2044-byte
  Advertise itself. Needs NET_RAW. Default (`transport=auto`, no
  `--target-mac`) stays on the legacy UDP/547 path.

(The `--ra-profile` / `--cleanup-ra` / `--target-mac` ideas come from
[ssfly33/openwrt-ps5blu](https://github.com/ssfly33/openwrt-ps5blu).)

### Fixes

- `--forever`: `_run_once` used to `sock.close()` the shared DHCPv6 socket, so
  the next iteration crashed in `select` with fd -1. Now it only closes in
  single-shot mode.
- `poc.reset_ra_profile()` is called at the start of every `_run_once` attempt
  so the auto RA-profile timer resets per attempt (matches the per-attempt
  process spawn of the OpenWrt daemon).

## Vulnerabilities

Three chained bugs in `libSceNet.sprx`:

1. **Out-of-bounds read** in IA_NA option parsing — leaks heap metadata, defeating ASLR in one exchange
2. **Stack buffer overflow** in DNS server address processing — 9 DNS options overflow a 16-entry buffer via MOVBE indexed store, overwriting a pointer passed to `FreeChunk`
3. **Unsafe unlink** in NetPool allocator — no fd/bk validation, giving a write-what-where primitive

## Supported Firmware

All three vulnerabilities confirmed present via static analysis (MOVBE cluster + unlink pattern + IA_NA parsing) in every libSceNet binary from **2.00 through 14.23**. Patched in 14.42.

| Range | Versions | Chain | Hardware-confirmed |
|-------|----------|-------|--------------------|
| **2.00–5.50** | 19 versions | **Full jailbreak** (mov_rdx_rsi fallback, LC R8 JOP) | 4.51, 5.02 |
| **6.00–7.61** | 9 versions | **Full jailbreak** (LC R8 JOP fallback) | 7.20, 7.40, 7.61 |
| **8.00–13.60** | 28 versions | **Full jailbreak** (DHCPv6 → KASLR → relapse → kexec) | 9.40, 11.40, 12.00, 12.70, 13.20, 13.40, 13.60 |
| **14.00** | 1 version | **Full chain to HEN** — DHCPv6 RCE → native GPU fd-table growth (2048/4096/8192) → AniketosHEN 2.1 (`--native-gpu-growth`, no kstuff) | Retail 14.00: **HEN_LIVE** (9/10 on-boot runs; 18/19 when a free-list tail was present). Relapse patched on 14.00 |
| 14.10–14.23 | — | Vulns confirmed, offsets not derived | — |
| 14.40 | — | **Unknown** | Needs vuln test to determine if patched |
| **14.42+** | — | **Patched** | OOB read and stack overflow both fixed |

57 firmware versions in `offsets.py` with userland offsets (2.00–14.00); 56 with relapse kernel offsets (2.00–13.60). All firmwares with SPRX dumps pass automated ROP chain replay with full syscall argument validation, GOT resolution, and NID verification (2.20/2.25/2.26 and 13.40/13.42 lack SPRX dumps — userland assumed identical to adjacent versions).


## Network Setup

The tools act as a rogue DHCPv6 server on your computer. The PS5 must be on the same Layer 2 network (same switch or direct Ethernet cable).

### Quick Setup

1. **Connect your PS5 directly to your computer** via Ethernet, or put both on the same switch/VLAN with no router between them.

2. **On the PS5**, go to Settings > Network > Settings > Set Up Internet Connection. Select your connection and configure it with **Manual** IP settings:
   - IP Address: `10.77.0.2`
   - Subnet Mask: `255.255.255.0`
   - Default Gateway: `10.77.0.1`
   - Primary DNS: `10.77.0.1` (or any value)
   - Leave MTU and Proxy as default

3. **On your computer**, assign a static IP on the same subnet:
   ```bash
   # Linux
   sudo ip addr add 10.77.0.1/24 dev eth0
   sudo ip link set eth0 up

   # Windows (admin PowerShell)
   New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.77.0.1 -PrefixLength 24
   ```

4. **Verify connectivity**:
   ```bash
   ping 10.77.0.2
   ```

When the PS5 performs "Test Internet Connection" (or boots with networking enabled), it sends a DHCPv6 Solicit. The tool responds with crafted Advertise/Reply packets to trigger the vulnerabilities.

## Files

| File | Purpose |
|------|---------|
| `vuln_test.py` | Firmware-independent vulnerability tester — confirms OOB read and DNS overflow, no offsets needed |
| `poc.py` | Proof-of-concept RCE — displays an attacker-controlled notification on the PS5 screen |
| `exploit.py` | Full exploit chain — ASLR bypass, GOT leak, ROP, TCP pivot, KASLR leak, kernel exploit, jailbreak; on 14.00 also the delayed-HIT filter (`MOTO_BOOT_DELAY`) |
| `gpu_native.py` | Native GPU chain for 14.00 (`--native-gpu-growth`): file-table growth (2048/4096/8192), live fd-table swap, ARW, payload call, post-call boot gate and auto-HEN (AniketosHEN 2.1, no kstuff) |
| `offsets.py` | Firmware-specific offsets for libSceNet, libSceLibcInternal, libkernel_sys, and kernel (57 versions) |
| `rop.py` | ROP chain builder with firmware-aware gadget selection (`set_r8`, `set_args`, `pop_rdx` fallbacks) |
| `kaslr_leak.py` | KASLR leak payload (route socket trick) |
| `chains/` | Relapse kernel exploit (AIO multi-wait UAF, sysctl R/W, priv esc, direct elfldr load via JIT ELF parser) |
| `tools/verify.py` | Unified offset verification: NID resolution, byte patterns, chain structure, Unicorn emulation |
| `tools/replay_chain.py` | ROP chain replay in Unicorn with GOT resolution, syscall hooks, and fd tracking |
| `external/` | [elfldr](https://github.com/ps5-payload-dev/elfldr) ELF loader, post-escalation shellcode |

## Usage

All tools require root/admin for raw socket access. On Linux, use `sudo`. On Windows, run from an admin PowerShell and install [Scapy](https://scapy.readthedocs.io/) + [Npcap](https://npcap.com/) for Router Advertisement support.

### Vulnerability Test (any firmware)

Confirms whether the OOB read and DNS stack overflow exist. No offsets needed.

```bash
# Linux
sudo python3 vuln_test.py --iface eth0

# Windows (admin PowerShell)
python vuln_test.py --ifindex 2

# Test OOB leak only (non-destructive)
sudo python3 vuln_test.py --iface eth0 --test oob

# Test DNS overflow only (crashes the PS5 network stack)
sudo python3 vuln_test.py --iface eth0 --test overflow
```

Then trigger **"Test Internet Connection"** on the PS5.

### Proof-of-Concept RCE

Displays an attacker-controlled notification on the PS5 screen.

```bash
# Linux (defaults to 13.20, or specify firmware)
sudo python3 poc.py --iface eth0
sudo python3 poc.py --iface eth0 --firmware 12.70

# Windows (admin PowerShell)
python poc.py --ifindex 2
```

Then trigger **"Test Internet Connection"** on the PS5.

### Full Exploit

Runs the complete chain: ASLR bypass, code execution, KASLR leak, kernel privilege escalation, jailbreak payload delivery.

```bash
# Linux (defaults to 13.20, specify --firmware for others)
sudo python3 exploit.py --iface eth0 --payload relapse

# Specify firmware explicitly
sudo python3 exploit.py --iface eth0 --firmware 9.00

# Dry run (stop after GOT leak, print library bases)
sudo python3 exploit.py --iface eth0 --dry-run

# Forever mode — persistent server, jailbreaks any PS5 that connects
sudo python3 exploit.py --iface eth0 --forever
```

Then trigger **"Test Internet Connection"** on the PS5. The exploit completes in ~3 seconds from first Solicit.

### Forever Mode

`--forever` runs a persistent DHCPv6 server that stays up and jailbreaks any PS5 that sends a Solicit. Each PS5's TCP exploit phase runs in a background thread so the server can handle multiple consoles simultaneously. If a PS5 is already jailbroken (elfldr's port 9021 is open), it's skipped. Press Ctrl+C to stop.

### Firmware 14.00 — full chain to HEN (on boot)

Relapse is patched on 14.00. With `--native-gpu-growth` the exploit uses an alternative chain instead: ARW over the native GPU driver, fd-table growth (2048 → 4096 → 8192) with a live fd-table swap, a single payload call, and auto-HEN (`aniketoshen-1400/bootstrapper.elf`, **no kstuff** by default).

The console has to be caught **on boot**: after a restart it performs its network self-test and sends DHCPv6 Solicit bursts; the exploit ignores the first bursts and answers the first one at least `MOTO_BOOT_DELAY` seconds after the first Solicit, so the system is matured (LNC/IPMI ready) when the HEN is loaded.

```bash
# Linux
sudo MOTO_BOOT_DELAY=12 MOTO_LEVELS=2048,4096,8192 \
  python3 exploit.py --iface eth0 --target-ip 10.77.0.2 --firmware 14.00 \
  --native-gpu-growth --ra-interval 1
```

```powershell
# Windows (admin PowerShell)
$env:MOTO_BOOT_DELAY='12'; $env:MOTO_LEVELS='2048,4096,8192'
python exploit.py --ifindex 2 --target-ip 10.77.0.2 --firmware 14.00 --native-gpu-growth --ra-interval 1
```

Then restart the PS5 and trigger **"Test Internet Connection"** during the boot (or let the boot self-test run). What happens:

1. The first `Solicit` bursts are ignored; the first Solicit ≥ `MOTO_BOOT_DELAY` seconds after the first one is answered (`Solicit contestado`) → OOB leak (ASLR bypass).
2. The fd-table growth ladder in `MOTO_LEVELS` is tried in order (2048 → 4096 → 8192) and the live table is swapped to fresh `/dev/zero` descriptors. A **free-list tail** is needed to hijack an fd table; the first level with a usable tail is used for the ARW injection.
3. If **no level** yields a usable tail (`liveFps=0` / no tail), the exploit stops cleanly (`SIN-COLA`, console stays alive) — power-cycle and retry.
4. With a tail: early probe hit → ARW → payload call (post-call boot gate; if the boot is not mature the HEN is not sent) → bootstrapper sent once to `:9021` → `getAppStatus: LNC_ISOK::0x80940004` → `HEN_LIVE shellui:true`. When the HEN daemon is up but shellui is still false, the exploit sends `shellui-toolbox.elf` (`<artifacts>/shellui-reset/`) automatically.
5. **Post-HEN network repair** (R11ck): the exploit only damages libSceNet's timer list; the compact repair zeroes just `timer_mgr` (not the whole `SceNetAddrconfig6` block), and right after the payload call clears the `liveCred` bit that made the kernel `socketex` gate return ENOSYS for pid 57. After `HEN_LIVE` a ROP stage closes the old Addrconfig6 fds (sockets via `0x44A0`, epoll via `0x44E0`), clears flag `0x65268` and re-runs libSceNet's lazy init `0x20560(edi=-1, rsi=rdx=0, ecx=0x1000, r8d=0x2bc)`, acknowledged with `event-loop restart ack … OK` (`fd>0 x3`, `tid`, `buf`, `flags=0x1`). With this, changing network settings / running **Test Internet Connection** after HEN works (no `NW-102319-6`, no "Espera un momento…"/"connect a LAN cable").

- **Expected**: `HEN_LIVE shellui:true` in ~10–20 s after the hit (up to ~60 s when a toolbox reset is needed). A full power cycle is recommended between runs.
- **Artifacts**: `aniketoshen-1400/bootstrapper.elf` (and `shellui-reset/shellui-toolbox.elf`) under the artifacts directory — `/artifacts` (Linux) or `E:\artifacts` on Windows (drive-relative `/artifacts` paths).
- **Tuning**: `MOTO_BOOT_DELAY` (default 14 s; 12 s measured best for a fast HEN on boot) · `MOTO_LEVELS` (default `2048`; set `2048,4096,8192` for the full ladder) · `MOTO_HEN_EARLY_LNC_RETRY=1` (optional, default off: resend the bootstrapper while LNC is not ready; only helps if `:9021` is still accepting) · `MOTO_NO_KSTUFF=0` (also load kstuff) · `MOTO_SAVEDUMP=1` (save the growth dumps).
- **Tip**: do not stream Remote Play during the boot — an active RP session lowers the chance of finding a free-list tail (1/9 vs 9/10 HEN_LIVE measured).

### Finding Your Interface (Windows)

```powershell
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, LinkSpeed
```

Use the `InterfaceIndex` value with `--ifindex`.

## Requirements

- Python 3.8+
- Linux: root/sudo for raw sockets
- Windows: admin PowerShell, [Scapy](https://scapy.readthedocs.io/) (`pip install scapy`), [Npcap](https://npcap.com/)
- PS5 and host on the same L2 network segment

## How It Works

The full exploit completes in a single DHCPv6 exchange:

1. **Router Advertisement** — PS5 initiates DHCPv6, sends a Solicit
2. **OOB Advertise** — Oversized IA_NA leaks heap pointers, defeating ASLR
3. **Exploit Reply** — PS5 sends a Request (leak extracted), we reply with DNS overflow + fake chunk unlink + timer chain — GOT leak reveals `libSceLibcInternal` and `libkernel` bases
4. **ROP Overwrite** — Buffer overwrite arms a delayed timer with `LC_PIVOT`, stack pivot into ROP chain
5. **TCP Pivot** — ROP opens a TCP listener, accepts a connection, reads the next-stage payload
6. **KASLR Leak** — Route socket trick leaks a kernel return address
7. **Relapse** — AIO multi-wait mode-0 UAF, sysctl OID corruption, kernel read/write, privilege escalation, direct elfldr load via JIT ELF parser (no kexp intermediate)

## Credits

- Relapse kernel exploit (AIO multi-wait mode-0 UAF) by [ntfargo](https://github.com/ntfargo) and [soniciso1](https://github.com/soniciso1)
- [wobkot](https://github.com/ufm42/wobkot) jailbreak tools by [ufm42](https://github.com/ufm42)
- [elfldr](https://github.com/ps5-payload-dev/elfldr) ELF loader by ps5-payload-dev
- [Dr.Yenyen](https://github.com/DrYenyen) for domain knowledge and testing
- [Singh2996](https://github.com/Singh2996) for 7.61 relapse fixes (firmware-aware buffers, proc_aio_info, post_esc patching, gadget lookups)
- [15432](https://github.com/15432) for 4.51 relapse fixes (RSI/RDX ordering, CONN_FD relocation, oid_c/walk_counter corrections, derive_N alternate slot, GOT leak retry)

### Firmware 14.00 native GPU chain

- [MotoSquid/PS5-14.00-BluPoint-Native-GPU](https://github.com/MotoSquid/PS5-14.00-BluPoint-Native-GPU) — 14.00 native GPU/fd-table kernel chain (`--native-gpu-growth`), write-up, evidence and `probe757_payload.elf`. The 14.00 chain in this fork derives from its `patches/blupoint-14.00-native-gpu-v1.patch` (base `87255d2`), plus the on-boot/robustness changes documented above.
- PS5 Kraken / Inkjet / probe757 research (MotoSquid and contributors) — origin of the 14.00 GPU/PTE/fd-table stage; `probe757_payload.elf` is stock elfldr-v0.28.elf from the [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) lineage (GPL-3.0-or-later).
- [AniketosHEN 2.1](https://github.com/Andrew-dll/AniketosHEN_2.0) (`aniketoshen-1400/bootstrapper.elf`) — HEN payload (GPL-3.0); 14.00 port from the Kraken artifacts.
- [kstuff-ng](https://github.com/mja00/kstuff-ng) (`kstuff-ng-14.00-notf-fpkgp2-p3.elf`, optional — only loaded with `MOTO_NO_KSTUFF=0`) — credits EchoStretch, Drakmor, Pharaoh2k, ArkSama, Fuuko, mja00 (GPL-3.0).
- `shellui-toolbox.elf` — optional ShellUI reset/reinject helper from the Kraken artifacts.

Original additions of the 14.00 native GPU chain (MotoSquid release and the changes in this fork) are licensed **GPL-3.0-or-later**; third-party components keep their own licenses. Upstream `ps5-blu-point` has no explicit license file.

## License

See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

- Original additions of the 14.00 native GPU chain (this fork and the
  MotoSquid release it derives from) are **GPL-3.0-or-later**. The
  `--ra-profile` / `send_ra_cleanup` additions are adapted from
  ssfly33/openwrt-ps5blu (GPL-3.0-only), so the combined fork additions are
  effectively **GPL-3.0**.
- Upstream `ps5-blu-point` (Gl0ttis) has no explicit LICENSE file; its README
  says "released for educational and research purposes". We do not relicense
  upstream code.
- Bundled third-party binaries: `probe757_payload.elf` / `external/elfldr-ps5.elf`
  (elfldr, GPL-3.0-or-later), `payloads/pldmgr.elf` (GPL-3.0). License texts
  and the pldmgr source archive are in [`licenses/`](licenses/).

## General fixes pulled in from Gl0ttis upstream

These come from Gl0ttis/ps5-blu-point `main` (post-split) and apply to the
14.00 native-GPU chain too:

- `--send <ELF>` / `MOTO_SEND` — after a successful jailbreak (`verifyOk &&
  jxOk`), send one or more ELF files to the elfldr socksrv (TCP 9021).
  `exploit.py` exposes `--send` (repeatable, comma-joined into `MOTO_SEND`);
  `gpu_native.send_payloads()` waits for 9021 then sends each ELF in order.
  Independent of `MOTO_POST_ELF`.
- forever serialization `_active_stage` — while a TCP worker is in flight, a
  retransmitted Solicit no longer re-enters `_run_once` and clobbers the live
  stage (main loop polls the Event at 0.2s).
- RA priority High (`prf=1`, flags `0xC8`) on the full-profile RA — our RA wins
  over a competing router on a shared LAN.
- DHCPv6 socket `SO_BINDTODEVICE` — the UDP/547 socket is bound to the
  interface, so it stops receiving stray DHCPv6 from other NICs (matches the RA
  raw socket).

### Standby monitor and payload timing (openwrt-ps5blu)

- `MOTO_STANDBY=1` (default) — in `--forever` mode, before each attempt probe
  pldmgr (8084) / elfldr (9021) with a plain TCP connect: if either is open
  the PS5 is already jailbroken → print `[standby]`, sleep `MOTO_STANDBY_POLL`
  (default 5 s) and do **not** send RA/DHCPv6 or re-inject. When the ports
  close again (PS5 reboot) injection resumes. If already jailbroken at
  startup, the initial RA is skipped too. `MOTO_STANDBY=0` restores the old
  behaviour (always `_run_once`; `MOTO_SKIP_JAILBROKEN` remains a second check
  on the Solicit path).
- `MOTO_PAYLOAD_START_DELAY` / `MOTO_PAYLOAD_MIN_TOTAL` (default 0 = off) —
  before sending the post-jailbreak ELF: wait `max(start_delay,
  min_total − elapsed_since_first_solicit)`. Mirrors openwrt's
  `payload_start_delay` (20) / `payload_min_total` (15) so pldmgr's autoload
  is not started while the console is still at the login screen.

### Cold-boot gate (openwrt-ps5blu)

- `MOTO_COLD_BOOT=1` (default) — in `--forever` mode, after a failed attempt
  write `/tmp/blupoint/needs_cold_boot.json` and stop injecting until the PS5
  has been power-cycled (ping offline → online), then clear the marker and
  resume.
  - growth-stage failure (`gpu_native.LAST_GROW_OK` false, i.e. verifyOk/jxOk
    false) → gate immediately (stage `grow`)
  - 2 consecutive early-stage failures (ASLR/GOT leak) → gate (stage `early`)
  - a success resets the failure counter
  - manual clear: `docker exec blupoint rm /tmp/blupoint/needs_cold_boot.json`
  - `MOTO_COLD_BOOT=0` disables the gate

### DDP standby gate (openwrt-ps5blu, optional)

- `MOTO_DDP_GATE=1` (default 0 = off, same as openwrt) — in `--forever` mode,
  when standby monitoring is enabled and 8084/9021 are closed, query the PS5
  device-discovery protocol (DDP, UDP 9302, read-only `SRCH`):
  - `HTTP 620 Server Standby` → console in rest mode → pause injection
  - short non-HTTP reply (e.g. `70 d8 13`) → not-ready screen → pause
  - `HTTP 200 Ok` → awake → proceed
  - no reply → `unknown` → fall back to the legacy port/ping check
  - after leaving rest mode, a 10 s wake-settle window re-checks ports every
    2 s before injecting

### Preflight / diagnostics (openwrt-ps5blu, optional)

`preflight.py` — a no-injection health check. Run it inside the container:

```bash
docker compose exec blupoint python3 preflight.py
docker compose exec blupoint python3 preflight.py --json
docker compose exec blupoint python3 preflight.py --diag /tmp/blupoint-diag.txt
```

Checks: CAP_NET_RAW, interface + IPv6 link-local, ping tool, `MOTO_POST_ELF`
file (exists + ELF magic), target ping, ports 8084/9021, DDP state (when
`MOTO_DDP_GATE=1`), cold-boot marker, `/tmp` writable. Exit code 0 = all OK.

`--diag PATH` writes a sanitized diagnostic bundle (MACs masked) with the
checks, `MOTO_*`/`BLUPOINT_*` env, `ip -6 addr`, neighbour table, `ip link`.

## Docker deployment

Docker files live in this repo (branch `14.00-native-gpu`): `Dockerfile`,
`docker-compose.yml`, `entrypoint.sh`, `.env.example`, `payloads/`.

```bash
cp .env.example .env     # edit BLUPOINT_IFACE, BLUPOINT_TARGET_IP, BLUPOINT_EXTRA_ARGS
docker compose up -d --build
docker compose logs -f
```

- `network_mode: host` is required (ICMPv6 RA + DHCPv6 on the PS5-facing
  Layer-2 segment, UDP 547).
- Defaults: `BLUPOINT_FOREVER=1` (exploit.py `--forever`), `MOTO_BOOT_DELAY=12`,
  `MOTO_LEVELS=2048,4096,8192`, `MOTO_NO_KSTUFF=1`,
  `MOTO_POST_ELF=/payloads/pldmgr.elf` (pldmgr v0.6.7, bind-mounted),
  `MOTO_CLEANUP_RA=1`, `MOTO_SKIP_JAILBROKEN=1`.
- Shared LAN: add `--peer-mac <PS5 MAC> --ra-dst <PS5 link-local>
  --ra-profile auto -v` to `BLUPOINT_EXTRA_ARGS`.
- Update pldmgr: replace `payloads/pldmgr.elf` then `docker compose restart`
  (bind mount, no rebuild). The filename is version-agnostic.
- Per-boot success depends on the boot's free-list-tail heap layout
  (`no usable tail` → clean stop); retry with another PS5 boot.
