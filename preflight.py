#!/usr/bin/env python3
"""Preflight / diagnostics for the proteinpig Blu-Point fork (Docker).

Simplified port of ssfly33/openwrt-ps5blu's preflight + diagnostics bundle.
Does NOT inject: only reads state and probes the PS5 (ping, TCP ports, DDP).

Run inside the container:

    docker compose exec blupoint python3 preflight.py
    docker compose exec blupoint python3 preflight.py --diag /tmp/blupoint-diag.txt
"""

import argparse
import json
import os
import re
import shutil
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _add(checks, name, ok, detail='', hint=''):
    checks.append({'name': name, 'ok': bool(ok), 'detail': detail,
                   'hint': hint})


def _tcp_open(ip, port, timeout=0.8):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def _mask_macs(text):
    """Mask the last three octets of any MAC address (diagnostics bundle)."""
    def _mask(m):
        parts = m.group(0).replace('-', ':').split(':')
        return ':'.join(parts[:3] + ['xx', 'xx', 'xx'])
    return re.sub(r'(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b', _mask, text)


def _run_capture(cmd, timeout=5):
    try:
        r = __import__('subprocess').run(
            cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or r.stderr or '').strip()
    except Exception as e:
        return f'(failed: {e})'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--diag', metavar='PATH', default=None,
                    help='write a sanitized diagnostic bundle to PATH')
    ap.add_argument('--json', action='store_true',
                    help='print the checks as JSON')
    args = ap.parse_args()

    import poc
    import exploit

    checks = []
    iface = os.environ.get('BLUPOINT_IFACE', 'eth0')
    target = (os.environ.get('BLUPOINT_TARGET_IP') or '').strip()
    if target == 'auto':
        target = ''

    # 1. raw socket permission (CAP_NET_RAW)
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                          socket.IPPROTO_ICMPV6)
        s.close()
        _add(checks, 'raw socket (CAP_NET_RAW)', True, 'available')
    except OSError as e:
        _add(checks, 'raw socket (CAP_NET_RAW)', False, str(e),
             'compose needs cap_add: NET_RAW')

    # 2. interface + IPv6 link-local
    if os.path.exists(f'/sys/class/net/{iface}'):
        _add(checks, f'interface {iface}', True, 'exists')
        try:
            poc.resolve_interface(iface)
            ll = poc.get_interface_ipv6()
            _add(checks, f'interface {iface} IPv6 link-local', bool(ll),
                 ll or 'not found',
                 '' if ll else 'IPv6 must be enabled on the interface')
        except Exception as e:
            _add(checks, f'interface {iface} IPv6 link-local', False, str(e))
    else:
        _add(checks, f'interface {iface}', False, 'not found',
             'BLUPOINT_IFACE must name the PS5-facing host NIC')

    # 3. ping tool
    p = shutil.which('ping')
    _add(checks, 'ping tool', bool(p), p or 'not found',
         '' if p else 'install iputils-ping / busybox ping')

    # 4. post-jailbreak ELF (MOTO_POST_ELF)
    post_elf = (os.environ.get('MOTO_POST_ELF') or '').strip()
    if post_elf:
        ok = os.path.isfile(post_elf)
        detail = post_elf
        if ok:
            try:
                with open(post_elf, 'rb') as f:
                    magic = f.read(4)
                sz = os.path.getsize(post_elf)
                detail = f'{post_elf} ({sz} bytes)'
                if magic != b'\x7fELF':
                    ok = False
                    detail += ' — NOT an ELF'
            except OSError as e:
                ok = False
                detail = f'{post_elf}: {e}'
        _add(checks, 'MOTO_POST_ELF', ok, detail,
             '' if ok else 'check the ./payloads bind mount')
    else:
        _add(checks, 'MOTO_POST_ELF', True, '(empty — HEN path)')

    # 5. target reachability / ports / DDP
    if target:
        alive = poc.ping_alive(target, timeout=1)
        _add(checks, f'target {target} ping', alive,
             'online' if alive else 'no response')
        p8084 = _tcp_open(target, 8084)
        p9021 = _tcp_open(target, 9021)
        _add(checks, f'PS5 ports 8084/9021', True,
             f'pldmgr={"open" if p8084 else "closed"} '
             f'elfldr={"open" if p9021 else "closed"}'
             + (' (already jailbroken; standby pauses injection)'
                if (p8084 or p9021) else ''))
        gate = (os.environ.get('MOTO_DDP_GATE', '0').strip().lower()
                not in ('0', 'false', 'no', 'off'))
        if gate:
            ddp = exploit._probe_ddp_status(target)
            _add(checks, 'DDP status (UDP 9302)',
                 ddp.get('state') in ('awake', 'unknown'),
                 f"{ddp.get('state')} · {ddp.get('detail', '')}")
        else:
            _add(checks, 'DDP standby gate (UDP 9302)', True,
                 'disabled (MOTO_DDP_GATE=0)')
    else:
        _add(checks, 'target IP', False, 'BLUPOINT_TARGET_IP not set',
             'set BLUPOINT_TARGET_IP (or "auto")')

    # 6. cold-boot marker
    marker = exploit._cold_boot_read()
    _add(checks, 'cold-boot marker', marker is None,
         json.dumps(marker) if marker else 'none',
         'reboot the PS5 (offline -> online) to clear' if marker else '')

    # 7. /tmp writable (marker dir)
    try:
        probe = '/tmp/.blupoint-preflight'
        with open(probe, 'w') as f:
            f.write('ok')
        os.unlink(probe)
        _add(checks, '/tmp writable', True, 'ok')
    except OSError as e:
        _add(checks, '/tmp writable', False, str(e))

    all_ok = all(c['ok'] for c in checks)

    if args.json:
        print(json.dumps({'ok': all_ok, 'checks': checks}, indent=2))
    else:
        print('=' * 64)
        print('Blu-Point preflight  (%s)' % time.strftime('%Y-%m-%d %H:%M:%S'))
        print('=' * 64)
        for c in checks:
            mark = 'OK  ' if c['ok'] else 'FAIL'
            print(f'[{mark}] {c["name"]}: {c["detail"]}')
            if c.get('hint'):
                print(f'         hint: {c["hint"]}')
        print('-' * 64)
        print('RESULT: %s' % ('all checks passed' if all_ok
                               else 'some checks failed'))

    if args.diag:
        lines = []
        lines.append('===== time =====')
        lines.append(time.strftime('%Y-%m-%d %H:%M:%S'))
        lines.append('===== checks =====')
        for c in checks:
            lines.append(f"[{'OK' if c['ok'] else 'FAIL'}] {c['name']}: {c['detail']}")
            if c.get('hint'):
                lines.append(f"  hint: {c['hint']}")
        lines.append('===== env (MOTO_/BLUPOINT_) =====')
        for k in sorted(os.environ):
            if k.startswith(('MOTO_', 'BLUPOINT_', 'TZ')):
                lines.append(f'{k}={os.environ[k]}')
        lines.append('===== interface =====')
        lines.append(_run_capture(['ip', '-6', 'addr', 'show', 'dev', iface]))
        lines.append('===== neighbours =====')
        lines.append(_run_capture(['ip', 'neigh', 'show']))
        lines.append('===== ip link =====')
        lines.append(_run_capture(['ip', 'link', 'show', 'dev', iface]))
        text = _mask_macs('\n'.join(lines) + '\n')
        try:
            os.makedirs(os.path.dirname(os.path.abspath(args.diag)) or '.',
                        exist_ok=True)
            with open(args.diag, 'w') as f:
                f.write(text)
            print(f'diagnostics written: {args.diag} ({len(text)} bytes)')
        except OSError as e:
            print(f'cannot write diagnostics: {e}')

    return 0 if all_ok else 1


if __name__ == '__main__':
    sys.exit(main())
