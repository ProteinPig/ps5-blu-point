# Third-party notices and credits

This repository (`ProteinPig/ps5-blu-point`, branch `14.00-native-gpu`, tag
`v2.0.0`) is a fork of
[christiangildev/ps5-blu-point](https://github.com/christiangildev/ps5-blu-point)
`main` @ `725a71b` (14.00 native-GPU chain + R11ck), which itself is a fork of
[Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point). The 14.00
native-GPU chain originates from
[MotoSquid/PS5-14.00-BluPoint-Native-GPU](https://github.com/MotoSquid/PS5-14.00-BluPoint-Native-GPU).

## Upstream / base

- **Gl0ttis/ps5-blu-point** — https://github.com/Gl0ttis/ps5-blu-point
  - Provides the DHCPv6 pre-auth RCE chain (`libSceNet.sprx`), `exploit.py`,
    `poc.py`, `offsets.py`, `rop.py`, `--forever`, `--send`, forever TCP-stage
    serialization, RA priority, `SO_BINDTODEVICE`.
  - **License:** no `LICENSE` file in the repository; the README says "This
    project is released for educational and research purposes. Use
    responsibly." We do not relicense upstream code; attribution is preserved.
- **christiangildev/ps5-blu-point** — https://github.com/christiangildev/ps5-blu-point
  - Our base (`main` @ `725a71b`): the 14.00 native-GPU merge, on-boot
    (`MOTO_BOOT_DELAY` / `MOTO_LEVELS`), `--oob-preference`, R11ck network
    repair (`_send_eventloop_restart`, timer_mgr/Addrconfig6).
  - **License:** no `LICENSE` file; README: "Original additions of the 14.00
    native GPU chain (this fork and the MotoSquid release it derives from) are
    GPL-3.0-or-later."
- **MotoSquid/PS5-14.00-BluPoint-Native-GPU** — https://github.com/MotoSquid/PS5-14.00-BluPoint-Native-GPU
  - 14.00 native GPU / fd-table growth kernel chain (`--native-gpu-growth`),
    write-up, evidence, `probe757_payload.elf`; our fork derives from its
    `patches/blupoint-14.00-native-gpu-v1.patch` (base `87255d2`).
  - **License:** GPL-3.0-or-later (`LICENSE` + `THIRD_PARTY_NOTICES.md`).
- **PS5 Kraken / Inkjet / probe757 research** — origin of the 14.00
  GPU/PTE/fd-table stage; MIT-licensed where applicable.

## Bundled third-party binaries (shipped in this repo)

- **ps5-payload-dev/elfldr** — https://github.com/ps5-payload-dev/elfldr
  - `probe757_payload.elf` = elfldr-v0.28 (394,568 B); provides the elfldr
    socksrv on TCP 9021 that loads post-jailbreak ELFs.
  - **License:** GPL-3.0-or-later — text in `licenses/elfldr-LICENSE`; source:
    https://github.com/ps5-payload-dev/elfldr and its fork
    https://github.com/Gl0ttis/elfldr.
- **itsPLK/ps5-payload-manager v0.6.7** — https://github.com/itsPLK/ps5-payload-manager
  - `payloads/pldmgr.elf` (2,845,144 B, SHA-256
    `08a7d721f2f266f292cbb13d64d6b1e21f671b75e8d7c87b2cb098e9ccb844fb`);
    web UI on TCP 8084, Autoload of local payloads.
  - **License:** GPL-3.0 — text in `licenses/pldmgr-LICENSE`; corresponding
    source: `licenses/pldmgr-v0.6.7-source.tar.gz` (also
    https://github.com/itsPLK/ps5-payload-manager/releases/tag/v0.6.7).

## Adapted code

- **ssfly33/openwrt-ps5blu** — https://github.com/ssfly33/openwrt-ps5blu
  - The following are adapted from this project's `poc.py` / `daemon.py`:
    `--ra-profile` (low→full RA), `send_ra_cleanup()` / `MOTO_CLEANUP_RA`,
    `--target-mac` + `--transport raw` (AF_PACKET `RawDhcp6Socket`),
    standby monitor (`MOTO_STANDBY`), payload timing (`MOTO_PAYLOAD_*`),
    cold-boot gate (`MOTO_COLD_BOOT`), DDP standby detection
    (`MOTO_DDP_GATE`, UDP 9302), and the `preflight.py` preflight/diagnostics
    idea.
  - **License:** GPL-3.0-only — text in `licenses/openwrt-ps5blu-LICENSE`
    (see also its `NOTICE.md`).

## Not shipped

The `mja00/kstuff-ng` and the AniketosHEN (HEN) payloads are credited
in the upstream README but **are not part of this repo** (jailbreak-only mode
sends pldmgr via `MOTO_POST_ELF`; no `/artifacts` is bundled).

## Our changes (proteinpig)

- `MOTO_POST_ELF` + `send_post_jailbreak_elf()` — jailbreak-only injection
  (verifyOk → send ELF to elfldr socksrv, skip HEN).
- `--ra-dst` — unicast Router Advertisements to the console link-local.
- R11ck gating for jailbreak-only mode.
- forever-mode `sock.close()` fd −1 crash fix.
- `reset_ra_profile()` — per-attempt auto-RA-profile timer reset.
- Docker deployment files (`Dockerfile`, `docker-compose.yml`,
  `entrypoint.sh`, `.env.example`, `payloads/`, `preflight.py`).

These additions are **GPL-3.0-or-later**. The parts adapted from
openwrt-ps5blu are **GPL-3.0-only**, so the combined fork additions are
effectively **GPL-3.0**.
