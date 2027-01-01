# Third-party notices and credits

This repository is a fork of
[christiangildev/ps5-blu-point](https://github.com/christiangildev/ps5-blu-point)
(`main` @ `725a71b`), which itself is a fork of
[Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point). The 14.00
native-GPU chain comes from
[MotoSquid/PS5-14.00-BluPoint-Native-GPU](https://github.com/MotoSquid/PS5-14.00-BluPoint-Native-GPU).

## Upstream exploit

- **Gl0ttis/ps5-blu-point** — https://github.com/Gl0ttis/ps5-blu-point
  - Provides the DHCPv6 pre-auth RCE chain (`libSceNet.sprx`), `exploit.py`,
    `poc.py`, `offsets.py`, `rop.py`, `--forever`, `_check_already_jailbroken`.
  - **License:** no `LICENSE` file in the repository. The README says:
    "This project is released for educational and research purposes. Use
    responsibly." We do not relicense upstream code; attribution is preserved.
  - Bundled `external/elfldr-ps5.elf` is from ps5-payload-dev/elfldr
    (GPL-3.0-or-later).
- **christiangildev/ps5-blu-point** — https://github.com/christiangildev/ps5-blu-point
  - Our base (`main` @ `725a71b`): the 14.00 native-GPU merge, on-boot
    (`MOTO_BOOT_DELAY` / `MOTO_LEVELS`), `--peer-mac`, `--oob-preference`,
    R11ck network repair (`_send_eventloop_restart`, timer_mgr/Addrconfig6).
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
- **ps5-payload-dev/elfldr** — https://github.com/ps5-payload-dev/elfldr
  - `probe757_payload.elf` (elfldr-v0.28) and `external/elfldr-ps5.elf`;
    elfldr socksrv protocol on TCP 9021.
  - **License:** GPL-3.0-or-later — text in `licenses/elfldr-LICENSE`; source:
    the `external/elfldr` submodule and https://github.com/Gl0ttis/elfldr.
- **itsPLK/ps5-payload-manager v0.6.7** — https://github.com/itsPLK/ps5-payload-manager
  - `payloads/pldmgr.elf` (2,845,144 B, SHA-256
    `08a7d721f2f266f292cbb13d64d6b1e21f671b75e8d7c87b2cb098e9ccb844fb`).
  - **License:** GPL-3.0 — text in `licenses/pldmgr-LICENSE`; corresponding
    source: `licenses/pldmgr-v0.6.7-source.tar.gz` (also
    https://github.com/itsPLK/ps5-payload-manager/releases/tag/v0.6.7).
- **ssfly33/openwrt-ps5blu** — https://github.com/ssfly33/openwrt-ps5blu
  - `--ra-profile` (low→full RA) and `send_ra_cleanup()` / `MOTO_CLEANUP_RA`
    are adapted from this project's `poc.py` / `daemon.py`.
  - **License:** GPL-3.0-only — text in `licenses/openwrt-ps5blu-LICENSE`
    (see also its `NOTICE.md`).
- **mja00/kstuff-ng** (GPL-3.0) and **aniketoshen 2.1** (GPL-3.0) — credited
  in the README; **not shipped** in this repository (jailbreak-only mode sends
  pldmgr instead of HEN; kstuff is only loaded by pldmgr from the PS5 disk).

## Looked at, no code used

- **mastersword64/ps5-blu-wob-point** — no license file; README says released
  for educational/research purposes. Not used.
- **BreadJS/elnino** — GPL-3.0. Not used.

## Our changes

Original additions by proteinpig (`--ra-dst`, `MOTO_POST_ELF` jailbreak-only
injection, `MOTO_SKIP_JAILBROKEN`, forever-mode fixes, docker deployment,
`reset_ra_profile`) are **GPL-3.0-or-later**. The parts adapted from
openwrt-ps5blu are **GPL-3.0-only**, so the combined fork additions are
effectively **GPL-3.0**.
