# 移植追踪 Checklist — proteinpig/ps5-blu-point `14.00-native-gpu`

Updated: 2027-01-01 · HEAD `v0.7.0`

Legend: ✅ done · ⬜ todo · ⚠️ partial · ❌ n/a

## 0. 基线与仓库

- ✅ Fork base: christiangildev/ps5-blu-point `main` @ `725a71b` — 14.00 native-GPU chain + R11ck
- ✅ `main` = Gl0ttis upstream `b80354b`（不动）
- ✅ 工作分支 `14.00-native-gpu`（GitHub 默认分支）
- ✅ tag `v0.1.0` (`9e2abf2`) — fork 基线（我们自加特性）
- ✅ tag `v0.2.0` (`ee64cd9`) — Gl0ttis 通用特性组
- ✅ License: `LICENSE` (GPL-3.0), `THIRD_PARTY_NOTICES.md`,
  `licenses/` (elfldr, pldmgr + source archive, openwrt-ps5blu)
- ✅ Docker: `Dockerfile`, `docker-compose.yml`, `entrypoint.sh`,
  `.env.example`, `payloads/pldmgr.elf` (v0.6.7, bind mount)
- ✅ README: fork notes + Docker + Gl0ttis features

## 1. 我们自加的特性（v0.1.0）

- ✅ `MOTO_POST_ELF` — verifyOk 后发 ELF 到 9021（IPv4，流式 stdout）
- ✅ R11ck gating — `if hen_ok or post_elf_ok:`
- ✅ `--ra-dst` — 单播 RA 到 PS5 link-local
- ✅ `--ra-profile` — low→full（openwrt 移植）
- ✅ `send_ra_cleanup()` / `MOTO_CLEANUP_RA` — 撤回 RA（openwrt 移植）
- ✅ `MOTO_SKIP_JAILBROKEN` — single+forever 都检测 9021 已越狱
- ✅ forever `sock.close()` 修复 — fd -1 崩溃
- ✅ `reset_ra_profile()` — 每次 attempt 重置 auto 计时

## 2. Gl0ttis 通用特性（v0.2.0，已 cherry-pick）

- ✅ `--send` / `MOTO_SEND` → `gpu_native.send_payloads()`
- ✅ forever `_active_stage` 串行化（重传 Solicit 不重入）
- ✅ RA priority High（0xC8, prf=1）
- ✅ DHCPv6 `SO_BINDTODEVICE`
- ⬜ UTF-8 stdout wrapper（483660e）— 可选，未做

（Gl0ttis 的 Relapse 链重构 60181d0 / de7031f / 716beaf / 5e6da13 / a51dc1d /
d17b3d1 等 —— **不移植**，只与 ≤13.60 Relapse 相关。）

## 3. openwrt 特性

- ✅ `--ra-profile`（v0.1.0）
- ✅ `send_ra_cleanup` / `MOTO_CLEANUP_RA`（v0.1.0）
- ✅ `--target-mac` + `--transport raw`（AF_PACKET `RawDhcp6Socket`，v0.3.0）
- ✅ 待机监控 standby（8084/9021 端口轮询，v0.4.0）
- ✅ 自动发送 ELF 时序 `payload_start_delay` / `payload_min_total`（v0.4.0）
- ✅ 冷启动门禁 `needs_cold_boot`（v0.5.0）
- ✅ DDP 待机检测（UDP 9302, `ddp_gate`，v0.6.0）
- ✅ 预检 / 诊断包（`preflight.py`，v0.7.0）
- ❌ `pause_odhcpd`（Docker 里没有 odhcpd，不适用）

## 4. 会被 openwrt 特性替代的（我们现有的）

| 现有 | 替代者 | 状态 |
|---|---|---|
| `--peer-mac` | `--target-mac` + `--transport raw` | ✅ 已移植（v0.3.0）；`--peer-mac` 保留但可不再用 |
| `MOTO_SKIP_JAILBROKEN` | 待机监控 standby | ✅ 已移植（v0.4.0）；保留为第二道检查 |
| `MOTO_POST_ELF`（简单版） | `--send` + payload 时序 | ✅ 时序 v0.4.0 |
| `--ra-dst` | 无（openwrt 的 RA 是 multicast） | 保留 |
| `MOTO_BOOT_DELAY` | 无（openwrt 无 on-boot 过滤） | 保留 |

## 5. 验证状态

- ✅ 本地 AST / import 验证（poc / exploit / gpu_native）
- ✅ `--help` 参数存在（`--ra-profile`, `--send`, …）
- ⬜ 真机验证（TestServer SSH 不可达；待恢复）
  - ⬜ v0.1.0 RA 特性（ra-profile / cleanup / ra-dst）真机验证
  - ⬜ v0.2.0 Gl0ttis 特性（--send / _active_stage / RA prf / bind-to-device）真机验证

## 6. 剩余移植顺序

1. ~~`--target-mac` + `--transport raw`~~ ✅ v0.3.0
2. ~~待机监控 + 自动发送 ELF 时序~~ ✅ v0.4.0
3. ~~冷启动门禁~~ ✅ v0.5.0
4. ~~DDP 待机检测~~ ✅ v0.6.0
5. ~~预检 / 诊断~~ ✅ v0.7.0
