# 移植追踪 Checklist — proteinpig/ps5-blu-point `14.00-native-gpu`

Updated: 2027-01-01 · HEAD `v2.0.0`

Legend: ✅ done · ⬜ todo · ⚠️ partial · ❌ n/a

## 0. 基线与仓库

- ✅ Fork base: christiangildev/ps5-blu-point `main` @ `725a71b` — 14.00 native-GPU chain + R11ck
- ✅ `main` = Gl0ttis upstream `b80354b`（不动）
- ✅ 工作分支 `14.00-native-gpu`（GitHub 默认分支）
- ✅ 版本 tags：`v0.1.0`(基线) `v0.2.0`(Gl0ttis通用) `v0.3.0`(target-mac) `v0.4.0`(standby/时序) `v0.5.0`(冷启动) `v0.6.0`(DDP) `v0.7.0`(preflight) `v0.7.1`(WAIT_PORT) `v2.0.0`(精简)
  - 注：`v1.0.0–v1.2.0` 是上游 christiangildev 的历史 tag（git clone 带来），非我们的版本
- ✅ License: `LICENSE` (GPL-3.0), `THIRD_PARTY_NOTICES.md`, `licenses/` (elfldr, pldmgr + source archive, openwrt-ps5blu)
- ✅ Docker: `Dockerfile`, `docker-compose.yml`, `entrypoint.sh`, `.env.example`, `payloads/pldmgr.elf` (v0.6.7, bind mount)
- ✅ README: fork notes + Docker + Gl0ttis features

## 1. 我们自加的特性（v0.1.0）

- ✅ `MOTO_POST_ELF` — verifyOk 后发 ELF 到 9021（IPv4，流式 stdout）
- ✅ R11ck gating — `if post_elf_ok:`（v2.0.0 后无 HEN，从 `hen_ok or post_elf_ok` 简化）
- ✅ `--ra-dst` — 单播 RA 到 PS5 link-local
- ✅ `--ra-profile` — low→full（openwrt 移植）
- ✅ `send_ra_cleanup()` / `MOTO_CLEANUP_RA` — 撤回 RA（openwrt 移植）
- ✅ forever `sock.close()` 修复 — fd -1 崩溃
- ✅ `reset_ra_profile()` — 每次 attempt 重置 auto 计时

## 2. Gl0ttis 通用特性（v0.2.0，已 cherry-pick）

- ✅ `--send` / `MOTO_SEND` → `gpu_native.send_payloads()`
- ✅ RA priority High（0xC8, prf=1）
- ✅ DHCPv6 `SO_BINDTODEVICE`
- ⬜ UTF-8 stdout wrapper（Windows cp 控制台用，对我们 Docker Linux 无用 — 跳过）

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

## 4. 已清理的（v2.0.0 精简）

删除 ~9981 行死代码，fork 聚焦 14.00 + pldmgr 注入：

| 删除项 | 说明 |
|---|---|
| **HEN 整条路径** | `auto_send_hen`(404) + `wait_shellui` + HEN elif 分支 + `hen_ok` + `postcall_boot_gate` + `boot_phase_info` + `MOTO_NO_KSTUFF` + `MOTO_HEN_EARLY_LNC_RETRY` |
| **实验分支** | `--native-probe*`, `--native-load*`, `--native-exec`, `--native-gpu(-smoke/-uma/-pte)`, `--launch-url/port`, `--ui-grace`, `--dump-browser/out`, `--rop-notify`, `--diag` 参数+分支+20 个 `build_*`/`run_*` 函数 |
| **Relapse 链（≤13.60）** | `chains/`(3232), `kaslr_leak.py`, `_run_tcp_stage`/`_run_tcp_inner`, `--payload`/`--spray-mode`, `external/`(elfldr-ps5, post_esc, post_return_repair, flat.ld), `.gitmodules` |
| **开发工具** | `vuln_test.py`, `tools/`(verify.py, verify_offsets.py) |
| **被替代的** | `--peer-mac`, `poc.peer_matches`, `MOTO_SKIP_JAILBROKEN`, `_check_already_jailbroken`, `_active_stage` 线程串行化 |

## 5. 保留的（仍在用）

- ✅ 14.00 native-GPU 链：`gpu_native.run_growth_full`、`craft_got_leak_direct`、`craft_rop_overwrite`、R11ck `_send_eventloop_restart`
- ✅ 注入：`send_post_jailbreak_elf`(MOTO_POST_ELF)、`send_payloads`(--send/MOTO_SEND)、`_payload_wait_seconds`
- ✅ RA/共享 LAN：`--ra-dst`、`--ra-profile`、`--target-mac`、`--transport`、`MOTO_CLEANUP_RA`
- ✅ 健壮性：standby、冷启动门禁、DDP 检测、forever sock 修复、reset_ra_profile
- ✅ `preflight.py` + Docker 部署文件
- ✅ `offsets.py`、`rop.py`、`probe757_payload.elf`(elfldr)、`payloads/pldmgr.elf`

## 6. 验证状态

- ✅ 本地 AST / import（poc / gpu_native / exploit / preflight）
- ✅ CLI 参数（`exploit.py --help`）精简为活跃集合
- ✅ 无悬空引用（调用/arg 检查干净）
- ⬜ 真机验证（TestServer SSH 不可达；待恢复）
  - ⬜ v0.1–v0.7 全部特性真机验证
  - ⬜ v2.0.0 精简后回归（确认注入链仍通）

## 7. 剩余（未做）

- ⬜ 真机验证（唯一剩余项）
