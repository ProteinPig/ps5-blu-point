# payloads/ — post-jailbreak ELF injection

Container sees this directory at `/payloads` (mounted read-only by compose:
`${BLUPOINT_PAYLOAD_DIR:-./payloads}:/payloads:ro`). `MOTO_POST_ELF` points to
the in-container ELF sent to the elfldr socksrv (TCP 9021) after verifyOk.

## pldmgr.elf — PS5 Payload Manager v0.6.7 (current)

- Project: <https://github.com/itsPLK/ps5-payload-manager>
- Release: <https://github.com/itsPLK/ps5-payload-manager/releases/tag/v0.6.7>
- Asset: <https://github.com/itsPLK/ps5-payload-manager/releases/download/v0.6.7/pldmgr_v0.6.7.elf>
- Size: 2,845,144 bytes
- SHA-256: `08a7d721f2f266f292cbb13d64d6b1e21f671b75e8d7c87b2cb098e9ccb844fb`
- Web dashboard on PS5: `http://<PS5-IP>:8084`
- `.env`: `MOTO_POST_ELF=/payloads/pldmgr.elf`

The filename is version-agnostic on purpose: to update, overwrite
`payloads/pldmgr.elf` and `docker compose restart` (bind mount — no rebuild).

To inject a different ELF: drop the file in `./payloads/` and set
`MOTO_POST_ELF` to its `/payloads/<name>` path (`MOTO_POST_ELF_WAIT` sets the
read timeout for its stdout).
