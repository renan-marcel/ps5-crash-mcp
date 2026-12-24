# Migration Guide: `ps5-crashd.elf` (:9098) → `ps5-logd.elf` v0.2.0 (:9100)

## Why `ps5-crashd.elf` Is Deprecated

Hardware verification on PS5 FW `13.60` confirmed that `/dev/klog` allows only **one** open reader at a time (`errno = 16 / EBUSY`). Running `ps5-crashd.elf` alongside `ps5-logd.elf` caused `ps5-crashd` to receive `EBUSY` and lose 100% of kernel log crash events.

All 5 `ps5_crash_*` tools have been unified into [**`ps5-log-mcp` v0.2.0**](https://github.com/renan-marcel/ps5-log-mcp) (`ps5-logd.elf` on port `:9100`) with identical tool names and schemas, plus an in-memory 16-slot FIFO `CrashDetector` capturing 32 pre + 32 post context lines around every crash.

## Coexistence Safety in `v0.2.0`

`ps5-crashd.elf` is still shipped in `v0.2.0` for transition compatibility, marked as **deprecated**. If started while `ps5-logd.elf` is active (`:9100` open) or `/dev/klog` returns `EBUSY`, `ps5-crashd.elf` displays an explanatory TV toast and exits cleanly without holding `/dev/klog`.

## Updating Your MCP Clients

Point your agent to `ps5-logd.elf` (`http://IP_DO_PS5:9100/mcp`) and keep `ps5-crash-symbolizer` on your PC for local DWARF symbol resolution (`llvm-symbolizer` / `addr2line`).
