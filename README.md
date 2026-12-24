# ps5-crash-mcp

**Host DWARF Symbolizer (`ps5-crash-symbolizer`) & Legacy Crash Payload for the [PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/).**

> **Important (`v0.2.0`):** Because PS5 `/dev/klog` only allows a single open reader (`EBUSY`), all 5 PS5-side crash tools (`ps5_crash_status`, `ps5_crash_list_reports`, `ps5_crash_read_report`, `ps5_crash_klog_tail`, `ps5_crash_extract_addresses`) are now unified inside [**`ps5-log-mcp` v0.2.0**](https://github.com/renan-marcel/ps5-log-mcp) (`ps5-logd.elf` on port `:9100`).
>
> Standalone `ps5-crashd.elf` (`:9098`) is **deprecated** (kept in `v0.2.0` with automatic detection of `:9100`/`EBUSY` so it exits cleanly with a TV toast if accidentally launched alongside `ps5-logd`). See [`docs/MIGRATION.md`](docs/MIGRATION.md).

---

## Components

1. **`ps5-crash-symbolizer` (Active — Host Pure-Rust CLI & MCP Server, Port `8798`):**
   Resolves live PS5 hex crash addresses (`live_addr - load_base`) from `ps5-log-mcp v0.2.0` (`ps5_crash_read_report`) against local unstripped DWARF `.elf`/`.prx` binaries via `llvm-symbolizer` or `addr2line`.
2. **`ps5-crashd.elf` (Deprecated — Legacy PS5 Payload, Port `9098`):**
   Kept for transition only; automatically detects `ps5-logd` (`:9100`) or `/dev/klog` `EBUSY`, notifies via TV toast, and exits cleanly.

## Host Symbolizer MCP Tools (`http://127.0.0.1:8798/mcp` or CLI)

| Tool | Description |
| :--- | :--- |
| `ps5_crash_symbolize` | Resolve live hex addresses (subtracting `load_base`) against a local DWARF `.elf`/`.prx` via `llvm-symbolizer`/`addr2line`. |
| `ps5_crash_parse_text` | Parse `ps5_crash_read_report` output or raw klog text into signals, registers, and ASLR-rebased offsets. |

## Quick Start

```bash
# CLI usage (resolve addresses reported by ps5-logd :9100):
ps5-crash-symbolizer symbolize --elf ./eboot_debug.elf --base 0x0000000800000000 0x00000008000412a0

# Streamable HTTP MCP server (default on :8798/mcp):
ps5-crash-symbolizer mcp --host 127.0.0.1 --port 8798 --token SEU_PIN

# Or stdio mode:
ps5-crash-symbolizer mcp --transport stdio
```

## License

`GPL-3.0-only` — see [LICENSE.txt](LICENSE.txt).
