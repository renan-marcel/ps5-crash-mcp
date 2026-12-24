# ps5-crash-mcp

**100% Rust PS5 Crash Report, `/dev/klog` Inspector & Host DWARF Symbolizer MCP Server** for the [PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/).

Consists of two Rust components sharing `ps5-crash-core` (`#![no_std]`):

1. **`ps5-crashd.elf` (Native PS5 Payload, Port `9098`)**: `#![no_std]` Rust MCP Streamable HTTP (`2025-03-26`) server powered by [`ps5-mcp-core`](https://github.com/renan-marcel/ps5-mcp-core) + [`PS5_PayloadSDK`](https://github.com/renan-marcel/PS5_PayloadSDK). Scans PS5 crash/log directories (`/data/crash`, `/user/temp`, `/data/ps5-crash-mcp`, `/data/ps5launcher`), tails `/dev/klog` strictly in non-blocking mode, extracts fault signals/registers/hex addresses with ASLR rebasing, and serves an embedded **Web Crash & Klog Viewer** at `http://<PS5_IP>:9098/`.
2. **`ps5-crash-symbolizer` (Host Pure-Rust CLI & MCP Companion, Port `8798`)**: Resolves live PS5 hex crash addresses (`live_addr - load_base`) against local unstripped DWARF `.elf`/`.prx` binaries via `llvm-symbolizer` or `addr2line`, available both as a CLI and as a Streamable HTTP / stdio MCP server.

---

## MCP Tools

### On the PS5 (`ps5-crashd.elf` — `http://IP_DO_PS5:9098/mcp`)

| Tool | Description |
| :--- | :--- |
| `ps5_crash_status` | Firmware, version, monitored directories, report count, and `/dev/klog` availability. |
| `ps5_crash_list_reports` | List recent crash dumps and logs sorted newest-first with optional search filter. |
| `ps5_crash_read_report` | Safely read bounded slices (`offset`, `max_bytes <= 4096`) of a report by `<root>/<filename>` ID. |
| `ps5_crash_klog_tail` | Non-blocking tail of `/dev/klog` with optional case-insensitive line filter (e.g. `panic`, `SIGSEGV`). |
| `ps5_crash_extract_addresses` | Extract fault signal, panic state, registers (`rip`/`rsp`/`rbp`/`fault_addr`), and unique 64-bit addresses + ASLR offsets. |

### On the Host (`ps5-crash-symbolizer` — `http://127.0.0.1:8798/mcp` or CLI)

| Tool | Description |
| :--- | :--- |
| `ps5_crash_symbolize` | Resolve live hex addresses (subtracting `load_base`) against a local DWARF `.elf`/`.prx` via `llvm-symbolizer`/`addr2line`. |
| `ps5_crash_parse_text` | Parse pasted crash text or klog output into signals, registers, and rebased offsets. |

---

## Quick Start

### 1. Deploy `ps5-crashd.elf` on PS5

Upload `ps5-crashd.elf` via `ps5launcher` or send it directly to `elfldr` (`:9021`). On first boot, a 6-digit PIN is generated and saved to `/data/ps5-crash-mcp/pin.txt` (shown in a TV toast unless `--quiet` or `/data/ps5-crash-mcp/quiet` is set).

- **Web Crash Viewer:** `http://IP_DO_PS5:9098/`
- **MCP Streamable HTTP:** `http://IP_DO_PS5:9098/mcp` (`Authorization: Bearer SEU_PIN`)

### 2. Connect MCP Clients directly to PS5 (zero PC install!)

**Claude Code**
```bash
claude mcp add --transport http ps5-crash http://IP_DO_PS5:9098/mcp \
  --header "Authorization: Bearer SEU_PIN"
```

**Codex CLI**
```bash
codex mcp add ps5-crash --url http://IP_DO_PS5:9098/mcp \
  --bearer-token-env-var PS5_CRASH_PIN
```

**Antigravity (`mcp_config.json`)**
```json
{
  "mcpServers": {
    "ps5-crash": {
      "serverUrl": "http://IP_DO_PS5:9098/mcp",
      "headers": {
        "Authorization": "Bearer SEU_PIN"
      }
    }
  }
}
```

### 3. Optional Host DWARF Symbolizer

```bash
# CLI usage:
ps5-crash-symbolizer symbolize --elf ./eboot_debug.elf --base 0x0000000800000000 0x00000008000412a0

# Streamable HTTP MCP server:
ps5-crash-symbolizer mcp --host 127.0.0.1 --port 8798 --token SEU_PIN
```

## Build from Source

```powershell
# Compiles ps5-crashd.elf (FreeBSD/PS5 ELF), runs unit tests, clippy & MCP SDK E2E tests in Docker:
.\build.ps1
```

## License

`GPL-3.0-only` — see [LICENSE.txt](LICENSE.txt).
