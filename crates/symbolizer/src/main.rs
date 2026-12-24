//! `ps5-crash-symbolizer` — Pure-Rust Host DWARF Symbolizer CLI & MCP Companion
//! for `ps5-crash-mcp`.
//!
//! Resolves PS5 live hex crash addresses (subtracting optional ASLR `load_base`)
//! against local unstripped DWARF `.elf`/`.prx` binaries using `llvm-symbolizer`
//! or `addr2line`, and exposes both a CLI and a Streamable HTTP / stdio MCP server.

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use ps5_crash_core::{extract_crash_summary, parse_hex_u64, rebase_address, VERSION};
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_auth_failure,
    send_cors_preflight, send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::mcp::{handle_mcp_http, McpServerInfo, McpToolHandler};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 8798;

const SYM_INSTRUCTIONS: &str = "Host DWARF symbolizer companion for ps5-crash-mcp (Pure Rust). Use ps5_crash_parse_text to extract fault signals, registers, and ASLR-rebased offsets from PS5 crash dumps/klog, and ps5_crash_symbolize to resolve live hex addresses against local unstripped DWARF ELF binaries via llvm-symbolizer or addr2line.";

const SYM_TOOLS_JSON: &str = r#"[
{"name":"ps5_crash_symbolize","description":"Resolves one or more PS5 live hex addresses (subtracting optional ASLR load_base) against a local unstripped DWARF .elf/.prx binary using llvm-symbolizer or addr2line.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["elf_path","addresses"],"properties":{"elf_path":{"type":"string","description":"Path to local unstripped ELF/PRX binary with DWARF debug info."},"addresses":{"type":"array","items":{"type":"string"},"minItems":1,"description":"Hex addresses (e.g. [\"0x00000008000412a0\"])."},"load_base":{"type":"string","default":"0x0","description":"Optional hex ASLR load base to subtract before symbolizing."},"symbolizer_path":{"type":"string","description":"Optional explicit path to llvm-symbolizer or addr2line."}}}},
{"name":"ps5_crash_parse_text","description":"Parses raw PS5 crash report or /dev/klog text, extracting fault signals, panic status, registers (rip/rsp/rbp/fault_addr), unique hex addresses, and ASLR-rebased ELF offsets.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["text"],"properties":{"text":{"type":"string","description":"Raw crash report or klog text."},"load_base":{"type":"string","default":"0x0","description":"Optional hex ASLR load base."}}}}
]"#;

#[derive(Debug, Clone, Serialize)]
struct ResolvedFrame {
    live_address: String,
    offset: String,
    function: String,
    location: String,
    resolved: bool,
}

#[derive(Debug, Deserialize)]
struct SymbolizeArgs {
    elf_path: String,
    addresses: Vec<String>,
    #[serde(default = "default_zero_hex")]
    load_base: String,
    symbolizer_path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ParseTextArgs {
    text: String,
    #[serde(default = "default_zero_hex")]
    load_base: String,
}

fn default_zero_hex() -> String {
    "0x0".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendKind {
    LlvmSymbolizer,
    Addr2Line,
}

fn detect_symbolizer(custom: Option<&str>) -> Option<(String, BackendKind)> {
    if let Some(p) = custom.filter(|s| !s.trim().is_empty()) {
        let lower = p.to_ascii_lowercase();
        let kind = if lower.contains("addr2line") {
            BackendKind::Addr2Line
        } else {
            BackendKind::LlvmSymbolizer
        };
        return Some((p.to_string(), kind));
    }

    let candidates = [
        ("llvm-symbolizer", BackendKind::LlvmSymbolizer),
        ("llvm-symbolizer-19", BackendKind::LlvmSymbolizer),
        ("llvm-symbolizer-18", BackendKind::LlvmSymbolizer),
        ("llvm-addr2line", BackendKind::Addr2Line),
        ("addr2line", BackendKind::Addr2Line),
    ];
    for (bin, kind) in candidates {
        if Command::new(bin).arg("--version").output().is_ok() {
            return Some((bin.to_string(), kind));
        }
    }
    None
}

fn symbolize_addresses(
    elf_path: &str,
    addresses: &[String],
    load_base_str: &str,
    custom_sym: Option<&str>,
) -> Result<(String, Vec<ResolvedFrame>), String> {
    if !Path::new(elf_path).exists() {
        return Err(format!("ELF file not found: {elf_path}"));
    }
    let load_base = parse_hex_u64(load_base_str)
        .ok_or_else(|| format!("Invalid hex load_base: '{load_base_str}'"))?;

    let mut parsed = Vec::with_capacity(addresses.len());
    for raw in addresses {
        let live = parse_hex_u64(raw)
            .ok_or_else(|| format!("Invalid hex address: '{raw}'"))?;
        let off = rebase_address(live, load_base).ok_or_else(|| {
            format!("Address 0x{live:x} is smaller than load_base 0x{load_base:x}")
        })?;
        parsed.push((live, off));
    }

    let Some((tool_bin, kind)) = detect_symbolizer(custom_sym) else {
        return Err(
            "No DWARF symbolizer found in PATH (install llvm-symbolizer or binutils addr2line, or pass symbolizer_path)."
                .to_string(),
        );
    };

    let mut frames = Vec::with_capacity(parsed.len());
    for (live, off) in parsed {
        let off_hex = format!("0x{off:x}");
        let output = match kind {
            BackendKind::LlvmSymbolizer => Command::new(&tool_bin)
                .args(["-f", "-C", "--no-inlines", "-e", elf_path, &off_hex])
                .output(),
            BackendKind::Addr2Line => Command::new(&tool_bin)
                .args(["-f", "-C", "-e", elf_path, &off_hex])
                .output(),
        }
        .map_err(|e| format!("Failed to invoke '{tool_bin}': {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Symbolizer '{tool_bin}' failed: {}", stderr.trim()));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines().filter(|l| !l.trim().is_empty());
        let func = lines.next().unwrap_or("??").trim().to_string();
        let loc = lines.next().unwrap_or("??:0").trim().to_string();
        let resolved = func != "??" || (!loc.starts_with("??") && !loc.is_empty());

        frames.push(ResolvedFrame {
            live_address: format!("0x{live:016x}"),
            offset: off_hex,
            function: func,
            location: loc,
            resolved,
        });
    }

    Ok((tool_bin, frames))
}

struct SymbolizerHandler;

fn send_mcp_text<W: HttpWriter>(writer: &mut W, id_raw: &str, text: &str, is_error: bool) {
    let id_val: Value = serde_json::from_str(id_raw).unwrap_or(Value::Null);
    let body = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": is_error,
        }
    })
    .to_string();
    send_http_response(writer, "200 OK", "application/json", body.as_bytes(), true);
}

impl McpToolHandler for SymbolizerHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-crash-symbolizer",
            version: VERSION,
            instructions: SYM_INSTRUCTIONS,
            tools_json: SYM_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        let arg_src = if arguments_json.trim().is_empty() {
            "{}"
        } else {
            arguments_json
        };

        match name {
            "ps5_crash_symbolize" => {
                let args: SymbolizeArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true),
                };
                match symbolize_addresses(
                    &args.elf_path,
                    &args.addresses,
                    &args.load_base,
                    args.symbolizer_path.as_deref(),
                ) {
                    Ok((tool, frames)) => {
                        let out = json!({
                            "ok": true,
                            "symbolizer": tool,
                            "elf_path": args.elf_path,
                            "load_base": args.load_base,
                            "frames": frames,
                        })
                        .to_string();
                        send_mcp_text(writer, id_raw, &out, false);
                    }
                    Err(e) => send_mcp_text(writer, id_raw, &e, true),
                }
            }
            "ps5_crash_parse_text" => {
                let args: ParseTextArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true),
                };
                let base = parse_hex_u64(&args.load_base).unwrap_or(0);
                let summary = extract_crash_summary(&args.text);
                let addrs: Vec<Value> = summary
                    .addresses()
                    .iter()
                    .map(|&a| {
                        let off = if base > 0 {
                            rebase_address(a, base).map(|o| format!("0x{o:x}"))
                        } else {
                            None
                        };
                        json!({
                            "live": format!("0x{a:016x}"),
                            "offset": off,
                        })
                    })
                    .collect();
                let out = json!({
                    "ok": true,
                    "signal": summary.signal,
                    "has_panic": summary.has_panic,
                    "load_base": format!("0x{base:x}"),
                    "rip": summary.rip.map(|v| format!("0x{v:016x}")),
                    "rsp": summary.rsp.map(|v| format!("0x{v:016x}")),
                    "rbp": summary.rbp.map(|v| format!("0x{v:016x}")),
                    "fault_addr": summary.fault_addr.map(|v| format!("0x{v:016x}")),
                    "address_count": addrs.len(),
                    "addresses": addrs,
                })
                .to_string();
                send_mcp_text(writer, id_raw, &out, false);
            }
            _ => send_mcp_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

struct StdioBridgeWriter {
    buf: Vec<u8>,
}

impl HttpWriter for StdioBridgeWriter {
    fn write_all(&mut self, data: &[u8]) -> bool {
        self.buf.extend_from_slice(data);
        true
    }
}

fn run_stdio(handler: &mut SymbolizerHandler) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut w = StdioBridgeWriter { buf: Vec::new() };
        handle_mcp_http(HttpMethod::Post, trimmed, handler, &mut w);
        if let Some(pos) = w.buf.windows(4).position(|win| win == b"\r\n\r\n") {
            let body = &w.buf[pos + 4..];
            if !body.is_empty() {
                stdout.write_all(body)?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}

fn run_http(host: &str, port: u16, token: Option<String>) {
    let mut handler = SymbolizerHandler;
    let mut auth_pin: Option<AuthGuard> = token.as_deref().and_then(|t| {
        if t.len() == 6 && t.bytes().all(|b| b.is_ascii_digit()) {
            let mut arr = [0u8; 6];
            arr.copy_from_slice(t.as_bytes());
            Some(AuthGuard::new(arr))
        } else {
            None
        }
    });
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {bind_addr}: {e}");
        std::process::exit(1);
    });
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let start = Instant::now();

    println!("READY {actual_port}");
    let _ = io::stdout().flush();

    for stream in listener.incoming().flatten() {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(mut writer) = stream.try_clone() else {
            continue;
        };
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        if reader.read_line(&mut first).unwrap_or(0) == 0 {
            continue;
        }
        let Some(req) = parse_http_request_line(&first) else {
            continue;
        };
        let mut pin_hdr = String::new();
        let mut content_len = 0usize;
        loop {
            let mut h = String::new();
            let n = reader.read_line(&mut h).unwrap_or(0);
            if n == 0 || h == "\r\n" || h == "\n" {
                break;
            }
            if let Some(p) = parse_pin_header(&h) {
                pin_hdr = p.to_string();
            } else if let Some(cl) = parse_content_length_header(&h) {
                content_len = cl;
            }
        }
        let mut body_bytes = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
            continue;
        }
        let body = String::from_utf8_lossy(&body_bytes).to_string();

        if req.method == HttpMethod::Options {
            send_cors_preflight(&mut writer);
        } else if req.path == "/mcp" || req.path == "/mcp/" {
            if req.method == HttpMethod::Get || req.method == HttpMethod::Delete {
                handle_mcp_http(req.method, "", &mut handler, &mut writer);
                continue;
            }
            if let Some(ref mut guard) = auth_pin {
                if pin_hdr.is_empty() {
                    send_pin_required(&mut writer);
                    continue;
                }
                match guard.verify(pin_hdr.as_bytes(), start.elapsed().as_millis() as u64) {
                    AuthOutcome::Accepted => {}
                    other => {
                        send_auth_failure(&mut writer, other);
                        continue;
                    }
                }
            } else if let Some(ref tok) = token {
                if pin_hdr.is_empty() {
                    send_pin_required(&mut writer);
                    continue;
                }
                if pin_hdr != *tok {
                    send_http_response(
                        &mut writer,
                        "401 Unauthorized",
                        "application/json",
                        b"{\"ok\":false,\"error\":\"invalid_token\"}",
                        true,
                    );
                    continue;
                }
            }
            handle_mcp_http(req.method, &body, &mut handler, &mut writer);
        } else {
            send_http_response(
                &mut writer,
                "404 Not Found",
                "application/json",
                b"{\"ok\":false,\"error\":\"not_found\"}",
                true,
            );
        }
    }
}

fn print_usage() {
    println!("ps5-crash-symbolizer {VERSION}");
    println!("Usage:");
    println!("  ps5-crash-symbolizer symbolize --elf <path> [--base 0x...] [--symbolizer <bin>] <addr1> [addr2...]");
    println!("  ps5-crash-symbolizer mcp [--transport http|stdio] [--host 127.0.0.1] [--port 8798] [--token PIN]");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("ps5-crash-symbolizer {VERSION}");
        return;
    }

    match args[0].as_str() {
        "symbolize" => {
            let mut elf = String::new();
            let mut base = "0x0".to_string();
            let mut sym: Option<String> = None;
            let mut addrs = Vec::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--elf" if i + 1 < args.len() => {
                        elf = args[i + 1].clone();
                        i += 2;
                    }
                    "--base" if i + 1 < args.len() => {
                        base = args[i + 1].clone();
                        i += 2;
                    }
                    "--symbolizer" if i + 1 < args.len() => {
                        sym = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        addrs.push(other.to_string());
                        i += 1;
                    }
                }
            }
            if elf.is_empty() || addrs.is_empty() {
                eprintln!("Error: --elf and at least one hex address are required.");
                std::process::exit(2);
            }
            match symbolize_addresses(&elf, &addrs, &base, sym.as_deref()) {
                Ok((tool, frames)) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "symbolizer": tool,
                            "elf_path": elf,
                            "load_base": base,
                            "frames": frames,
                        }))
                        .unwrap()
                    );
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "mcp" => {
            let mut transport =
                env::var("PS5_CRASH_SYM_TRANSPORT").unwrap_or_else(|_| "http".to_string());
            let mut host =
                env::var("PS5_CRASH_SYM_HOST").unwrap_or_else(|_| DEFAULT_HOST.to_string());
            let mut port: u16 = env::var("PS5_CRASH_SYM_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_PORT);
            let mut token = env::var("PS5_CRASH_SYM_TOKEN")
                .ok()
                .filter(|s| !s.is_empty());

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--transport" if i + 1 < args.len() => {
                        transport = args[i + 1].clone();
                        i += 2;
                    }
                    "--host" if i + 1 < args.len() => {
                        host = args[i + 1].clone();
                        i += 2;
                    }
                    "--port" if i + 1 < args.len() => {
                        if let Ok(p) = args[i + 1].parse() {
                            port = p;
                        }
                        i += 2;
                    }
                    "--token" if i + 1 < args.len() => {
                        token = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }

            if transport == "stdio" {
                let mut h = SymbolizerHandler;
                if let Err(e) = run_stdio(&mut h) {
                    eprintln!("stdio error: {e}");
                    std::process::exit(1);
                }
            } else {
                run_http(&host, port, token);
            }
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_custom_symbolizer_kind() {
        let (_, k1) = detect_symbolizer(Some("/usr/bin/llvm-symbolizer-19")).unwrap();
        assert_eq!(k1, BackendKind::LlvmSymbolizer);
        let (_, k2) = detect_symbolizer(Some("x86_64-addr2line")).unwrap();
        assert_eq!(k2, BackendKind::Addr2Line);
    }

    #[test]
    fn rejects_missing_elf_cleanly() {
        let err = symbolize_addresses(
            "nonexistent_debug_binary.elf",
            &["0x8000412a0".to_string()],
            "0x800000000",
            None,
        )
        .unwrap_err();
        assert!(err.contains("ELF file not found"));
    }
}
