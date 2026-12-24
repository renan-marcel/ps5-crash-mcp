//! Host-side mock PS5 crash MCP server powered by `ps5-mcp-core` + `ps5-crash-core`
//! for validating compatibility with the official MCP Python SDK `streamable_http_client`.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Instant;

use ps5_crash_core::{
    extract_crash_summary, is_safe_report_id, parse_hex_u64, MCP_INSTRUCTIONS, MCP_TOOLS_JSON,
    VERSION,
};
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::buf::StackBuf;
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_auth_failure,
    send_cors_preflight, send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::json::{json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{handle_mcp_http, send_tool_text, McpServerInfo, McpToolHandler};

const SAMPLE_CRASH: &str = "SIGSEGV in eboot.bin\nrip=0x00000008000412a0 rsp=0x00000007ffbfe100\n#0 0x00000008000412a0\n#1 0x0000000800012340\n";

struct MockCrashHandler;

impl McpToolHandler for MockCrashHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-crashd",
            version: VERSION,
            instructions: MCP_INSTRUCTIONS,
            tools_json: MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        match name {
            "ps5_crash_status" => {
                let resp = format!(
                    r#"{{"ok":true,"name":"ps5-crashd","version":"{VERSION}","fw":"FW13.60","klog_available":true,"report_count":1}}"#
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_list_reports" => {
                let resp = r#"{"ok":true,"returned":1,"reports":[{"report_id":"crash/sample_crash.txt","size_bytes":108,"mtime_sec":1760000000}]}"#;
                send_tool_text(writer, id_raw, resp, false);
            }
            "ps5_crash_read_report" => {
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");
                let mut dec = [0u8; 96];
                let id = unescape_json_str(raw_id, &mut dec);
                if !is_safe_report_id(id) {
                    send_tool_text(writer, id_raw, "Invalid report_id", true);
                    return;
                }
                if id != "crash/sample_crash.txt" {
                    send_tool_text(writer, id_raw, "Report not found", true);
                    return;
                }
                let resp = format!(
                    r#"{{"ok":true,"report_id":"{}","bytes_read":{},"text":"SIGSEGV in eboot.bin\nrip=0x00000008000412a0\n"}}"#,
                    id,
                    SAMPLE_CRASH.len()
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_klog_tail" => {
                let resp = r#"{"ok":true,"bytes_read":64,"text":"[klog] eboot.bin crashed with SIGSEGV at 0x00000008000412a0\n"}"#;
                send_tool_text(writer, id_raw, resp, false);
            }
            "ps5_crash_extract_addresses" => {
                let base_str = json_get_str(arguments_json, "load_base").unwrap_or("0x0");
                let base = parse_hex_u64(base_str).unwrap_or(0);
                let raw_text = json_get_str(arguments_json, "text").unwrap_or("");
                let mut dec = [0u8; 1024];
                let src = if raw_text.is_empty() {
                    SAMPLE_CRASH
                } else {
                    unescape_json_str(raw_text, &mut dec)
                };
                let summary = extract_crash_summary(src);
                let mut out = StackBuf::<1536>::new();
                summary.write_json(base, &mut out);
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

fn main() {
    let pin_str = env::args().nth(1).unwrap_or_else(|| "123456".to_string());
    let mut pin = [0u8; 6];
    pin.copy_from_slice(&pin_str.as_bytes()[..6]);
    let mut auth = AuthGuard::new(pin);
    let mut handler = MockCrashHandler;
    let start = Instant::now();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    println!("READY {port}");
    let _ = std::io::stdout().flush();

    for stream in listener.incoming().flatten() {
        let mut writer = stream.try_clone().unwrap();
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
            if pin_hdr.is_empty() {
                send_pin_required(&mut writer);
                continue;
            }
            match auth.verify(pin_hdr.as_bytes(), start.elapsed().as_millis() as u64) {
                AuthOutcome::Accepted => handle_mcp_http(req.method, &body, &mut handler, &mut writer),
                other => send_auth_failure(&mut writer, other),
            }
        } else {
            send_http_response(&mut writer, "404 Not Found", "application/json", b"{\"ok\":false}", true);
        }
    }
}
