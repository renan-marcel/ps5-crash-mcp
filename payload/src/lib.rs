//! `ps5-crashd` — Native `#![no_std]` Rust PS5 Crash Report & `/dev/klog` MCP Server.
//! Built on `renan-marcel/ps5-mcp-core` + `renan-marcel/PS5_PayloadSDK`.
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_int};
use core::fmt::Write;

use ps5_crash_core::{
    extract_crash_summary, is_safe_report_id, parse_hex_u64, DEFAULT_PORT, MCP_INSTRUCTIONS,
    MCP_TOOLS_JSON, VERSION,
};
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::HttpWriter;
use ps5_mcp_core::json::{json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{send_tool_text, McpServerInfo, McpToolHandler};
use ps5_mcp_runtime::{run_daemon, DaemonConfig, Ps5McpApp};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const ROOT_NAMES: [&str; 4] = ["crash", "temp", "local", "launcher"];

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5CrashReport {
    root_idx: u32,
    _pad: u32,
    size_bytes: u64,
    mtime_sec: i64,
    name: [u8; 64],
}

impl Default for Ps5CrashReport {
    fn default() -> Self {
        Self {
            root_idx: 0,
            _pad: 0,
            size_bytes: 0,
            mtime_sec: 0,
            name: [0; 64],
        }
    }
}

extern "C" {
    fn ps5_crash_list_reports(
        search: *const c_char,
        out: *mut Ps5CrashReport,
        max_out: u32,
        total_out: *mut u32,
    ) -> u32;
    fn ps5_crash_read_report_slice(
        root_idx: u32,
        filename: *const c_char,
        offset: u64,
        out_buf: *mut u8,
        max_bytes: u32,
        file_size_out: *mut u64,
    ) -> i32;
    fn ps5_crash_klog_available() -> i32;
    fn ps5_crash_detect_logd_or_busy() -> i32;
    fn ps5_crash_read_klog_tail(out_buf: *mut u8, max_bytes: u32) -> i32;
}

/// Two-pass streaming JSON-escaped `TextContent` response supporting up to 4 KiB+
/// crash dumps and `/dev/klog` slices with zero heap allocation.
fn send_streaming_tool_text<W: HttpWriter>(
    writer: &mut W,
    id_raw: &str,
    raw_text: &str,
    is_error: bool,
) {
    let mut prefix = StackBuf::<160>::new();
    let _ = write!(
        prefix,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"",
        id_raw
    );
    let suffix: &[u8] = if is_error {
        b"\"}],\"isError\":true}}"
    } else {
        b"\"}],\"isError\":false}}"
    };

    let mut escaped_len = 0usize;
    for b in raw_text.bytes() {
        escaped_len += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }

    let total_len = prefix.len() + escaped_len + suffix.len();
    let mut hdr = StackBuf::<512>::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: X-PIN, Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        total_len
    );
    if !writer.write_all(hdr.as_bytes()) || !writer.write_all(prefix.as_bytes()) {
        return;
    }

    let mut chunk = [0u8; 512];
    let mut pos = 0usize;
    for b in raw_text.bytes() {
        if pos + 8 > chunk.len() {
            if !writer.write_all(&chunk[..pos]) {
                return;
            }
            pos = 0;
        }
        match b {
            b'"' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'"';
                pos += 2;
            }
            b'\\' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'\\';
                pos += 2;
            }
            b'\n' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'n';
                pos += 2;
            }
            b'\r' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'r';
                pos += 2;
            }
            b'\t' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b't';
                pos += 2;
            }
            0x00..=0x1F => {
                let mut tmp = StackBuf::<8>::new();
                let _ = write!(tmp, "\\u{:04x}", b);
                let tb = tmp.as_bytes();
                chunk[pos..pos + tb.len()].copy_from_slice(tb);
                pos += tb.len();
            }
            _ => {
                chunk[pos] = b;
                pos += 1;
            }
        }
    }
    if pos > 0 && !writer.write_all(&chunk[..pos]) {
        return;
    }
    let _ = writer.write_all(suffix);
}

fn parse_report_id(id: &str) -> Option<(u32, [u8; 64])> {
    if !is_safe_report_id(id) {
        return None;
    }
    let (root, file) = id.split_once('/')?;
    let root_idx = match root {
        "crash" => 0,
        "temp" => 1,
        "local" => 2,
        "launcher" => 3,
        _ => return None,
    };
    let mut cname = [0u8; 64];
    let flen = file.len().min(63);
    cname[..flen].copy_from_slice(&file.as_bytes()[..flen]);
    cname[flen] = 0;
    Some((root_idx, cname))
}

fn sanitize_utf8_into<const N: usize>(bytes: &[u8], out: &mut StackBuf<N>) {
    for &b in bytes {
        if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b) {
            let ch = [b];
            if let Ok(s) = core::str::from_utf8(&ch) {
                let _ = out.write_str(s);
            }
        } else {
            let _ = out.write_str(".");
        }
    }
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=(hb.len() - nb.len()) {
        let mut ok = true;
        for j in 0..nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

struct CrashApp {
    fw_buf: StackBuf<64>,
}

impl CrashApp {
    const fn new() -> Self {
        Self {
            fw_buf: StackBuf::new(),
        }
    }
}

impl McpToolHandler for CrashApp {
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
                let mut total = 0u32;
                let _ = unsafe {
                    ps5_crash_list_reports(core::ptr::null(), core::ptr::null_mut(), 0, &mut total)
                };
                let klog_ok = unsafe { ps5_crash_klog_available() } != 0;
                let mut out = StackBuf::<512>::new();
                let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-crashd\",\"version\":\"");
                let _ = out.write_str(VERSION);
                let _ = out.write_str("\",\"fw\":\"");
                write_json_escaped(&mut out, self.fw_buf.as_str());
                let _ = write!(
                    out,
                    "\",\"klog_available\":{},\"report_count\":{},\"roots\":[\"/data/crash\",\"/user/temp\",\"/data/ps5-crash-mcp\",\"/data/ps5launcher\"]}}",
                    klog_ok, total
                );
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_list_reports" => {
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(20).clamp(1, 32) as u32;
                let search = json_get_str(arguments_json, "search").unwrap_or("");
                let mut dec = [0u8; 64];
                let unesc = unescape_json_str(search, &mut dec);
                let mut csearch = [0u8; 64];
                let slen = unesc.len().min(63);
                csearch[..slen].copy_from_slice(&unesc.as_bytes()[..slen]);
                csearch[slen] = 0;

                let mut reps = [Ps5CrashReport::default(); 32];
                let mut total = 0u32;
                let count = unsafe {
                    ps5_crash_list_reports(
                        csearch.as_ptr().cast(),
                        reps.as_mut_ptr(),
                        limit,
                        &mut total,
                    )
                } as usize;

                let mut out = StackBuf::<4096>::new();
                let _ = write!(
                    out,
                    "{{\"ok\":true,\"total_reports\":{},\"returned\":{},\"reports\":[",
                    total, count
                );
                for (i, r) in reps.iter().take(count).enumerate() {
                    let root = ROOT_NAMES.get(r.root_idx as usize).copied().unwrap_or("crash");
                    let nlen = r.name.iter().position(|&b| b == 0).unwrap_or(r.name.len());
                    let fname = core::str::from_utf8(&r.name[..nlen]).unwrap_or("");
                    if i > 0 {
                        let _ = out.write_str(",");
                    }
                    let _ = write!(out, "{{\"report_id\":\"{}/", root);
                    write_json_escaped(&mut out, fname);
                    let _ = write!(
                        out,
                        "\",\"size_bytes\":{},\"mtime_sec\":{}}}",
                        r.size_bytes, r.mtime_sec
                    );
                }
                let _ = out.write_str("]}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_read_report" => {
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");
                let mut dec = [0u8; 96];
                let id = unescape_json_str(raw_id, &mut dec);
                let Some((root_idx, cname)) = parse_report_id(id) else {
                    send_tool_text(writer, id_raw, "Invalid report_id (expected <root>/<filename>)", true);
                    return;
                };
                let offset = json_get_i64(arguments_json, "offset").unwrap_or(0).max(0) as u64;
                let max_bytes = json_get_i64(arguments_json, "max_bytes")
                    .unwrap_or(3072)
                    .clamp(64, 4096) as u32;

                let mut raw = [0u8; 4096];
                let mut fsize = 0u64;
                let n = unsafe {
                    ps5_crash_read_report_slice(
                        root_idx,
                        cname.as_ptr().cast(),
                        offset,
                        raw.as_mut_ptr(),
                        max_bytes,
                        &mut fsize,
                    )
                };
                if n < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Failed to read report (errno={})", -n);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }

                let mut clean = StackBuf::<4096>::new();
                sanitize_utf8_into(&raw[..n as usize], &mut clean);

                let mut out = StackBuf::<5120>::new();
                let _ = out.write_str("{\"ok\":true,\"report_id\":\"");
                write_json_escaped(&mut out, id);
                let _ = write!(
                    out,
                    "\",\"offset\":{},\"bytes_read\":{},\"file_size\":{},\"text\":\"",
                    offset, n, fsize
                );
                write_json_escaped(&mut out, clean.as_str());
                let _ = out.write_str("\"}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_klog_tail" => {
                let max_bytes = json_get_i64(arguments_json, "max_bytes")
                    .unwrap_or(3072)
                    .clamp(128, 4096) as u32;
                let raw_filter = json_get_str(arguments_json, "filter").unwrap_or("");
                let mut fdec = [0u8; 64];
                let filter = unescape_json_str(raw_filter, &mut fdec);

                let mut raw = [0u8; 4096];
                let n = unsafe { ps5_crash_read_klog_tail(raw.as_mut_ptr(), max_bytes) };
                if n < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Failed to open/read /dev/klog (errno={})", -n);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }

                let mut clean = StackBuf::<4096>::new();
                sanitize_utf8_into(&raw[..n as usize], &mut clean);

                let mut filtered = StackBuf::<4096>::new();
                if filter.is_empty() {
                    let _ = filtered.write_str(clean.as_str());
                } else {
                    for line in clean.as_str().lines() {
                        if contains_ci(line, filter) {
                            let _ = filtered.write_str(line);
                            let _ = filtered.write_str("\n");
                        }
                    }
                }

                let mut out = StackBuf::<5120>::new();
                let _ = write!(
                    out,
                    "{{\"ok\":true,\"bytes_read\":{},\"filtered_bytes\":{},\"text\":\"",
                    n,
                    filtered.len()
                );
                write_json_escaped(&mut out, filtered.as_str());
                let _ = out.write_str("\"}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_extract_addresses" => {
                let base_str = json_get_str(arguments_json, "load_base").unwrap_or("0x0");
                let load_base = parse_hex_u64(base_str).unwrap_or(0);

                let raw_text = json_get_str(arguments_json, "text").unwrap_or("");
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");

                let mut clean = StackBuf::<4096>::new();
                if !raw_text.is_empty() {
                    let mut tdec = [0u8; 4096];
                    let unesc = unescape_json_str(raw_text, &mut tdec);
                    let _ = clean.write_str(unesc);
                } else if !raw_id.is_empty() {
                    let mut idec = [0u8; 96];
                    let id = unescape_json_str(raw_id, &mut idec);
                    let Some((root_idx, cname)) = parse_report_id(id) else {
                        send_tool_text(writer, id_raw, "Invalid report_id", true);
                        return;
                    };
                    let mut raw = [0u8; 4096];
                    let mut fsize = 0u64;
                    let n = unsafe {
                        ps5_crash_read_report_slice(
                            root_idx,
                            cname.as_ptr().cast(),
                            0,
                            raw.as_mut_ptr(),
                            4096,
                            &mut fsize,
                        )
                    };
                    if n < 0 {
                        send_tool_text(writer, id_raw, "Failed to read report_id", true);
                        return;
                    }
                    sanitize_utf8_into(&raw[..n as usize], &mut clean);
                } else {
                    send_tool_text(writer, id_raw, "Provide either report_id or text", true);
                    return;
                }

                let summary = extract_crash_summary(clean.as_str());
                let mut out = StackBuf::<2048>::new();
                summary.write_json(load_base, &mut out);
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

impl Ps5McpApp for CrashApp {
    fn status_json(&mut self, fw: &str, out: &mut StackBuf<512>) {
        self.fw_buf.clear();
        let _ = self.fw_buf.write_str(fw);
        let mut total = 0u32;
        let _ = unsafe {
            ps5_crash_list_reports(core::ptr::null(), core::ptr::null_mut(), 0, &mut total)
        };
        let klog_ok = unsafe { ps5_crash_klog_available() } != 0;
        let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-crashd\",\"version\":\"");
        let _ = out.write_str(VERSION);
        let _ = out.write_str("\",\"fw\":\"");
        write_json_escaped(out, fw);
        let _ = write!(
            out,
            "\",\"klog_available\":{},\"report_count\":{}}}",
            klog_ok, total
        );
    }

    fn web_ui_html(&self) -> Option<&'static str> {
        Some(WEB_UI_HTML)
    }
}

const CONFIG: DaemonConfig = DaemonConfig {
    app_name: "ps5-crashd",
    version: VERSION,
    comm_prefix: c"ps5-crashd",
    data_dir: c"/data/ps5-crash-mcp",
    pin_path: c"/data/ps5-crash-mcp/pin.txt",
    quiet_path: c"/data/ps5-crash-mcp/quiet",
    default_port: DEFAULT_PORT,
};

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn main(argc: c_int, argv: *const *const c_char, _envp: *const *const c_char) -> c_int {
    // DEPRECATED standalone daemon guard:
    // If ps5-logd (:9100) is active or /dev/klog returns EBUSY, show a toast and exit cleanly
    // without touching /dev/klog.
    let busy = unsafe { ps5_crash_detect_logd_or_busy() };
    if busy != 0 {
        let msg = if busy == 1 {
            "ps5-crashd (deprecated): ps5-logd is active on :9100 with all ps5_crash_* tools. Exiting cleanly."
        } else {
            "ps5-crashd (deprecated): /dev/klog is busy (EBUSY). Use ps5-logd on :9100. Exiting cleanly."
        };
        let _ = ps5_platform::notify(msg);
        return 0;
    }

    let mut app = CrashApp::new();
    run_daemon(argc, argv, &CONFIG, &mut app)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}
