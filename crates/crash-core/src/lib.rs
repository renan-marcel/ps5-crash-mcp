//! Shared `#![no_std]` crash/klog analysis core for `ps5-crash-mcp`.
//!
//! Used by both `ps5-crashd.elf` (native `#![no_std]` PS5 payload) and
//! `ps5-crash-symbolizer` (host Rust CLI & MCP companion).
#![cfg_attr(not(feature = "std"), no_std)]

use core::fmt::Write;
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 9098;
pub const MAX_EXTRACTED_ADDRS: usize = 32;

pub const MCP_INSTRUCTIONS: &str = "Native PS5 crash report & kernel log (/dev/klog) inspector running directly on the PS5 (Streamable HTTP, Rust + ps5-mcp-core). Use ps5_crash_status to inspect monitored directories, ps5_crash_list_reports to browse crash dumps and logs, ps5_crash_read_report to read report slices, ps5_crash_klog_tail for live kernel/app logs, and ps5_crash_extract_addresses to pull fault signals, registers, and hex addresses ready for host DWARF symbolization (ps5-crash-symbolizer).";

pub const MCP_TOOLS_JSON: &str = r#"[
{"name":"ps5_crash_status","description":"Reports PS5 firmware, ps5-crashd version, monitored crash directories, report count, and /dev/klog availability.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}},
{"name":"ps5_crash_list_reports","description":"Lists recent crash dumps and log files across PS5 directories (/data/crash, /user/temp, /data/ps5-crash-mcp, /data/ps5launcher), sorted newest first.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"limit":{"type":"integer","default":20,"minimum":1,"maximum":32},"search":{"type":"string","default":"","description":"Optional substring filter on report name."}}}},
{"name":"ps5_crash_read_report","description":"Reads a safe slice of a crash report or log file by report_id (returned by ps5_crash_list_reports).","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["report_id"],"properties":{"report_id":{"type":"string","description":"Report identifier in the form <root>/<filename> (e.g. crash/dump.txt)."},"offset":{"type":"integer","default":0,"minimum":0},"max_bytes":{"type":"integer","default":3072,"minimum":64,"maximum":4096}}}},
{"name":"ps5_crash_klog_tail","description":"Reads a non-blocking tail of /dev/klog on the PS5 (never blocks the daemon) and optionally filters lines containing a substring.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"max_bytes":{"type":"integer","default":3072,"minimum":128,"maximum":4096},"filter":{"type":"string","default":"","description":"Optional case-insensitive line filter (e.g. panic, SIGSEGV, radv)."}}}},
{"name":"ps5_crash_extract_addresses","description":"Extracts fault signals, register lines, and unique 64-bit hex addresses (optionally rebased against load_base) from a report_id or inline text.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"report_id":{"type":"string","description":"Optional report_id to read and parse."},"text":{"type":"string","description":"Optional inline crash text / backtrace to parse."},"load_base":{"type":"string","default":"0x0","description":"Optional hex ASLR load base address (e.g. 0x0000000800000000) to compute relative ELF offsets."}}}}
]"#;

/// Extracted fault summary from crash text or klog output (zero heap).
#[derive(Debug, Clone)]
pub struct CrashSummary {
    pub signal: Option<&'static str>,
    pub has_panic: bool,
    pub addrs: [u64; MAX_EXTRACTED_ADDRS],
    pub addr_count: usize,
    pub rip: Option<u64>,
    pub rsp: Option<u64>,
    pub rbp: Option<u64>,
    pub fault_addr: Option<u64>,
}

impl Default for CrashSummary {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashSummary {
    pub const fn new() -> Self {
        Self {
            signal: None,
            has_panic: false,
            addrs: [0; MAX_EXTRACTED_ADDRS],
            addr_count: 0,
            rip: None,
            rsp: None,
            rbp: None,
            fault_addr: None,
        }
    }

    fn push_addr(&mut self, v: u64) {
        for i in 0..self.addr_count {
            if self.addrs[i] == v {
                return;
            }
        }
        if self.addr_count < MAX_EXTRACTED_ADDRS {
            self.addrs[self.addr_count] = v;
            self.addr_count += 1;
        }
    }

    pub fn addresses(&self) -> &[u64] {
        &self.addrs[..self.addr_count]
    }

    pub fn write_json<const N: usize>(&self, load_base: u64, out: &mut StackBuf<N>) {
        let _ = out.write_str("{\"ok\":true,\"signal\":");
        match self.signal {
            Some(sig) => {
                let _ = out.write_str("\"");
                write_json_escaped(out, sig);
                let _ = out.write_str("\"");
            }
            None => {
                let _ = out.write_str("null");
            }
        }
        let _ = write!(out, ",\"has_panic\":{},\"load_base\":\"0x{:x}\"", self.has_panic, load_base);

        write_opt_hex_field(out, "rip", self.rip);
        write_opt_hex_field(out, "rsp", self.rsp);
        write_opt_hex_field(out, "rbp", self.rbp);
        write_opt_hex_field(out, "fault_addr", self.fault_addr);

        let _ = write!(out, ",\"address_count\":{},\"addresses\":[", self.addr_count);
        for (idx, &addr) in self.addresses().iter().enumerate() {
            if idx > 0 {
                let _ = out.write_str(",");
            }
            let _ = write!(out, "{{\"live\":\"0x{:016x}\"", addr);
            if load_base > 0 {
                if let Some(off) = rebase_address(addr, load_base) {
                    let _ = write!(out, ",\"offset\":\"0x{:x}\"", off);
                } else {
                    let _ = out.write_str(",\"offset\":null");
                }
            }
            let _ = out.write_str("}");
        }
        let _ = out.write_str("]}");
    }
}

fn write_opt_hex_field<const N: usize>(out: &mut StackBuf<N>, key: &str, val: Option<u64>) {
    let _ = write!(out, ",\"{}\":", key);
    match val {
        Some(v) => {
            let _ = write!(out, "\"0x{:016x}\"", v);
        }
        None => {
            let _ = out.write_str("null");
        }
    }
}

/// Subtract ASLR `load_base` from a live address safely.
pub const fn rebase_address(live_addr: u64, load_base: u64) -> Option<u64> {
    if live_addr >= load_base {
        Some(live_addr - load_base)
    } else {
        None
    }
}

/// Parse an optional `0x` hex string into `u64`.
pub fn parse_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// Validate a `<root>/<filename>` report identifier strictly against path traversal.
pub fn is_safe_report_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 96 {
        return false;
    }
    let Some((root, file)) = id.split_once('/') else {
        return false;
    };
    if root.is_empty() || file.is_empty() || file.contains('/') || file.contains('\\') {
        return false;
    }
    if file.starts_with('.') || file.contains("..") {
        return false;
    }
    let root_ok = matches!(root, "crash" | "temp" | "local" | "launcher");
    let file_ok = file
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    root_ok && file_ok
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=(hb.len() - nb.len()) {
        let mut matched = true;
        for j in 0..nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

/// Parse crash log / backtrace text into a structured `CrashSummary` with zero heap.
pub fn extract_crash_summary(text: &str) -> CrashSummary {
    let mut s = CrashSummary::new();

    for sig in ["SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE", "SIGTRAP"] {
        if text.contains(sig) {
            s.signal = Some(sig);
            break;
        }
    }
    if contains_ascii_ci(text, "panic") || contains_ascii_ci(text, "panicked") {
        s.has_panic = true;
    }

    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() && (end - start) < 16 {
                end += 1;
            }
            let digits = end - start;
            if digits >= 6 {
                if let Ok(hex_str) = core::str::from_utf8(&bytes[start..end]) {
                    if let Ok(val) = u64::from_str_radix(hex_str, 16) {
                        // Look back up to 16 bytes for a register label.
                        let look_start = i.saturating_sub(16);
                        let ctx = core::str::from_utf8(&bytes[look_start..i]).unwrap_or("");
                        if contains_ascii_ci(ctx, "rip") || contains_ascii_ci(ctx, "pc=") {
                            s.rip.get_or_insert(val);
                        } else if contains_ascii_ci(ctx, "rsp") {
                            s.rsp.get_or_insert(val);
                        } else if contains_ascii_ci(ctx, "rbp") {
                            s.rbp.get_or_insert(val);
                        } else if contains_ascii_ci(ctx, "cr2")
                            || contains_ascii_ci(ctx, "fault")
                            || contains_ascii_ci(ctx, "addr=")
                        {
                            s.fault_addr.get_or_insert(val);
                        }
                        if val >= 0x10000 {
                            s.push_addr(val);
                        }
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }

    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_signal_registers_and_rebased_addresses() {
        let log = "Fatal signal SIGSEGV (11) at fault_addr=0x0000000000000018\n\
                   rip=0x00000008000412a0 rsp=0x00000007ffbfe100 rbp=0x00000007ffbfe140\n\
                   #0 0x00000008000412a0\n\
                   #1 0x0000000800012340\n\
                   thread panicked at src/main.rs:42";
        let sum = extract_crash_summary(log);
        assert_eq!(sum.signal, Some("SIGSEGV"));
        assert!(sum.has_panic);
        assert_eq!(sum.rip, Some(0x8000412a0));
        assert_eq!(sum.rsp, Some(0x7ffbfe100));
        assert_eq!(sum.rbp, Some(0x7ffbfe140));
        assert_eq!(sum.fault_addr, Some(0x18));
        assert!(sum.addresses().contains(&0x8000412a0));
        assert!(sum.addresses().contains(&0x800012340));

        let mut buf = StackBuf::<1024>::new();
        sum.write_json(0x800000000, &mut buf);
        assert!(buf.as_str().contains("\"offset\":\"0x412a0\""));
        assert!(buf.as_str().contains("\"offset\":\"0x12340\""));
    }

    #[test]
    fn validates_report_ids_safely() {
        assert!(is_safe_report_id("crash/dump_001.txt"));
        assert!(is_safe_report_id("launcher/events.log"));
        assert!(!is_safe_report_id("crash/../etc/passwd"));
        assert!(!is_safe_report_id("../secret.txt"));
        assert!(!is_safe_report_id("unknown/file.txt"));
        assert!(!is_safe_report_id("crash/.hidden"));
        assert!(!is_safe_report_id("no_slash.txt"));
    }

    #[test]
    fn tools_catalog_has_five_valid_tools() {
        for name in [
            "ps5_crash_status",
            "ps5_crash_list_reports",
            "ps5_crash_read_report",
            "ps5_crash_klog_tail",
            "ps5_crash_extract_addresses",
        ] {
            assert!(MCP_TOOLS_JSON.contains(name), "missing tool {name}");
        }
    }
}
