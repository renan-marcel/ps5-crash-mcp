# Changelog

## v0.2.0 — Deprecate Standalone `ps5-crashd.elf` & Verify `ps5-log-mcp v0.2.0` Compatibility

### Changed
- **Deprecated `ps5-crashd.elf` (standalone PS5 daemon on `:9098`):** All 5 `ps5_crash_*` tools are now served by `ps5-logd.elf` v0.2.0 (`:9100`), the single `/dev/klog` owner on PS5.
- **Safe coexistence guard:** If `ps5-crashd.elf` is launched while `ps5-logd` is active on `:9100` or `/dev/klog` returns `EBUSY`, it displays a TV toast and exits cleanly without holding `/dev/klog`.
- **Hardening:** Excluded `pin.txt` from legacy `crash_shim.c` directory listing/reading.
- **Symbolizer compatibility test:** Verified `ps5-crash-symbolizer` (`ps5_crash_parse_text` / `ps5_crash_symbolize`) directly against `ps5-log-mcp v0.2.0` `ps5_crash_read_report` output.

## v0.1.0
- Initial release (`ps5-crashd.elf` + `ps5-crash-symbolizer`).
