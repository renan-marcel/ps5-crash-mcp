"""Official MCP Python SDK E2E tests for ps5-crash-mcp (PS5 daemon mock + host symbolizer)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_ps5_crashd_mock_mcp_e2e() -> None:
    pin = "314159"
    proc = subprocess.Popen(
        ["cargo", "run", "--quiet", "-p", "ps5-crash-core", "--example", "mock_crash_mcp", "--", pin],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"unexpected startup: {ready}"
        port = int(ready.split()[1])
        url = f"http://127.0.0.1:{port}/mcp"

        async with httpx.AsyncClient() as raw:
            r = await raw.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r.status_code == 401

        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {pin}"}) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w):
                async with ClientSession(r, w) as s:
                    init = await s.initialize()
                    assert init.server_info.name == "ps5-crashd"

                    tools = await s.list_tools()
                    names = {t.name for t in tools.tools}
                    assert names == {
                        "ps5_crash_status",
                        "ps5_crash_list_reports",
                        "ps5_crash_read_report",
                        "ps5_crash_klog_tail",
                        "ps5_crash_extract_addresses",
                    }

                    st = json.loads((await s.call_tool("ps5_crash_status", {})).content[0].text)
                    assert st["ok"] is True
                    assert st["klog_available"] is True

                    lst = json.loads((await s.call_tool("ps5_crash_list_reports", {})).content[0].text)
                    assert lst["returned"] == 1

                    # Traversal rejected cleanly
                    bad = await s.call_tool("ps5_crash_read_report", {"report_id": "crash/../etc/passwd"})
                    assert bad.is_error is True

                    # Valid report read
                    rep = json.loads(
                        (
                            await s.call_tool(
                                "ps5_crash_read_report", {"report_id": "crash/sample_crash.txt"}
                            )
                        ).content[0].text
                    )
                    assert "SIGSEGV" in rep["text"]

                    # Klog tail
                    klog = json.loads((await s.call_tool("ps5_crash_klog_tail", {})).content[0].text)
                    assert "SIGSEGV" in klog["text"]

                    # Extract + ASLR rebase
                    ext = json.loads(
                        (
                            await s.call_tool(
                                "ps5_crash_extract_addresses",
                                {"load_base": "0x0000000800000000"},
                            )
                        ).content[0].text
                    )
                    assert ext["signal"] == "SIGSEGV"
                    offsets = [a["offset"] for a in ext["addresses"]]
                    assert "0x412a0" in offsets
                    assert "0x12340" in offsets
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


@pytest.mark.asyncio
async def test_ps5_crash_symbolizer_mcp_e2e() -> None:
    pin = "271828"
    bin_name = "ps5-crash-symbolizer.exe" if os.name == "nt" else "ps5-crash-symbolizer"
    exe = ROOT / "target" / "debug" / bin_name
    if not exe.exists():
        subprocess.run(["cargo", "build", "--bin", "ps5-crash-symbolizer"], cwd=ROOT, check=True)

    proc = subprocess.Popen(
        [str(exe), "mcp", "--host", "127.0.0.1", "--port", "0", "--token", pin],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"unexpected startup: {ready}"
        port = int(ready.split()[1])
        url = f"http://127.0.0.1:{port}/mcp"

        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {pin}"}) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w):
                async with ClientSession(r, w) as s:
                    init = await s.initialize()
                    assert init.server_info.name == "ps5-crash-symbolizer"

                    tools = await s.list_tools()
                    names = {t.name for t in tools.tools}
                    assert names == {"ps5_crash_symbolize", "ps5_crash_parse_text"}

                    parsed = json.loads(
                        (
                            await s.call_tool(
                                "ps5_crash_parse_text",
                                {
                                    "text": "SIGBUS rip=0x0000000800055100 panic!",
                                    "load_base": "0x0000000800000000",
                                },
                            )
                        ).content[0].text
                    )
                    assert parsed["signal"] == "SIGBUS"
                    assert parsed["has_panic"] is True
                    assert parsed["addresses"][0]["offset"] == "0x55100"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
