"""Tests for examples/validate_real_host.py (roadmap item 1,
milestone 2): the real-host validation checklist, driven through a
fake MCP tool surface so the checklist logic -- ordering, shape
validation, mock detection, failure handling, reporting -- is pinned
without Windows/x64dbg. The script itself is what runs on the real
host; these tests prove it would notice a broken debugger path.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "validate_real_host", ROOT / "examples" / "validate_real_host.py")
validate = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = validate  # dataclasses resolve via sys.modules
_spec.loader.exec_module(validate)

ENTRY = "0x140001000"
BP_ADDR = "0x7FFD0FAB1000"


class FakeTools:
    """A tool surface shaped like server.py's debugger tools.

    ``bridge`` names the bridge lab_health reports; ``hit`` makes the
    debuggee's cip move onto the breakpoint after debug_run, like a
    real x64dbg would; ``launch_ok=False`` simulates a broken bridge.
    """

    def __init__(self, bridge="revlab-x64dbg-adapter/1.0.0", hit=True,
                 launch_ok=True):
        self.bridge = bridge
        self.hit = hit
        self.launch_ok = launch_ok
        self.calls: list[str] = []
        self.running = False
        self.breakpoints: list[dict] = []

    async def __call__(self, name, **kwargs):
        self.calls.append(name)
        handler = getattr(self, f"tool_{name}", None)
        assert handler is not None, f"unexpected tool {name}"
        return handler(**kwargs)

    def tool_lab_health(self):
        return {"ok": True, "version": "0.1.0",
                "bridge": {"configured": True, "reachable": True,
                           "url": "http://127.0.0.1:27042",
                           "health": {"ok": True, "bridge": self.bridge}}}

    def tool_register_sample(self, source_path):
        return {"ok": True, "sample_id": "a" * 64,
                "original_name": "benign.exe", "size": 12345}

    def tool_session_create(self, sample_id):
        return {"ok": True, "session_id": "sess-1", "status": "open"}

    def tool_session_close(self, session_id):
        return {"ok": True, "status": "closed"}

    def tool_debug_launch(self, sample_id, analysis_session=""):
        if not self.launch_ok:
            return {"ok": False, "configured": True,
                    "error": "bridge unreachable"}
        return {"ok": True, "pid": 4242, "state": "paused",
                "bridge_session": "bridge-1",
                "main_module": {"name": "benign.exe",
                                "base": "0x140000000", "size": 24576}}

    def tool_debug_registers(self):
        cip = BP_ADDR if (self.running and self.hit) else ENTRY
        return {"registers": {"rax": "0x0", "rip": cip}, "cip": cip}

    def tool_debug_disassemble(self, address, count=16):
        return {"instructions": [
            {"address": address, "bytes": "4883ec28",
             "text": "sub rsp, 0x28"}] * count}

    def tool_debug_read_memory(self, address, size):
        if size > validate.MEMORY_CAP:
            return {"ok": False, "configured": True,
                    "error": f"read_memory is capped at "
                             f"{validate.MEMORY_CAP} bytes per call"}
        return {"address": address, "size": size,
                "hex": "4d5a" + "00" * (size - 2)}

    def tool_debug_modules(self):
        return {"modules": [{"name": "benign.exe",
                             "base": "0x140000000", "size": 24576}]}

    def tool_debug_set_breakpoint(self, location):
        if location == "0x1":
            return {"ok": False, "configured": True,
                    "error": "bridge POST /breakpoints -> HTTP 400: "
                             "unmapped"}
        bp = {"address": BP_ADDR, "location": location, "enabled": True}
        self.breakpoints.append(bp)
        return bp

    def tool_debug_delete_breakpoint(self, location):
        self.breakpoints = [b for b in self.breakpoints
                            if b["location"] != location]
        return {"ok": True}

    def tool_debug_list_breakpoints(self):
        return {"breakpoints": list(self.breakpoints)}

    def tool_debug_run(self):
        self.running = True
        return {"state": "running", "cip": ENTRY}

    def tool_debug_pause(self):
        self.running = False
        return {"state": "paused", "cip": ENTRY}

    def tool_debug_step_into(self):
        return {"state": "paused", "cip": "0x140001007"}

    def tool_debug_step_over(self):
        return {"state": "paused", "cip": "0x14000100e"}

    def tool_dump_memory_region(self, address, size):
        return {"ok": True, "path": "artifacts/dumps/x.bin",
                "written_size": size, "sha256": "b" * 64}

    def tool_debug_terminate(self):
        return {"ok": True}

    def tool_debug_attach(self, pid):
        return {"ok": False, "configured": True,
                "error": "bridge POST /session/start -> HTTP 400: "
                         "no such process"}


def run_checklist(tools, **option_kwargs):
    options = validate.Options(sample_path="C:\\benign.exe",
                               run_timeout=0.6, poll_interval=0.05,
                               **option_kwargs)
    return asyncio.run(validate.Checklist(tools, options).run())


def by_name(report):
    return {c["name"]: c for c in report["checks"]}


def test_full_real_host_run_passes_and_orders_tools():
    tools = FakeTools()
    report = run_checklist(tools, check_bad_pid=True,
                           check_unmapped_breakpoint=True,
                           x64dbg_version="snapshot test")
    assert report["ok"], report["checks"]
    assert report["summary"]["fail"] == 0
    assert report["label"] == "real-host run"
    assert report["bridge"] == "revlab-x64dbg-adapter/1.0.0"
    checks = by_name(report)
    assert checks["breakpoint hit"]["status"] == "pass"
    assert checks["debug_read_memory cap: 64 KiB + 1 refused"]["status"] \
        == "pass"
    # Detach is an explicit skip with a reason, never a silent pass.
    assert checks["detach"]["status"] == "skip"
    assert "no detach tool" in checks["detach"]["detail"]
    # The checklist drives MCP tools in a sane order and always
    # terminates the debuggee it launched.
    assert tools.calls.index("debug_launch") \
        < tools.calls.index("debug_set_breakpoint") \
        < tools.calls.index("debug_run") \
        < tools.calls.index("debug_terminate")
    md = validate.render_markdown(report)
    assert "real-host run" in md and "breakpoint hit" in md
    assert "snapshot test" in md


def test_mock_bridge_run_skips_execution_checks_and_labels_itself():
    tools = FakeTools(bridge="mock/1.0", hit=False)
    report = run_checklist(tools, check_bad_pid=True,
                           check_unmapped_breakpoint=True,
                           check_register_write=True)
    assert report["ok"], report["checks"]
    assert report["is_mock"] is True
    assert report["label"] == "mock-bridge run"
    checks = by_name(report)
    assert checks["breakpoint hit"]["status"] == "skip"
    assert "NOT a real-host validation" in validate.render_markdown(report)


def test_breakpoint_never_hit_is_a_failure_not_a_hang():
    tools = FakeTools(hit=False)
    report = run_checklist(tools)
    assert not report["ok"]
    hit = by_name(report)["breakpoint hit"]
    assert hit["status"] == "fail"
    assert "never reached" in hit["detail"]
    # Cleanup still happens after the failed hit check.
    assert "debug_terminate" in tools.calls


def test_launch_failure_skips_debug_checks_without_terminating():
    tools = FakeTools(launch_ok=False)
    report = run_checklist(tools)
    assert not report["ok"]
    checks = by_name(report)
    launch = [c for c in report["checks"]
              if c["name"].startswith("debug_launch")][0]
    assert launch["status"] == "fail"
    assert checks["debug checks (registers)"]["status"] == "skip"
    assert "debug_terminate" not in tools.calls
    assert "session_close" in tools.calls
