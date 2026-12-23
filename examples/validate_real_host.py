#!/usr/bin/env python3
"""Real-host validation checklist for the x64dbg debugger path.

Roadmap item 1 (docs/ROADMAP.md), milestone 2: a runnable checklist
that proves every debugger tool against a real x64dbg on the Windows
analysis host, driven through the revlab-mcp MCP tools -- never the
bridge HTTP API directly, so what is validated is exactly what an
agent experiences.

Prerequisites on the analysis host (see bridge_adapter/README.md):

* x64dbg with the x64dbg-automate plugin installed, and
  ``bridge_adapter/adapter.py`` serving the bridge contract
  (default http://127.0.0.1:27042);
* revlab-mcp running with ``RELAB_X64DBG_BRIDGE_URL`` pointing at
  the adapter (default MCP endpoint http://127.0.0.1:8765/mcp);
* a benign test binary that stays alive when run (it is launched,
  breakpointed, stepped, dumped and terminated). A copy of a small
  GUI program that waits for input works well; a short-lived console
  program may exit before the breakpoint-hit check and will be
  reported as such.

Usage (from any machine that can reach the MCP endpoint)::

    RELAB_TOKEN=... python examples/validate_real_host.py \
        --sample 'C:\\revlab\\benign\\notepad-copy.exe' \
        --x64dbg-version 'snapshot 2026-12-01' \
        --check-bad-pid --check-unmapped-breakpoint

The run writes ``validation-<timestamp>.json`` and ``.md`` into
``--out-dir`` (default ``examples/validation-runs/``): every check
with pass/fail/warn/skip, its duration, and a small evidence summary
(metadata only -- memory evidence is a 8-byte hex prefix, never a
dump). Exit code is 0 when no check failed, 1 otherwise, so the
script can gate a deployment. Skips are explicit: e.g. there is no
detach tool yet, so detach is reported as skipped with the reason
instead of being silently omitted, and against ``mock_bridge.py``
the checks a canned bridge cannot honour (breakpoint hit, failure
modes) are skipped and labelled as a mock run -- which also makes
this script usable as a smoke test on a dev machine.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The MCP server caps debug_read_memory at 64 KiB per call; the
# checklist verifies the cap by asking for one byte more.
MEMORY_CAP = 65536
# launch -> breakpoint -> registers round trip: anything slower than
# this is a finding to investigate, not a silent pass (ROADMAP.md).
LATENCY_BUDGET_S = 5.0


@dataclass
class Options:
    sample_path: str
    symbol_breakpoint: str = "kernel32!CreateFileW"
    run_timeout: float = 15.0
    poll_interval: float = 0.25
    check_bad_pid: bool = False
    check_unmapped_breakpoint: bool = False
    check_register_write: bool = False
    x64dbg_version: str = ""
    label: str = ""


@dataclass
class Check:
    name: str
    status: str  # pass | fail | warn | skip
    detail: str = ""
    duration_s: float = 0.0
    evidence: dict = field(default_factory=dict)


def _addr(value) -> int | None:
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def _pick(d: dict, *keys: str) -> dict:
    return {k: d[k] for k in keys if isinstance(d, dict) and k in d}


class Checklist:
    """Runs the checks against an async ``call(name, **kwargs) -> dict``
    MCP-tool callable. Kept transport-free so tests can inject a fake
    tool surface; ``main()`` supplies the real MCP client."""

    def __init__(self, call, options: Options):
        self.call = call
        self.opt = options
        self.checks: list[Check] = []
        self.is_mock = False
        self.bridge_name = ""
        self.server_version = ""

    # -- bookkeeping ---------------------------------------------------
    def record(self, name, status, detail="", duration_s=0.0, evidence=None):
        check = Check(name, status, detail, round(duration_s, 3),
                      evidence or {})
        self.checks.append(check)
        mark = {"pass": "PASS", "fail": "FAIL", "warn": "WARN",
                "skip": "SKIP"}[status]
        print(f"[{mark}] {name}" + (f" -- {detail}" if detail else ""))
        return check

    async def step(self, name, tool, validate, **kwargs):
        """Call one tool, time it, and let ``validate(result)`` return
        (ok, detail, evidence). A tool exception or a structured
        ``ok: False`` the validator does not accept is a failed check,
        never a crash of the checklist itself."""
        start = time.monotonic()
        try:
            result = await self.call(tool, **kwargs)
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            self.record(name, "fail", f"{tool} raised "
                        f"{type(exc).__name__}: {exc}",
                        time.monotonic() - start)
            return None
        duration = time.monotonic() - start
        if not isinstance(result, dict):
            self.record(name, "fail",
                        f"{tool} returned {type(result).__name__}, "
                        "expected an object", duration)
            return None
        try:
            ok, detail, evidence = validate(result)
        except Exception as exc:  # noqa: BLE001 - validator bug = fail
            ok, detail, evidence = False, f"validator error: {exc}", {}
        self.record(name, "pass" if ok else "fail", detail, duration,
                    evidence)
        return result if ok else None

    def skip(self, name, reason):
        self.record(name, "skip", reason)

    # -- the checklist ---------------------------------------------------
    async def run(self) -> dict:
        opt = self.opt
        health = await self.step(
            "lab_health: bridge configured and reachable", "lab_health",
            self._validate_health)
        if health is None:
            return self.report()
        if self.is_mock:
            print("note: bridge identifies as the mock bridge; checks "
                  "that need real execution will be skipped")

        if opt.check_bad_pid:
            await self._check_bad_pid()

        registered = await self.step(
            "register_sample: benign binary registered", "register_sample",
            lambda r: (bool(r.get("sample_id")),
                       f"sample_id={r.get('sample_id')}",
                       _pick(r, "sample_id", "original_name", "size")),
            source_path=opt.sample_path)
        if registered is None:
            return self.report()
        sample_id = registered["sample_id"]

        session = await self.step(
            "session_create", "session_create",
            lambda r: (bool(r.get("session_id")),
                       f"session_id={r.get('session_id')}",
                       _pick(r, "session_id", "status")),
            sample_id=sample_id)
        analysis_session = session["session_id"] if session else ""

        launched = None
        try:
            launched = await self._debug_phase(sample_id, analysis_session)
        finally:
            if launched is not None:
                await self.step(
                    "debug_terminate: debuggee killed", "debug_terminate",
                    lambda r: (r.get("ok") is True,
                               "terminate acknowledged"
                               if r.get("ok") else str(r.get("error")),
                               _pick(r, "ok")))
            self.skip("detach", "no detach tool exists yet; only "
                      "debug_terminate (kill) is exposed -- recorded "
                      "as a known gap, not a pass")
            if analysis_session:
                await self.step(
                    "session_close", "session_close",
                    lambda r: (r.get("ok") is True,
                               f"status={r.get('status')}",
                               _pick(r, "status")),
                    session_id=analysis_session)
        return self.report()

    def _validate_health(self, result):
        self.server_version = str(result.get("version", ""))
        bridge = result.get("bridge") or {}
        health = bridge.get("health") or {}
        self.bridge_name = str(health.get("bridge", ""))
        self.is_mock = self.bridge_name.startswith("mock")
        ok = bool(bridge.get("configured")) and bool(bridge.get("reachable"))
        detail = (f"bridge={self.bridge_name or '?'} "
                  f"url={bridge.get('url')} "
                  f"server_version={self.server_version or '?'}")
        if not ok:
            detail += (" -- set RELAB_X64DBG_BRIDGE_URL on the server "
                       "and start bridge_adapter/adapter.py")
        return ok, detail, {"bridge": _pick(bridge, "configured", "url",
                                            "reachable"),
                            "health": health,
                            "server_version": self.server_version}

    async def _check_bad_pid(self):
        if self.is_mock:
            self.skip("debug_attach to a nonexistent PID",
                      "mock bridge accepts any PID; needs the real host")
            return
        await self.step(
            "debug_attach to a nonexistent PID is a structured error",
            "debug_attach",
            lambda r: (r.get("ok") is False and bool(r.get("error")),
                       str(r.get("error") or r),
                       _pick(r, "ok", "error")),
            pid=0x7FFFFFFF)

    async def _debug_phase(self, sample_id, analysis_session):
        """Launch and exercise the debugger tools. Returns the launch
        result (truthy) when a session is live and must be terminated
        by the caller, else None."""
        opt = self.opt
        round_trip_start = time.monotonic()
        launched = await self.step(
            "debug_launch: starts paused with a main module",
            "debug_launch", self._validate_launch,
            sample_id=sample_id, analysis_session=analysis_session)
        if launched is None:
            for name in ("registers", "disassembly", "memory",
                         "breakpoints", "run/pause/step", "dump"):
                self.skip(f"debug checks ({name})",
                          "launch failed; nothing to exercise")
            return None
        main_module = launched.get("main_module") or {}
        main_base = main_module.get("base", "")

        regs = await self.step(
            "debug_registers: cip present", "debug_registers",
            self._validate_registers)
        cip = ""
        if regs:
            cip = regs.get("cip") or (regs.get("registers") or {}).get(
                "rip", "")

        if opt.check_register_write:
            await self._check_register_write(regs)

        if cip:
            await self.step(
                "debug_disassemble at cip", "debug_disassemble",
                lambda r: (bool(r.get("instructions")),
                           f"{len(r.get('instructions') or [])} "
                           f"instructions from {cip}",
                           {"first": (r.get("instructions") or [{}])[0]}),
                address=cip, count=8)
        else:
            self.skip("debug_disassemble at cip", "no cip from registers")

        if main_base:
            await self.step(
                "debug_read_memory at image base (MZ header)",
                "debug_read_memory", self._validate_memory,
                address=main_base, size=64)
            await self.step(
                "debug_read_memory cap: 64 KiB + 1 refused",
                "debug_read_memory",
                lambda r: (r.get("ok") is False
                           and "capped" in str(r.get("error", "")),
                           str(r.get("error") or r),
                           _pick(r, "ok", "error")),
                address=main_base, size=MEMORY_CAP + 1)
        else:
            self.skip("debug_read_memory", "launch reported no main module")

        await self.step(
            "debug_modules: main module listed", "debug_modules",
            lambda r: (bool(r.get("modules")),
                       f"{len(r.get('modules') or [])} modules",
                       {"modules": [m.get("name") for m in
                                    r.get("modules") or []]}))

        bp = await self.step(
            f"debug_set_breakpoint by symbol ({opt.symbol_breakpoint})",
            "debug_set_breakpoint",
            lambda r: (bool(r.get("address")),
                       f"resolved to {r.get('address')}",
                       _pick(r, "address", "location", "enabled")),
            location=opt.symbol_breakpoint)
        bp_address = bp.get("address") if bp else None

        # Latency of the launch -> breakpoint -> registers round trip.
        await self.call("debug_registers")
        elapsed = time.monotonic() - round_trip_start
        self.record(
            "latency: launch->breakpoint->registers round trip",
            "pass" if elapsed <= LATENCY_BUDGET_S else "warn",
            f"{elapsed:.2f}s (budget {LATENCY_BUDGET_S:.0f}s; slower "
            "than that is investigated, not accepted silently)",
            elapsed, {"round_trip_s": round(elapsed, 3)})

        if opt.check_unmapped_breakpoint:
            await self._check_unmapped()

        await self._run_pause_step(bp_address)

        if bp_address or bp:
            await self.step(
                "debug_delete_breakpoint", "debug_delete_breakpoint",
                lambda r: (r.get("ok") is True,
                           "breakpoint cleared" if r.get("ok")
                           else str(r.get("error")), _pick(r, "ok")),
                location=opt.symbol_breakpoint)
            await self.step(
                "debug_list_breakpoints: cleared breakpoint gone",
                "debug_list_breakpoints",
                lambda r: (all(_addr(b.get("address")) != _addr(bp_address)
                               for b in r.get("breakpoints") or []),
                           f"{len(r.get('breakpoints') or [])} "
                           "breakpoints remain",
                           {"breakpoints": r.get("breakpoints")}))

        if main_base:
            await self.step(
                "dump_memory_region: image head to artifacts/",
                "dump_memory_region",
                lambda r: (bool(r.get("path"))
                           and r.get("written_size", 0) > 0,
                           f"{r.get('written_size')} bytes, "
                           f"sha256={str(r.get('sha256'))[:16]}...",
                           _pick(r, "path", "written_size", "sha256")),
                address=main_base, size=4096)
        return launched

    @staticmethod
    def _validate_launch(result):
        main = result.get("main_module") or {}
        ok = (result.get("ok") is True and bool(result.get("pid"))
              and result.get("state") == "paused" and bool(main.get("base")))
        detail = (f"pid={result.get('pid')} state={result.get('state')} "
                  f"main_module={main.get('name')}@{main.get('base')}")
        if result.get("state") != "paused":
            detail += (" -- expected paused: check x64dbg entry/system "
                       "breakpoint options (bridge_adapter/README.md "
                       "step 3)")
        return ok, detail, {"pid": result.get("pid"),
                            "state": result.get("state"),
                            "main_module": main,
                            "bridge_session": result.get("bridge_session")}

    @staticmethod
    def _validate_registers(result):
        regs = result.get("registers") or {}
        cip = result.get("cip") or regs.get("rip") or regs.get("eip")
        return (bool(regs) and bool(cip),
                f"{len(regs)} registers, cip={cip}",
                {"cip": cip, "register_names": sorted(regs)})

    @staticmethod
    def _validate_memory(result):
        hex_text = result.get("hex") or ""
        ok = (result.get("size") == 64 and len(hex_text) == 128
              and hex_text[:4].lower() == "4d5a")
        return ok, (f"size={result.get('size')} "
                    f"hex_prefix={hex_text[:16]}... (MZ expected)"), \
            {"address": result.get("address"), "size": result.get("size"),
             "hex_prefix": hex_text[:16]}

    async def _check_register_write(self, regs):
        if self.is_mock:
            self.skip("register write via debug_command",
                      "mock bridge does not apply commands; needs the "
                      "real host")
            return
        before = ((regs or {}).get("registers") or {}).get("rax")
        sentinel = "0x1122334455667788"
        await self.call("debug_command", command=f"rax={sentinel}")
        after = await self.call("debug_registers")
        value = ((after.get("registers") or {}).get("rax") or "")
        ok = _addr(value) == int(sentinel, 16)
        self.record("register write via debug_command (rax readback)",
                    "pass" if ok else "fail",
                    f"rax {before} -> {value} (sentinel {sentinel})",
                    evidence={"before": before, "after": value})
        if before:
            await self.call("debug_command", command=f"rax={before}")

    async def _check_unmapped(self):
        if self.is_mock:
            self.skip("breakpoint on an unmapped address",
                      "mock bridge accepts any address; needs the "
                      "real host")
            return
        await self.step(
            "breakpoint on an unmapped address is a structured error",
            "debug_set_breakpoint",
            lambda r: (r.get("ok") is False and bool(r.get("error")),
                       str(r.get("error") or r), _pick(r, "ok", "error")),
            location="0x1")

    async def _run_pause_step(self, bp_address):
        opt = self.opt
        run = await self.step(
            "debug_run", "debug_run",
            lambda r: (r.get("state") in ("running", "paused"),
                       f"state={r.get('state')} cip={r.get('cip')}",
                       _pick(r, "state", "cip")))
        if run is None:
            self.skip("breakpoint hit / pause / step", "debug_run failed")
            return

        if self.is_mock:
            self.skip("breakpoint hit", "mock bridge does not execute "
                      "the debuggee; needs the real host")
        elif bp_address:
            await self._await_breakpoint_hit(bp_address)
        else:
            self.skip("breakpoint hit", "symbol breakpoint was not set")

        await self.step(
            "debug_pause", "debug_pause",
            lambda r: (r.get("state") == "paused",
                       f"state={r.get('state')} cip={r.get('cip')}",
                       _pick(r, "state", "cip")))
        for tool in ("debug_step_into", "debug_step_over"):
            await self.step(
                tool, tool,
                lambda r: (r.get("state") == "paused"
                           and bool(r.get("cip")),
                           f"state={r.get('state')} cip={r.get('cip')}",
                           _pick(r, "state", "cip")))

    async def _await_breakpoint_hit(self, bp_address):
        """Poll registers until cip reaches the breakpoint, the
        debuggee disappears, or the timeout expires. There is no
        wait-for-stop MCP tool yet, so polling is the honest
        mechanism; a timeout or an exited debuggee is a finding."""
        start = time.monotonic()
        deadline = start + self.opt.run_timeout
        last_cip = ""
        while time.monotonic() < deadline:
            try:
                regs = await self.call("debug_registers")
            except Exception as exc:  # noqa: BLE001
                self.record("breakpoint hit", "fail",
                            f"registers raised {type(exc).__name__}: "
                            f"{exc} (debuggee exited?)",
                            time.monotonic() - start)
                return
            if regs.get("ok") is False:
                self.record("breakpoint hit", "fail",
                            f"structured error while running: "
                            f"{regs.get('error')} (debuggee exited?)",
                            time.monotonic() - start,
                            _pick(regs, "ok", "error"))
                return
            last_cip = regs.get("cip") or ""
            if _addr(last_cip) == _addr(bp_address):
                self.record("breakpoint hit", "pass",
                            f"cip reached {bp_address} after "
                            f"{time.monotonic() - start:.2f}s",
                            time.monotonic() - start,
                            {"bp_address": bp_address, "cip": last_cip})
                return
            await asyncio.sleep(self.opt.poll_interval)
        self.record("breakpoint hit", "fail",
                    f"cip never reached {bp_address} within "
                    f"{self.opt.run_timeout:.0f}s (last cip={last_cip}); "
                    "pick a symbol the benign binary actually calls "
                    "via --symbol-breakpoint, or a longer-lived binary",
                    time.monotonic() - start,
                    {"bp_address": bp_address, "last_cip": last_cip})

    # -- report ----------------------------------------------------------
    def report(self) -> dict:
        counts = {s: sum(1 for c in self.checks if c.status == s)
                  for s in ("pass", "fail", "warn", "skip")}
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "label": self.opt.label or ("mock-bridge run" if self.is_mock
                                        else "real-host run"),
            "is_mock": self.is_mock,
            "bridge": self.bridge_name,
            "server_version": self.server_version,
            "x64dbg_version": self.opt.x64dbg_version,
            "sample_path": self.opt.sample_path,
            "symbol_breakpoint": self.opt.symbol_breakpoint,
            "summary": counts,
            "ok": counts["fail"] == 0,
            "checks": [vars(c) for c in self.checks],
            "manual_checks_still_required": [
                "bridge restart mid-session surfaces as a structured "
                "error, not a hang (restart adapter.py while paused, "
                "then call debug_registers)",
                "debuggee exits on its own: subsequent tool calls "
                "return structured errors",
                "32-bit target through the x96dbg.exe launcher "
                "(bridge_adapter/README.md field-test item 10)",
            ],
        }


def render_markdown(report: dict) -> str:
    lines = [
        f"# Debugger validation -- {report['label']}",
        "",
        f"*Generated {report['generated_at']} by "
        "`examples/validate_real_host.py`, driven through the "
        "revlab-mcp MCP tools.*",
        "",
        f"- Bridge: `{report['bridge'] or 'unknown'}`"
        + (" (mock -- NOT a real-host validation)" if report["is_mock"]
           else ""),
        f"- revlab-mcp version: `{report['server_version'] or 'unknown'}`",
        f"- x64dbg version: `{report['x64dbg_version'] or 'not recorded'}`",
        f"- Benign binary: `{report['sample_path']}`",
        f"- Symbol breakpoint: `{report['symbol_breakpoint']}`",
        f"- Result: **{'OK' if report['ok'] else 'FAILURES'}** "
        f"({report['summary']})",
        "",
        "| Check | Status | Duration | Detail |",
        "|---|---|---|---|",
    ]
    for check in report["checks"]:
        detail = check["detail"].replace("|", "\\|")
        lines.append(f"| {check['name']} | {check['status']} | "
                     f"{check['duration_s']:.2f}s | {detail} |")
    lines += ["", "## Still manual", ""]
    lines += [f"- {item}" for item in
              report["manual_checks_still_required"]]
    lines.append("")
    return "\n".join(lines)


async def _run_over_mcp(url: str, token: str, options: Options) -> dict:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with streamablehttp_client(url, headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def call(name, **kwargs):
                res = await session.call_tool(name, kwargs)
                if res.isError:
                    raise RuntimeError(f"{name} errored: {res.content}")
                sc = res.structuredContent
                if isinstance(sc, dict):
                    if set(sc) == {"result"} and isinstance(sc["result"],
                                                             dict):
                        return sc["result"]
                    return sc
                return json.loads(res.content[0].text)

            return await Checklist(call, options).run()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the x64dbg debugger path on the real "
                    "analysis host, through the revlab-mcp MCP tools.")
    parser.add_argument("--url", default=os.environ.get(
        "RELAB_MCP_URL", "http://127.0.0.1:8765/mcp"),
        help="revlab-mcp MCP endpoint (env RELAB_MCP_URL)")
    parser.add_argument("--token", default=os.environ.get("RELAB_TOKEN", ""),
                        help="bearer token (env RELAB_TOKEN)")
    parser.add_argument("--sample", required=True,
                        help="path of a benign, long-lived test binary "
                             "ON THE ANALYSIS HOST")
    parser.add_argument("--symbol-breakpoint",
                        default="kernel32!CreateFileW")
    parser.add_argument("--run-timeout", type=float, default=15.0,
                        help="seconds to wait for the breakpoint hit")
    parser.add_argument("--check-bad-pid", action="store_true",
                        help="also verify attach to a nonexistent PID "
                             "fails as a structured error")
    parser.add_argument("--check-unmapped-breakpoint",
                        action="store_true",
                        help="also verify a breakpoint on an unmapped "
                             "address fails as a structured error")
    parser.add_argument("--check-register-write", action="store_true",
                        help="also verify register write via the "
                             "debug_command escape hatch (rax sentinel "
                             "+ readback + restore)")
    parser.add_argument("--x64dbg-version", default="",
                        help="recorded verbatim in the report")
    parser.add_argument("--label", default="",
                        help="report label (default: real-host run, or "
                             "mock-bridge run when the mock answers)")
    parser.add_argument("--out-dir",
                        default=str(ROOT / "examples" / "validation-runs"))
    args = parser.parse_args(argv)

    # Everything here is loopback/LAN; ambient proxies must not
    # reroute it (same guard as examples/run_demo.py).
    for var in ("http_proxy", "https_proxy", "all_proxy",
                "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        os.environ.pop(var, None)
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"

    options = Options(
        sample_path=args.sample,
        symbol_breakpoint=args.symbol_breakpoint,
        run_timeout=args.run_timeout,
        check_bad_pid=args.check_bad_pid,
        check_unmapped_breakpoint=args.check_unmapped_breakpoint,
        check_register_write=args.check_register_write,
        x64dbg_version=args.x64dbg_version,
        label=args.label)
    report = asyncio.run(_run_over_mcp(args.url, args.token, options))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = out_dir / f"validation-{stamp}.json"
    md_path = out_dir / f"validation-{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n",
                         encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print(f"summary: {report['summary']} -> {md_path}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
