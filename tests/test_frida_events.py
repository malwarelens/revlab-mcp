"""Tests for Frida event persistence + digest (frida_tools.py) and
the bundled script library.

Frida itself is not installed in the test environment, so the
manager-level tests monkeypatch FRIDA_AVAILABLE and inject session
entries directly; the persistence and digest code paths under test
do not touch real Frida objects.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections import deque
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import frida_tools  # noqa: E402
from frida_tools import FridaManager, summarize_events  # noqa: E402

SCRIPTS_DIR = BASE_DIR / "frida_scripts"


def _event(api, args=None):
    return {"ts": "2026-10-12T00:00:00+00:00", "type": "send",
            "payload": {"api": api, "args": args or {}, "tid": 1}}


def _fake_entry():
    return {"pid": 1234, "session": None, "scripts": [],
            "events": deque(maxlen=frida_tools.MAX_EVENTS)}


def test_bundled_scripts_present():
    for name in ("api_monitor.js", "crypto_monitor.js",
                 "process_network.js",
                 "memory_write_monitor.js"):
        assert (SCRIPTS_DIR / name).is_file()


def test_load_bundled_script_refuses_names_outside_scripts_dir(monkeypatch):
    # A "../" segment or an absolute path used to escape
    # frida_scripts/, so any readable file on the analysis host
    # could be read and loaded as a script; a non-string name
    # crashed the path join with a bare TypeError. All of them must
    # answer with the structured not-found error, while a real
    # bundled name still reaches load_script (here: the structured
    # frida-unavailable result).
    monkeypatch.setattr(frida_tools, "FRIDA_AVAILABLE", False)
    mgr = FridaManager()
    for bad in ("../frida_tools.py", "..\\frida_tools.py",
                str(BASE_DIR / "frida_tools.py"), "sub/api_monitor.js",
                "", ".", "..", 123, None, ["api_monitor.js"]):
        result = mgr.load_bundled_script("frida-1", bad)
        assert result["ok"] is False, bad
        assert "bundled script not found" in result["error"], bad
    result = mgr.load_bundled_script("frida-1", "api_monitor.js")
    assert result["ok"] is False
    assert result["configured"] is False


def test_crypto_monitor_hooks_expected_apis():
    source = (SCRIPTS_DIR / "crypto_monitor.js").read_text(encoding="utf-8")
    for api in ("CryptEncrypt", "CryptDecrypt", "BCryptEncrypt"):
        assert api in source
    assert "PREVIEW_BYTES = 64" in source


def test_process_network_hooks_expected_apis():
    source = (SCRIPTS_DIR / "process_network.js").read_text(encoding="utf-8")
    for api in ("CreateProcessW", "InternetOpenW", "HttpOpenRequestW",
                "WinHttpConnect", "WinHttpOpenRequest",
                "getaddrinfo", "DnsQuery_W"):
        assert api in source


def test_memory_write_monitor_hooks_expected_apis():
    source = (SCRIPTS_DIR / "memory_write_monitor.js").read_text(
        encoding="utf-8")
    for api in ("VirtualAlloc", "VirtualAllocEx",
                "NtAllocateVirtualMemory", "WriteProcessMemory",
                "NtWriteVirtualMemory", "VirtualProtect",
                "VirtualProtectEx", "NtProtectVirtualMemory"):
        assert api in source
    # Cross-process calls must carry the handle so the transition
    # detector can ignore other processes' address spaces.
    assert "target_handle" in source


@pytest.mark.skipif(shutil.which("node") is None,
                    reason="node not available for syntax check")
@pytest.mark.parametrize("script", ["crypto_monitor.js", "process_network.js",
                                    "memory_write_monitor.js"])
def test_bundled_scripts_pass_node_check(script):
    proc = subprocess.run(["node", "--check", str(SCRIPTS_DIR / script)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_summarize_events_groups_by_api():
    events = [_event("CreateFileW"), _event("CreateFileW"),
              _event("CryptEncrypt"),
              {"ts": "t", "type": "detached", "payload": {"reason": "x"}}]
    digest = summarize_events(events, recent=2)
    assert digest["total"] == 4
    assert digest["by_api"] == {"CreateFileW": 2, "CryptEncrypt": 1,
                                 "detached": 1}
    assert digest["recent"] == events[-2:]


def test_summarize_events_tolerates_malformed_entries():
    # A buggy script can send() a payload whose "api" is a dict or a
    # list, a non-string "type", or a bare non-dict entry; all of those
    # used to crash the digest (AttributeError / TypeError on the
    # unhashable grouping key) instead of returning a summary.
    events = [_event("CreateFileW"),
              {"ts": "t", "type": "send",
               "payload": {"api": {"nested": 1}}},
              {"ts": "t", "type": ["not", "a", "string"],
               "payload": "not-a-dict"},
              "not-a-dict",
              {"ts": "t", "type": "send", "payload": {"api": 42}}]
    digest = summarize_events(events, recent=10)
    assert digest["total"] == 4
    # Non-string api falls back to the (string) event type; only an
    # event with neither a string api nor a string type is "unknown".
    assert digest["by_api"] == {"CreateFileW": 1, "send": 2,
                                 "unknown": 1}
    assert all(isinstance(k, str) for k in digest["by_api"])
    assert digest["recent"] == events[:1] + events[1:3] + events[4:]



def test_events_persist_to_jsonl_and_digest(tmp_path, monkeypatch):
    monkeypatch.setattr(frida_tools, "FRIDA_AVAILABLE", True)
    mgr = FridaManager(tmp_path / "frida")
    mgr._sessions["frida-1"] = _fake_entry()

    mgr._record_event("frida-1", _event("CreateFileW", {"path": "a"}))
    mgr._record_event("frida-1", _event("CryptEncrypt",
                                        {"data_len": 16,
                                         "preview": "ab" * 16}))
    mgr._record_event("frida-1", _event("CreateFileW", {"path": "b"}))

    jsonl = tmp_path / "frida" / "frida-1.jsonl"
    assert jsonl.is_file()
    lines = jsonl.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    decoded = [json.loads(line) for line in lines]
    assert decoded[1]["payload"]["api"] == "CryptEncrypt"
    assert decoded[1]["payload"]["args"]["preview"] == "ab" * 16

    digest = mgr.events_digest("frida-1", recent=1)
    assert digest["ok"] is True
    assert digest["total"] == 3
    assert digest["by_api"] == {"CreateFileW": 2, "CryptEncrypt": 1}
    assert digest["recent"][-1]["payload"]["args"]["path"] == "b"
    assert digest["events_file"] == str(jsonl)


def test_events_digest_degrades_without_frida(monkeypatch, tmp_path):
    monkeypatch.setattr(frida_tools, "FRIDA_AVAILABLE", False)
    mgr = FridaManager(tmp_path / "frida")
    result = mgr.events_digest("frida-1")
    assert result["ok"] is False
    assert result["configured"] is False


def _manager_with_events(tmp_path, monkeypatch, count=5):
    monkeypatch.setattr(frida_tools, "FRIDA_AVAILABLE", True)
    mgr = FridaManager(tmp_path / "frida")
    entry = _fake_entry()
    for i in range(count):
        entry["events"].append(_event(f"Api{i}"))
    mgr._sessions["frida-1"] = entry
    return mgr


def test_get_events_returns_latest_window(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.get_events("frida-1", limit=2)
    assert result["ok"] is True
    assert result["count"] == 2
    assert result["total_buffered"] == 5
    assert [e["payload"]["api"] for e in result["events"]] == ["Api3", "Api4"]


def test_get_events_limit_above_total_returns_all(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.get_events("frida-1", limit=200)
    assert result["count"] == 5
    assert result["total_buffered"] == 5


def test_get_events_zero_limit_returns_none(tmp_path, monkeypatch):
    """limit=0 must not fall through the events[-0:] slice to all."""
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.get_events("frida-1", limit=0)
    assert result["count"] == 0
    assert result["events"] == []
    assert result["total_buffered"] == 5


def test_get_events_negative_limit_returns_none(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.get_events("frida-1", limit=-3)
    assert result["count"] == 0
    assert result["events"] == []
    assert result["total_buffered"] == 5


def test_get_events_clear_empties_buffer(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.get_events("frida-1", limit=2, clear=True)
    assert result["count"] == 2
    assert mgr.get_events("frida-1")["total_buffered"] == 0


def test_get_events_unknown_session_raises(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="unknown frida session"):
        mgr.get_events("frida-404")


def test_non_string_session_id_raises_named_value_error(tmp_path, monkeypatch):
    # An unhashable list / dict session id used to crash the _get()
    # dict lookup with a bare TypeError, while an unknown string id
    # raises the named ValueError. Every entry point that resolves
    # the session through _get() must take the ValueError path, and
    # so must stop(), which resolves it with dict.pop() instead.
    # The real session must survive the malformed calls untouched.
    mgr = _manager_with_events(tmp_path, monkeypatch)
    for bad in (["frida-1"], {"id": "frida-1"}, 123, None):
        for call in (lambda: mgr.get_events(bad),
                     lambda: mgr.events_digest(bad),
                     lambda: mgr.resume(bad),
                     lambda: mgr.load_script(bad, "send(1);"),
                     lambda: mgr.stop(bad)):
            with pytest.raises(ValueError, match="unknown frida session"):
                call()
    assert mgr.get_events("frida-1")["total_buffered"] == 5


def test_get_events_degrades_without_frida(monkeypatch, tmp_path):
    monkeypatch.setattr(frida_tools, "FRIDA_AVAILABLE", False)
    mgr = FridaManager(tmp_path / "frida")
    result = mgr.get_events("frida-1")
    assert result["ok"] is False
    assert result["configured"] is False


def test_get_events_non_numeric_limit_is_structured_error(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    for bad in ("abc", None, [1]):
        result = mgr.get_events("frida-1", limit=bad)
        assert result["ok"] is False
        assert result["error"] == f"invalid limit: {bad!r}"
    # A numeric string still coerces, as int() did before.
    assert mgr.get_events("frida-1", limit="2")["count"] == 2
    assert mgr.get_events("frida-1")["total_buffered"] == 5


def test_get_events_bad_limit_with_clear_keeps_buffer(tmp_path, monkeypatch):
    """A bad limit must not empty the buffer and then crash: the
    limit is validated before clear=True is honoured."""
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.get_events("frida-1", limit="abc", clear=True)
    assert result["ok"] is False
    assert result["error"] == "invalid limit: 'abc'"
    assert mgr.get_events("frida-1")["total_buffered"] == 5


def test_events_digest_non_numeric_recent_is_structured_error(tmp_path, monkeypatch):
    mgr = _manager_with_events(tmp_path, monkeypatch)
    result = mgr.events_digest("frida-1", recent="abc")
    assert result["ok"] is False
    assert result["error"] == "invalid recent: 'abc'"


def test_summarize_events_non_numeric_recent_raises_named_error():
    with pytest.raises(ValueError, match="invalid recent: 'abc'"):
        summarize_events([], recent="abc")


def test_record_event_survives_missing_session(tmp_path):
    """A detached event racing stop() still lands on disk."""
    mgr = FridaManager(tmp_path / "frida")
    mgr._record_event("frida-9", _event("__gone__"))
    lines = (tmp_path / "frida" / "frida-9.jsonl").read_text(
        encoding="utf-8").strip().splitlines()
    assert len(lines) == 1


class _FakeFridaSession:
    def on(self, _event, _handler):
        pass


class _FakeFridaDevice:
    def __init__(self):
        self.attached = []
        self.spawned = []

    def spawn(self, argv):
        self.spawned.append(argv)
        return 1234

    def attach(self, pid):
        self.attached.append(pid)
        return _FakeFridaSession()


class _FakeFrida:
    def __init__(self):
        self.device = _FakeFridaDevice()

    def get_local_device(self):
        return self.device


def _manager_with_fake_frida(monkeypatch):
    fake = _FakeFrida()
    monkeypatch.setattr(frida_tools, "FRIDA_AVAILABLE", True)
    monkeypatch.setattr(frida_tools, "frida", fake)
    return FridaManager(), fake


def test_attach_non_numeric_pid_is_structured_error(monkeypatch):
    # A non-numeric pid used to leak int()'s bare ValueError out of
    # frida_attach as an unhandled tool error; it must now answer
    # with a structured error and never reach the device.
    mgr, fake = _manager_with_fake_frida(monkeypatch)
    for bad in ("abc", None, [1]):
        result = mgr.attach(bad)
        assert result["ok"] is False
        assert result["error"] == f"invalid pid: {bad!r}"
    assert fake.device.attached == []


def test_attach_coerces_numeric_string_pid(monkeypatch):
    # A numeric string still coerces, as int() did before.
    mgr, fake = _manager_with_fake_frida(monkeypatch)
    result = mgr.attach("1234")
    assert result["ok"] is True
    assert result["pid"] == 1234
    assert result["frida_session"] == "frida-1"
    assert fake.device.attached == [1234]


def test_spawn_wrong_shaped_argv_is_structured_error(monkeypatch):
    # A string argv used to be split into single characters by
    # list(argv) and spawned as garbage arguments while the tool
    # still reported ok; a non-iterable argv leaked TypeError out
    # of the tool; a non-string item was passed through to frida.
    # All three must now answer with a structured error and never
    # reach the device.
    mgr, fake = _manager_with_fake_frida(monkeypatch)
    for bad in ("--flag value", 123, ["--ok", 42], {"a": 1}):
        result = mgr.spawn(r"C:\test.exe", argv=bad)
        assert result["ok"] is False
        assert result["error"] == f"invalid argv: {bad!r}"
    assert fake.device.spawned == []


def test_spawn_wrong_shaped_program_is_structured_error(monkeypatch):
    # A non-string or empty program must not reach device.spawn().
    mgr, fake = _manager_with_fake_frida(monkeypatch)
    for bad in (None, 123, ""):
        result = mgr.spawn(bad)
        assert result["ok"] is False
        assert result["error"] == f"invalid program: {bad!r}"
    assert fake.device.spawned == []


def test_spawn_accepts_valid_argv(monkeypatch):
    # A list of strings still spawns verbatim, and argv=None still
    # spawns with no arguments.
    mgr, fake = _manager_with_fake_frida(monkeypatch)
    result = mgr.spawn(r"C:\test.exe", argv=["--flag", "value"])
    assert result["ok"] is True
    assert result["pid"] == 1234
    assert result["frida_session"] == "frida-1"
    result = mgr.spawn(r"C:\test.exe")
    assert result["ok"] is True
    assert fake.device.spawned == [
        [r"C:\test.exe", "--flag", "value"],
        [r"C:\test.exe"],
    ]
