"""Tests for the behavior aggregation layer (behavior.py, roadmap
item 3 milestones 1-2) and the api_monitor handle fields it
correlates on.

Fixtures are recorded-event shapes: buffered envelopes as
frida_tools stores them, plus flat events. The point of most tests
is the negative space -- a chain must not appear without evidence
that actually supports it.
"""

from __future__ import annotations

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from behavior import aggregate_behavior, normalize_events  # noqa: E402

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _event(api, args=None, tid=1, ts="2026-12-30T00:00:00+00:00"):
    return {"ts": ts, "type": "send",
            "payload": {"api": api, "args": args or {}, "tid": tid}}


# -- normalisation -----------------------------------------------------------

def test_normalize_envelope_flat_and_malformed():
    records, skipped = normalize_events([
        _event("CreateFileW", {"path": r"C:\a.txt"}),
        {"ts": "2026-12-30T00:00:01+00:00", "api": "OpenProcess",
         "args": {"pid": 42}, "tid": 7},
        _event("__script_loaded__", {"script": "api_monitor.js"}),
        "not a dict",
        {"payload": {"args": {}}},
        {"payload": {"api": "CreateFileW", "args": "nope"}},
        None,
    ])
    assert skipped == 4
    assert [(r["index"], r["api"], r["tid"]) for r in records] == [
        (0, "CreateFileW", 1), (1, "OpenProcess", 7)]
    assert records[1]["ts"] == "2026-12-30T00:00:01+00:00"


def test_empty_and_benign_streams_yield_no_chains():
    for events in (None, [], [_event("GetTickCount"),
                              _event("IsDebuggerPresent"),
                              _event("CreateFileW",
                                     {"path": r"C:\tmp\a.txt",
                                      "access": "0x80000000"})]):
        result = aggregate_behavior(events)
        assert result["ok"] is True
        assert result["chain_count"] == 0
        assert result["chains"] == []
        assert result["by_category"] == {}


# -- registry persistence ----------------------------------------------------

def test_run_key_value_set_correlated_by_handle_is_high():
    result = aggregate_behavior([
        _event("RegCreateKeyExW",
               {"subkey": RUN_KEY, "key_handle": "0x00000000000000a4"}),
        _event("RegSetValueExW",
               {"key_handle": "0xa4", "value_name": "Updater",
                "type": 1, "size": 40},
               ts="2026-12-30T00:00:02+00:00"),
        _event("RegSetValueExW",
               {"key_handle": "0xa4", "value_name": "Helper"},
               ts="2026-12-30T00:00:03+00:00"),
    ])
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["category"] == "persistence"
    assert chain["technique"] == "T1547.001"
    assert chain["confidence"] == "high"
    assert chain["evidence_event_indices"] == [0, 1, 2]
    assert chain["targets"] == {"registry_key": RUN_KEY,
                                 "value_names": ["Updater", "Helper"]}
    assert chain["first_ts"] == "2026-12-30T00:00:00+00:00"
    assert chain["last_ts"] == "2026-12-30T00:00:03+00:00"
    assert result["by_category"] == {"persistence": 1}


def test_run_key_sequence_fallback_is_medium_and_same_thread_only():
    # Older recordings carry no handles: same-thread sequence pairs
    # at medium confidence...
    result = aggregate_behavior([
        _event("RegCreateKeyExW", {"subkey": RUN_KEY}, tid=3),
        _event("RegSetValueExW", {"value_name": "Updater"}, tid=3),
    ])
    assert result["chain_count"] == 1
    assert result["chains"][0]["confidence"] == "medium"
    assert "sequential" in result["chains"][0]["basis"]

    # ...but a set on another thread must not inherit the open.
    result = aggregate_behavior([
        _event("RegCreateKeyExW", {"subkey": RUN_KEY}, tid=3),
        _event("RegSetValueExW", {"value_name": "Updater"}, tid=4),
    ])
    assert result["chain_count"] == 0


def test_opening_run_key_without_setting_value_is_no_chain():
    result = aggregate_behavior([
        _event("RegOpenKeyExW",
               {"subkey": RUN_KEY, "key_handle": "0xa4"}),
    ])
    assert result["chain_count"] == 0


def test_value_set_on_ordinary_key_is_no_chain():
    result = aggregate_behavior([
        _event("RegCreateKeyExW",
               {"subkey": r"Software\Vendor\App", "key_handle": "0xa4"}),
        _event("RegSetValueExW",
               {"key_handle": "0xa4", "value_name": "Theme"}),
    ])
    assert result["chain_count"] == 0


def test_handle_correlation_beats_interleaved_other_key():
    # The Run open is not the most recent open when the set lands;
    # handle correlation must still find it (sequence fallback
    # would have paired the set with the vendor key and missed).
    result = aggregate_behavior([
        _event("RegCreateKeyExW",
               {"subkey": RUN_KEY, "key_handle": "0xa4"}),
        _event("RegCreateKeyExW",
               {"subkey": r"Software\Vendor\App", "key_handle": "0xb8"}),
        _event("RegSetValueExW",
               {"key_handle": "0xa4", "value_name": "Updater"}),
    ])
    assert result["chain_count"] == 1
    assert result["chains"][0]["confidence"] == "high"
    assert result["chains"][0]["evidence_event_indices"] == [0, 2]


# -- startup folder / command persistence ------------------------------------

def test_startup_folder_write_vs_read():
    path = (r"C:\Users\analyst\AppData\Roaming\Microsoft\Windows"
            r"\Start Menu\Programs\Startup\helper.lnk")
    write = aggregate_behavior([_event(
        "CreateFileW", {"path": path, "access": "0x40000000"})])
    assert write["chain_count"] == 1
    assert write["chains"][0]["confidence"] == "high"
    assert write["chains"][0]["targets"] == {"path": path}

    read = aggregate_behavior([_event(
        "CreateFileW", {"path": path, "access": "0x80000000"})])
    assert read["chain_count"] == 0

    unknown = aggregate_behavior([_event(
        "CreateFileW", {"path": path})])
    assert unknown["chain_count"] == 1
    assert unknown["chains"][0]["confidence"] == "medium"


def test_command_line_persistence_variants():
    cases = [
        (r"schtasks /create /tn Updater /tr C:\tmp\u.exe /sc onlogon",
         "T1053.005"),
        (r"sc.exe create Updater binPath= C:\tmp\u.exe start= auto",
         "T1543.003"),
        (r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
         r" /v Updater /d C:\tmp\u.exe", "T1547.001"),
    ]
    for cmdline, technique in cases:
        result = aggregate_behavior([_event(
            "CreateProcessW", {"application": None, "cmdline": cmdline})])
        assert result["chain_count"] == 1, cmdline
        chain = result["chains"][0]
        assert chain["technique"] == technique
        assert chain["confidence"] == "medium"
        assert chain["targets"]["command_line"] == cmdline

    benign = aggregate_behavior([_event(
        "CreateProcessW", {"cmdline": r"notepad.exe C:\tmp\notes.txt"})])
    assert benign["chain_count"] == 0


# -- process injection --------------------------------------------------------

def test_complete_injection_sequence_resolves_pid():
    result = aggregate_behavior([
        _event("OpenProcess",
               {"access": "0x1fffff", "pid": 4242, "handle": "0x1c4"}),
        _event("VirtualAllocEx",
               {"process": "0x1c4", "address": "0x0", "size": 4096}),
        _event("WriteProcessMemory",
               {"process": "0x1c4", "address": "0x1f0000", "size": 512}),
        _event("CreateRemoteThread",
               {"process": "0x1c4", "start": "0x1f0000"}),
    ])
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["category"] == "process_injection"
    assert chain["technique"] == "T1055"
    assert chain["confidence"] == "high"
    assert chain["evidence_event_indices"] == [0, 1, 2, 3]
    assert chain["targets"]["target_pid"] == 4242
    assert chain["targets"]["stages_observed"] == [
        "alloc", "write", "thread"]
    assert "0x1f0000" in chain["targets"]["remote_addresses"]


def test_partial_injection_is_medium_single_stage_is_nothing():
    partial = aggregate_behavior([
        _event("VirtualAllocEx", {"process": "0x1c4", "size": 4096}),
        _event("WriteProcessMemory",
               {"process": "0x1c4", "address": "0x1f0000", "size": 512}),
    ])
    assert partial["chain_count"] == 1
    assert partial["chains"][0]["confidence"] == "medium"
    assert partial["chains"][0]["targets"]["target_pid"] is None

    for api, args in (
            ("WriteProcessMemory", {"process": "0x1c4", "size": 16}),
            ("CreateRemoteThread", {"process": "0x1c4"}),
            ("VirtualAllocEx", {"process": "0x1c4", "size": 4096})):
        assert aggregate_behavior(
            [_event(api, args)])["chain_count"] == 0, api


def test_self_handle_and_wrong_order_are_not_injection():
    self_stages = aggregate_behavior([
        _event("VirtualAllocEx", {"process": "-1", "size": 4096}),
        _event("WriteProcessMemory", {"process": "-1", "size": 512}),
        _event("CreateRemoteThread", {"process": "-1"}),
    ])
    assert self_stages["chain_count"] == 0

    # Thread before write, nothing after: no plausible order.
    reversed_stages = aggregate_behavior([
        _event("CreateRemoteThread", {"process": "0x1c4"}),
        _event("WriteProcessMemory", {"process": "0x1c4", "size": 512}),
    ])
    assert reversed_stages["chain_count"] == 0

    # Stages split across two handles never combine into a chain.
    split = aggregate_behavior([
        _event("VirtualAllocEx", {"process": "0x1c4", "size": 4096}),
        _event("WriteProcessMemory", {"process": "0x2d8", "size": 512}),
        _event("CreateRemoteThread", {"process": "0x3ec"}),
    ])
    assert split["chain_count"] == 0


def test_chains_ordered_by_first_evidence():
    result = aggregate_behavior([
        _event("VirtualAllocEx", {"process": "0x1c4", "size": 4096}),
        _event("WriteProcessMemory", {"process": "0x1c4", "size": 512}),
        _event("RegCreateKeyExW",
               {"subkey": RUN_KEY, "key_handle": "0xa4"}),
        _event("RegSetValueExW",
               {"key_handle": "0xa4", "value_name": "Updater"}),
    ])
    assert [c["category"] for c in result["chains"]] == [
        "process_injection", "persistence"]
    assert result["by_category"] == {
        "process_injection": 1, "persistence": 1}


# -- monitor fields the aggregator correlates on ------------------------------

def test_api_monitor_reports_correlation_handles():
    source = (BASE_DIR / "frida_scripts" / "api_monitor.js").read_text(
        encoding="utf-8")
    # Registry open/create report the returned key handle and the
    # value set reports the handle it writes through.
    assert "RegOpenKeyExW" in source
    assert source.count("key_handle") >= 3
    # OpenProcess reports the returned process handle next to the pid.
    assert "handle: retval.toString()" in source
