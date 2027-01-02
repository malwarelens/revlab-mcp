"""Tests for the behavior aggregation layer (behavior.py, roadmap
item 3 milestones 1-3) and the monitor handle fields it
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


# -- network destinations / beaconing (milestone 3) ---------------------------

def _ts(seconds):
    return f"2026-12-30T00:{seconds // 60:02d}:{seconds % 60:02d}+00:00"


def _http_contact(host, at, verb="POST", path="/gate", handle="0xc1",
                  request="0xd1", port=443):
    """One connect -> request open -> send triple, handle-correlated."""
    return [
        _event("WinHttpConnect", {"host": host, "port": port,
                                  "handle": handle}, ts=_ts(at)),
        _event("WinHttpOpenRequest",
               {"connect_handle": handle, "verb": verb, "object": path,
                "request_handle": request}, ts=_ts(at)),
        _event("WinHttpSendRequest", {"request_handle": request,
                                      "body_len": 128}, ts=_ts(at)),
    ]


def test_network_destination_correlated_by_handle_is_high():
    result = aggregate_behavior(
        [_event("getaddrinfo", {"node": "C2.Example.", "service": "https"},
                ts=_ts(0))]
        + _http_contact("c2.example", 1))
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["category"] == "network"
    assert chain["technique"] == "T1071.001"
    assert chain["confidence"] == "high"
    assert chain["evidence_event_indices"] == [0, 1, 2, 3]
    targets = chain["targets"]
    assert targets["destination"] == "c2.example:443"
    assert targets["dns_resolution_count"] == 1
    assert targets["verbs"] == ["POST"]
    assert targets["request_paths"] == ["/gate"]
    assert targets["correlation"] == "handle"
    assert result["by_category"] == {"network": 1}


def test_network_sequence_fallback_and_wrong_thread():
    # Handle-less older recording: same-thread request joins the
    # destination at medium confidence with the basis named...
    result = aggregate_behavior([
        _event("InternetConnectW", {"host": "files.example", "port": 80},
               tid=3, ts=_ts(0)),
        _event("HttpOpenRequestW", {"verb": "GET", "object": "/a.bin"},
               tid=3, ts=_ts(1)),
    ])
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["confidence"] == "medium"
    assert chain["targets"]["correlation"] == "sequence"
    assert chain["targets"]["request_paths"] == ["/a.bin"]
    assert "sequential" in chain["basis"]

    # ...but a request on another thread names no destination and
    # must not inherit this one.
    result = aggregate_behavior([
        _event("InternetConnectW", {"host": "files.example", "port": 80},
               tid=3, ts=_ts(0)),
        _event("HttpOpenRequestW", {"verb": "GET", "object": "/a.bin"},
               tid=4, ts=_ts(1)),
    ])
    assert result["chain_count"] == 1
    assert result["chains"][0]["targets"]["request_paths"] == []
    assert result["chains"][0]["evidence_event_indices"] == [0]


def test_dns_only_loopback_and_destinationless_request():
    dns = aggregate_behavior([
        _event("DnsQuery_W", {"name": "update.example", "type": 1},
               ts=_ts(0))])
    assert dns["chain_count"] == 1
    chain = dns["chains"][0]
    assert chain["technique"] == "T1071.004"
    assert chain["confidence"] == "medium"
    assert "DNS resolution" in chain["title"]

    for events in (
            [_event("connect", {"socket": "0x10", "host": "127.0.0.1",
                                "port": 4444}, ts=_ts(0))],
            [_event("getaddrinfo", {"node": "localhost"}, ts=_ts(0))],
            [_event("WinHttpOpenRequest",
                    {"verb": "GET", "object": "/gate"}, ts=_ts(0))],
            [_event("connect", {"socket": "0x10"}, ts=_ts(0))]):
        assert aggregate_behavior(events)["chain_count"] == 0, events


def test_regular_beacon_is_c2_chain_with_interval_stats():
    events = []
    for i, at in enumerate((0, 60, 120, 180, 240)):
        events += _http_contact("c2.example", at,
                                handle=f"0xc{i}", request=f"0xd{i}")
    result = aggregate_behavior(events)
    # The beacon chain supersedes the plain destination chain.
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["category"] == "c2_communication"
    assert chain["technique"] == "T1071.001"
    assert chain["confidence"] == "high"
    targets = chain["targets"]
    assert targets["contact_count"] == 5
    assert targets["contact_basis"] == "request sends"
    stats = targets["interval_seconds"]
    assert stats["interval_count"] == 4
    assert stats["mean_seconds"] == 60.0
    assert stats["median_seconds"] == 60.0
    assert stats["jitter_cv"] == 0.0
    assert "not proof of C2" in chain["basis"]


def test_jittered_beacon_still_qualifies():
    events = []
    for i, at in enumerate((0, 55, 120, 178, 240)):
        events += _http_contact("c2.example", at,
                                handle=f"0xc{i}", request=f"0xd{i}")
    result = aggregate_behavior(events)
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["category"] == "c2_communication"
    stats = chain["targets"]["interval_seconds"]
    assert stats["mean_seconds"] == 60.0
    assert 0 < stats["jitter_cv"] <= 0.15
    assert stats["min_seconds"] == 55.0
    assert stats["max_seconds"] == 65.0


def test_irregular_or_too_few_contacts_are_not_beaconing():
    irregular = []
    for i, at in enumerate((0, 5, 125, 135, 435)):
        irregular += _http_contact("cdn.example", at,
                                   handle=f"0xc{i}", request=f"0xd{i}")
    result = aggregate_behavior(irregular)
    assert result["chain_count"] == 1
    chain = result["chains"][0]
    assert chain["category"] == "network"
    assert chain["targets"]["interval_seconds"]["jitter_cv"] > 0.3
    assert "do not meet the beacon regularity bar" in chain["basis"]

    # Three perfectly regular contacts: stats reported, no claim --
    # two intervals cannot establish a cadence.
    few = []
    for i, at in enumerate((0, 60, 120)):
        few += _http_contact("cdn.example", at,
                             handle=f"0xc{i}", request=f"0xd{i}")
    result = aggregate_behavior(few)
    assert result["chain_count"] == 1
    assert result["chains"][0]["category"] == "network"
    assert result["chains"][0]["targets"]["contact_count"] == 3


def test_socket_connect_and_url_open_destinations():
    result = aggregate_behavior([
        _event("connect", {"socket": "0x10", "host": "203.0.113.7",
                           "port": 4444, "family": 2}, ts=_ts(0)),
        _event("InternetOpenUrlW",
               {"url": "https://dl.example/payload.bin?x=1"}, ts=_ts(1)),
    ])
    assert result["chain_count"] == 2
    by_host = {c["targets"]["host"]: c for c in result["chains"]}
    assert by_host["203.0.113.7"]["targets"]["destination"] == \
        "203.0.113.7:4444"
    assert by_host["203.0.113.7"]["technique"] == "T1071"
    assert by_host["dl.example"]["targets"]["port"] == 443
    assert by_host["dl.example"]["targets"]["request_paths"] == \
        ["/payload.bin"]
    assert by_host["dl.example"]["confidence"] == "high"


def test_monitors_report_network_correlation_fields():
    for script in ("api_monitor.js", "process_network.js"):
        source = (BASE_DIR / "frida_scripts" / script).read_text(
            encoding="utf-8")
        # Connect/request handles the aggregator correlates on, and
        # sockaddr decoding so a socket connect names its target.
        assert "connect_handle" in source, script
        assert "request_handle" in source, script
        assert "decodeSockaddr" in source, script
        assert "InternetOpenUrlW" in source, script
