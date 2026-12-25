"""Unit tests for write->execute transition detection (unpack.py).

Roadmap item 2 (auto-unpacking closed loop), milestone 1: the
bundled memory_write_monitor.js emits alloc/write/protect events and
detect_write_execute_transitions() turns them into evidence-backed
transitions. These tests pin the confidence ladder -- observed write
made executable (high), alloc(RW) later protected RX (medium, the
copy is not hooked), unattributed executable protect / RWX alloc
(low) -- plus the guards that keep another process's addresses and
malformed events from fabricating a transition.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from unpack import detect_write_execute_transitions  # noqa: E402

PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40


def _event(api, ts="2026-12-25T00:00:00+00:00", **args):
    return {"ts": ts, "type": "send",
            "payload": {"api": api, "args": args, "tid": 1}}


def test_write_then_protect_executable_is_high_confidence():
    result = detect_write_execute_transitions([
        _event("CreateFileW", path="x"),  # other monitors: skipped
        _event("WriteProcessMemory", address="0x10000", size=0x800,
               target_handle="0xffffffffffffffff"),
        _event("VirtualProtect", address="0x10000", size=0x1000,
               new_protection=PAGE_EXECUTE_READ),
    ])
    assert result["ok"] is True
    assert result["write_events"] == 1
    assert result["protect_events"] == 1
    assert len(result["transitions"]) == 1
    t = result["transitions"][0]
    assert t["trigger"] == "protect_to_executable"
    assert t["confidence"] == "high"
    assert t["region"] == {"start": "0x10000", "end": "0x11000",
                           "size": 0x1000}
    assert t["overlaps"] == [{"start": "0x10000", "end": "0x10800",
                              "size": 0x800}]
    assert t["written_bytes"] == 0x800
    assert t["candidate_oep"] == "0x10000"
    assert t["evidence_event_indices"] == [1, 2]
    assert result["candidate_oeps"] == ["0x10000"]
    assert result["written_ranges"][0]["apis"] == ["WriteProcessMemory"]


def test_alloc_rw_then_protect_rx_is_medium_confidence():
    # The classic packer shape: the memcpy between alloc and protect
    # is not hooked, so no write is observed -- medium, not high.
    result = detect_write_execute_transitions([
        _event("VirtualAlloc", address="0x20000", size=0x2000,
               protection=PAGE_READWRITE),
        _event("NtProtectVirtualMemory", address="0x20000", size=0x2000,
               new_protection=PAGE_EXECUTE_READ,
               target_handle="0xffffffffffffffff"),
    ])
    assert len(result["transitions"]) == 1
    t = result["transitions"][0]
    assert t["confidence"] == "medium"
    assert t["written_bytes"] is None
    assert t["candidate_oep"] == "0x20000"
    assert t["evidence_event_indices"] == [0, 1]


def test_unattributed_protect_and_rwx_alloc_are_low_confidence():
    result = detect_write_execute_transitions([
        # In-place unpacking into an image section looks like this.
        _event("VirtualProtect", address="0x140001000", size=0x1000,
               new_protection=PAGE_EXECUTE_READWRITE),
        _event("VirtualAlloc", address="0x30000", size=0x1000,
               protection=PAGE_EXECUTE_READWRITE),
    ])
    assert [t["confidence"] for t in result["transitions"]] == \
        ["low", "low"]
    assert [t["trigger"] for t in result["transitions"]] == \
        ["protect_to_executable", "executable_allocation"]
    assert result["candidate_oeps"] == ["0x140001000", "0x30000"]


def test_execute_inside_written_range_is_high_confidence():
    result = detect_write_execute_transitions([
        _event("NtWriteVirtualMemory", address=0x40000, size=0x400,
               target_handle=-1),
        _event("MemoryExecute", address="0x40120"),
        _event("MemoryExecute", address="0x50000"),  # never written
    ])
    assert len(result["transitions"]) == 1
    t = result["transitions"][0]
    assert t["trigger"] == "execute_after_write"
    assert t["confidence"] == "high"
    assert t["candidate_oep"] == "0x40120"
    assert t["evidence_event_indices"] == [0, 1]


def test_protect_to_non_executable_is_not_a_transition():
    result = detect_write_execute_transitions([
        _event("MemoryWrite", address="0x10000", size=0x100),
        _event("VirtualProtect", address="0x10000", size=0x1000,
               new_protection=PAGE_READWRITE),
    ])
    assert result["transitions"] == []
    assert result["candidate_oeps"] == []


def test_cross_process_events_do_not_fabricate_transitions():
    # A write into another process at the same address must not make
    # a later local protect look like a high-confidence transition.
    result = detect_write_execute_transitions([
        _event("WriteProcessMemory", address="0x10000", size=0x800,
               target_handle="0x1234"),
        _event("VirtualProtectEx", address="0x10000", size=0x1000,
               new_protection=PAGE_EXECUTE_READ,
               target_handle="0x1234"),
        _event("VirtualProtect", address="0x10000", size=0x1000,
               new_protection=PAGE_EXECUTE_READ),
    ])
    assert result["write_events"] == 0
    assert result["ignored_events"] == 2
    assert len(result["transitions"]) == 1
    assert result["transitions"][0]["confidence"] == "low"


def test_adjacent_writes_merge_and_repeat_protect_dedupes():
    result = detect_write_execute_transitions([
        _event("MemoryWrite", address="0x10000", size=0x100),
        _event("MemoryWrite", address="0x10100", size=0x100),
        _event("VirtualProtect", address="0x10000", size=0x1000,
               new_protection=PAGE_EXECUTE_READ),
        _event("VirtualProtect", address="0x10000", size=0x1000,
               new_protection=PAGE_EXECUTE_READ),
    ])
    assert len(result["written_ranges"]) == 1
    assert result["written_ranges"][0]["size"] == 0x200
    assert result["written_ranges"][0]["event_indices"] == [0, 1]
    assert len(result["transitions"]) == 1
    t = result["transitions"][0]
    assert t["written_bytes"] == 0x200
    assert t["repeat_count"] == 2
    assert t["last_event_index"] == 3


def test_malformed_and_empty_streams_yield_no_transitions():
    assert detect_write_execute_transitions([])["transitions"] == []
    assert detect_write_execute_transitions(None)["transitions"] == []
    result = detect_write_execute_transitions([
        "not-a-dict",
        {"ts": "t", "type": "send", "payload": "not-a-dict"},
        _event("VirtualProtect", address="not-an-address", size=0x1000,
               new_protection=PAGE_EXECUTE_READ),
        _event("MemoryWrite", address="0x10000", size=0),
        _event("MemoryWrite", address=True, size=0x100),
        {"ts": "t", "type": "detached", "payload": {"reason": "x"}},
    ])
    assert result["transitions"] == []
    assert result["events_seen"] == 6
    assert result["ignored_events"] == 6
