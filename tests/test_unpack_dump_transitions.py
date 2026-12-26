"""Unit tests for candidate-OEP ranking + dump-at-transition.

Roadmap item 2 (auto-unpacking closed loop), milestone 2: milestone 1
detects write->execute transitions; these tests pin the next stage --
plan_transition_dumps() ranks candidates with a transparent score and
explains every skip, and dump_transition_candidates() executes the
plan through a fake debugger backend, dumping each selected region
and carving embedded PEs, with structured per-candidate failures and
a structured "nothing qualified" result instead of a silent empty
dump. No real packed sample or Windows host is involved.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import make_samples  # noqa: E402
from debugger.base import DebuggerError  # noqa: E402
from unpack import (detect_write_execute_transitions,  # noqa: E402
                    dump_transition_candidates, plan_transition_dumps)

PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20


def _event(api, **args):
    return {"ts": "2026-12-26T00:00:00+00:00", "type": "send",
            "payload": {"api": api, "args": args, "tid": 1}}


def _packed_events(base=0x10000, size=0x2000):
    """alloc(RW) -> observed write -> protect(RX): high confidence."""
    return [
        _event("VirtualAlloc", address=hex(base), size=size,
               protection=PAGE_READWRITE),
        _event("WriteProcessMemory", address=hex(base), size=size,
               target_handle="0xffffffffffffffff"),
        _event("VirtualProtect", address=hex(base), size=size,
               new_protection=PAGE_EXECUTE_READ),
    ]


class _MemoryBackend:
    """Serves a sparse memory image: {base: bytes} regions."""

    def __init__(self, regions, fail_bases=()):
        self.regions = regions
        self.fail_bases = set(fail_bases)
        self.calls = []

    def read_memory_bytes(self, address, size):
        self.calls.append((address, size))
        for base, data in self.regions.items():
            if base <= address < base + len(data):
                if base in self.fail_bases:
                    raise DebuggerError("bridge read failed")
                offset = address - base
                return data[offset:offset + size]
        return b""


# ---------------------------------------------------------------------------
# plan_transition_dumps: ranking, skips, truncation
# ---------------------------------------------------------------------------

def test_high_confidence_outranks_medium_and_low_is_skipped():
    events = (
        # Medium: alloc(RW) -> protect(RX), copy not observed.
        [_event("VirtualAlloc", address="0x20000", size=0x2000,
                protection=PAGE_READWRITE),
         _event("VirtualProtect", address="0x20000", size=0x2000,
                new_protection=PAGE_EXECUTE_READ)]
        + _packed_events()
        # Low: unattributed protect (in-place unpacking shape).
        + [_event("VirtualProtect", address="0x30000", size=0x1000,
                  new_protection=PAGE_EXECUTE_READ)])
    plan = plan_transition_dumps(detect_write_execute_transitions(events))
    assert [c["dump_address"] for c in plan["selected"]] == \
        ["0x10000", "0x20000"]
    assert [c["rank"] for c in plan["selected"]] == [1, 2]
    top = plan["selected"][0]
    assert top["confidence"] == "high"
    assert top["candidate_oep"] == "0x10000"
    assert top["dump_size"] == 0x2000
    assert top["dump_truncated"] is False
    assert any("high confidence" in r for r in top["score_reasons"])
    assert any("cover 100%" in r for r in top["score_reasons"])
    assert top["score"] > plan["selected"][1]["score"]
    assert len(plan["skipped"]) == 1
    assert "below min_confidence" in plan["skipped"][0]["reason"]


def test_executed_transition_outranks_merely_protected():
    events = _packed_events(0x10000) + [
        _event("WriteProcessMemory", address="0x40000", size=0x1000,
               target_handle=-1),
        _event("MemoryExecute", address="0x40120"),
    ]
    plan = plan_transition_dumps(detect_write_execute_transitions(events))
    assert plan["selected"][0]["trigger"] == "execute_after_write"
    assert plan["selected"][0]["candidate_oep"] == "0x40120"
    assert any("execute_after_write" in r
               for r in plan["selected"][0]["score_reasons"])


def test_overlapping_regions_dedupe_and_max_dumps_caps():
    events = (_packed_events(0x10000, 0x4000)
              + _packed_events(0x11000, 0x1000)   # inside the first
              + _packed_events(0x50000, 0x1000))
    plan = plan_transition_dumps(detect_write_execute_transitions(events),
                                 max_dumps=1)
    assert len(plan["selected"]) == 1
    reasons = [s["reason"] for s in plan["skipped"]]
    assert any("overlaps higher-ranked" in r for r in reasons)
    assert any("beyond max_dumps=1" in r for r in reasons)


def test_oversized_region_is_truncated_not_skipped():
    plan = plan_transition_dumps(
        detect_write_execute_transitions(_packed_events(0x10000, 0x8000)),
        max_region_size=0x2000)
    candidate = plan["selected"][0]
    assert candidate["dump_size"] == 0x2000
    assert candidate["dump_truncated"] is True
    assert candidate["region"]["size"] == 0x8000


def test_plan_accepts_bare_list_and_rejects_bad_parameters():
    detection = detect_write_execute_transitions(_packed_events())
    plan = plan_transition_dumps(detection["transitions"],
                                 min_confidence="high")
    assert len(plan["selected"]) == 1
    with pytest.raises(ValueError, match="min_confidence"):
        plan_transition_dumps([], min_confidence="certain")
    with pytest.raises(ValueError, match="max_dumps"):
        plan_transition_dumps([], max_dumps=0)
    with pytest.raises(ValueError, match="max_region_size"):
        plan_transition_dumps([], max_region_size=16)


# ---------------------------------------------------------------------------
# dump_transition_candidates: dump + carve through a fake backend
# ---------------------------------------------------------------------------

def test_dump_and_carve_top_candidate(tmp_path):
    pe = make_samples.build_min_pe()
    image = pe + b"\x00" * (0x2000 - len(pe))
    backend = _MemoryBackend({0x10000: image})
    result = dump_transition_candidates(backend, _packed_events(),
                                        tmp_path)
    assert result["ok"] is True
    assert result["partial"] is False
    assert result["dumped_count"] == 1
    assert result["carved_count"] == 1
    entry = result["dumps"][0]
    assert entry["rank"] == 1
    assert entry["dump"]["address"] == "0x10000"
    assert entry["dump"]["written_size"] == 0x2000
    assert entry["dump"]["sha256"] == hashlib.sha256(image).hexdigest()
    assert Path(entry["dump"]["path"]).is_file()
    assert entry["carved"][0]["offset"] == 0
    assert entry["carved"][0]["sha256"] == \
        hashlib.sha256(pe).hexdigest()
    # Metadata only: no sample bytes anywhere in the result.
    assert image[:64] not in repr(result).encode()


def test_no_qualifying_transition_is_structured_not_empty(tmp_path):
    backend = _MemoryBackend({})
    events = [_event("MemoryWrite", address="0x10000", size=0x100),
              _event("VirtualProtect", address="0x30000", size=0x1000,
                     new_protection=PAGE_EXECUTE_READ)]  # low only
    result = dump_transition_candidates(backend, events, tmp_path)
    assert result["ok"] is True
    assert result["dumps"] == []
    assert result["dumped_count"] == 0
    assert "no write->execute transition" in result["note"]
    # What was seen is still reported for the analyst.
    assert result["detection"]["written_ranges"][0]["start"] == "0x10000"
    assert len(result["detection"]["transitions"]) == 1
    assert backend.calls == []  # nothing dumped speculatively


def test_one_failed_dump_does_not_abort_the_rest(tmp_path):
    pe = make_samples.build_min_pe()
    image = pe + b"\x00" * (0x1000 - len(pe))
    backend = _MemoryBackend({0x10000: image, 0x50000: image},
                             fail_bases={0x10000})
    events = _packed_events(0x10000, 0x1000) \
        + _packed_events(0x50000, 0x1000)
    result = dump_transition_candidates(backend, events, tmp_path)
    assert result["ok"] is True
    assert result["partial"] is True
    assert result["dumped_count"] == 1
    failed = [d for d in result["dumps"] if not d["ok"]]
    assert len(failed) == 1
    assert "bridge read failed" in failed[0]["error"]


def test_all_dumps_failing_is_not_ok(tmp_path):
    backend = _MemoryBackend({0x10000: b"\x00" * 0x1000},
                             fail_bases={0x10000})
    result = dump_transition_candidates(
        backend, _packed_events(0x10000, 0x1000), tmp_path)
    assert result["ok"] is False
    assert result["dumped_count"] == 0
    assert result["carved_count"] == 0
