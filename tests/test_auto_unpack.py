"""Unit tests for the auto_unpack closed loop (auto_unpack.py).

Roadmap item 2, milestone 4 (first stage): one deterministic
sequence -- write->execute transition evidence, ranked dump, PE
carve, import reconstruction -- ending in a single stage verdict
and a best-image pointer, with structured outcomes when the loop
stops early (no transition, no module list, rebuild refusal).
Fixtures are synthetic: a fake debugger backend serves a region
holding a make_samples PE32 with resolved IAT slots planted, and
the Frida event stream is hand-built. No real packed sample or
Windows host is involved; that fixture run remains pending.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import make_samples  # noqa: E402
from auto_unpack import run_auto_unpack  # noqa: E402
from debugger.base import DebuggerError  # noqa: E402

BASE = 0x10000
KERNEL32 = 0x76000000
MODULES = [
    {"name": "KERNEL32.dll", "base": KERNEL32, "size": 0x100000,
     "exports": [
         {"name": "CreateFileW", "rva": 0x1100},
         {"name": "VirtualAlloc", "rva": 0x1200},
         {"name": "WriteFile", "rva": 0x1300},
     ]},
]


def _event(api, **args):
    return {"ts": "2026-12-29T00:00:00+00:00", "type": "send",
            "payload": {"api": api, "args": args, "tid": 1}}


def _packed_events(base=BASE, size=0x2000):
    """alloc(RW) -> write -> protect(RX) -> execute at base+0x1000."""
    return [
        _event("VirtualAlloc", address=hex(base), size=size,
               protection=0x04),
        _event("WriteProcessMemory", address=hex(base), size=size,
               target_handle="0xffffffffffffffff"),
        _event("VirtualProtect", address=hex(base), size=size,
               new_protection=0x20),
        _event("MemoryExecute", address=hex(base + 0x1000)),
    ]


def _region_with_pe() -> bytes:
    """0x2000-byte region: PE32 at offset 0 with a 3-slot resolved
    KERNEL32 IAT run planted in .data (raw 0x400)."""
    image = bytearray(make_samples.build_min_pe())
    for i, rva in enumerate((0x1100, 0x1200, 0x1300)):
        struct.pack_into("<I", image, 0x400 + i * 4, KERNEL32 + rva)
    region = bytes(image) + b"\x00" * (0x2000 - len(image))
    return region


class _MemoryBackend:
    def __init__(self, regions, fail=False):
        self.regions = regions
        self.fail = fail

    def read_memory_bytes(self, address, size):
        if self.fail:
            raise DebuggerError("bridge read failed")
        for base, data in self.regions.items():
            if base <= address < base + len(data):
                offset = address - base
                return data[offset:offset + size]
        return b""


def test_full_loop_rebuilds_and_points_at_best_image(tmp_path):
    backend = _MemoryBackend({BASE: _region_with_pe()})
    result = run_auto_unpack(backend, _packed_events(), tmp_path,
                             modules=MODULES)
    assert result["ok"] is True
    assert result["stage"] == "rebuilt"
    assert result["partial"] is False
    assert result["dumped_count"] == 1
    assert result["carved_count"] == 1
    assert result["rebuilt_count"] == 1
    best = result["best"]
    assert best["kind"] == "rebuilt"
    assert best["import_count"] == 3
    assert best["confidence"] == "high"
    # Execute event at BASE+0x1000, image carved at dump offset 0.
    assert best["suggested_entry_rva"] == "0x1000"
    rebuilt = Path(best["path"])
    assert rebuilt.is_file()
    assert hashlib.sha256(rebuilt.read_bytes()).hexdigest() == \
        best["sha256"]
    # Evidence is carried, sample bytes are not.
    assert result["evidence"]["candidate_oeps"]
    assert "image" not in result["dumps"][0]["images"][0]["rebuild"]


def test_no_modules_carves_and_names_the_next_step(tmp_path):
    backend = _MemoryBackend({BASE: _region_with_pe()})
    result = run_auto_unpack(backend, _packed_events(), tmp_path)
    assert result["ok"] is True
    assert result["stage"] == "carved_rebuild_skipped"
    assert result["rebuilt_count"] == 0
    assert result["best"]["kind"] == "carved"
    assert Path(result["best"]["path"]).is_file()
    rebuild = result["dumps"][0]["images"][0]["rebuild"]
    assert rebuild["skipped"] is True
    assert "modules" in result["next_step"]


def test_rebuild_refusal_keeps_carved_best(tmp_path):
    backend = _MemoryBackend({BASE: _region_with_pe()})
    wrong_modules = [{"name": "USER32.dll", "base": 0x77000000,
                      "size": 0x100000,
                      "exports": [{"name": "MessageBoxW",
                                   "rva": 0x2100}]}]
    result = run_auto_unpack(backend, _packed_events(), tmp_path,
                             modules=wrong_modules)
    assert result["ok"] is True
    assert result["stage"] == "carved_rebuild_refused"
    assert result["partial"] is True
    assert result["best"]["kind"] == "carved"
    rebuild = result["dumps"][0]["images"][0]["rebuild"]
    assert rebuild["ok"] is False
    assert rebuild["reason"] == "no_iat_candidates"


def test_no_transition_is_structured_not_empty(tmp_path):
    backend = _MemoryBackend({BASE: _region_with_pe()})
    result = run_auto_unpack(backend, [], tmp_path, modules=MODULES)
    assert result["ok"] is True
    assert result["stage"] == "no_transition"
    assert result["best"] is None
    assert result["dumped_count"] == 0
    assert result["note"]


def test_dump_failure_is_the_only_hard_failure(tmp_path):
    backend = _MemoryBackend({BASE: _region_with_pe()}, fail=True)
    result = run_auto_unpack(backend, _packed_events(), tmp_path,
                             modules=MODULES)
    assert result["ok"] is False
    assert result["stage"] == "dump_failed"
    assert result["best"] is None
    assert result["dumps"][0]["error"]


def test_dump_without_pe_reports_headerless_possibility(tmp_path):
    backend = _MemoryBackend({BASE: b"\x90" * 0x2000})
    result = run_auto_unpack(backend, _packed_events(), tmp_path,
                             modules=MODULES)
    assert result["ok"] is True
    assert result["stage"] == "dumped_no_carve"
    assert result["carved_count"] == 0
    assert result["best"] is None
    assert "pe_sieve" in result["next_step"]
