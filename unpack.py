"""Unpacking helpers: pe-sieve integration and pure-Python PE carving.

Nothing in this module returns sample/dump bytes to the caller: carved
PEs and memory dumps are written to the artifacts directory on the
analysis host and only metadata (path, offsets, sizes, hashes) is
returned.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from debugger.base import (MAX_READ_MEMORY, DebuggerBackend,
                           DebuggerError, parse_address)

_KNOWN_MACHINES = {0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64, 0x0200}


# ---------------------------------------------------------------------------
# PE carving (pure Python; unit-tested)
# ---------------------------------------------------------------------------

def _parse_pe_at(data: bytes, offset: int) -> dict | None:
    """If a plausible PE starts at `offset`, return {offset, size,
    sections} describing its on-disk image; else None."""
    if offset + 0x40 > len(data) or data[offset:offset + 2] != b"MZ":
        return None
    (e_lfanew,) = struct.unpack_from("<I", data, offset + 0x3C)
    if e_lfanew < 0x40 or e_lfanew > 0x1000:
        return None
    pe_off = offset + e_lfanew
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None
    machine, num_sections, _ts, _symtab, _nsyms, opt_size, _chars = \
        struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    if machine not in _KNOWN_MACHINES or not (1 <= num_sections <= 96):
        return None
    sections_off = pe_off + 24 + opt_size
    if sections_off + num_sections * 40 > len(data):
        return None
    end = sections_off + num_sections * 40 - offset  # headers end (file-relative)
    for i in range(num_sections):
        raw_size, raw_ptr = struct.unpack_from("<II", data,
                                               sections_off + i * 40 + 16)
        end = max(end, raw_ptr + raw_size)
    if end <= 0 or offset + end > len(data):
        return None  # truncated image -- do not carve partial PEs silently
    return {"offset": offset, "size": end, "sections": num_sections,
            "machine": machine}


def carve_pe(data: bytes, artifacts_dir: Path) -> list[dict]:
    """Scan `data` for embedded PEs, write each unique one to
    artifacts_dir/'carved'/ and return metadata only."""
    out_dir = Path(artifacts_dir) / "carved"
    out_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []
    seen_hashes: set[str] = set()
    pos = 0
    while True:
        idx = data.find(b"MZ", pos)
        if idx < 0:
            break
        pos = idx + 2
        info = _parse_pe_at(data, idx)
        if info is None:
            continue
        blob = data[idx:idx + info["size"]]
        digest = hashlib.sha256(blob).hexdigest()
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        path = out_dir / f"{digest}.bin"
        if not path.is_file():
            path.write_bytes(blob)
        results.append({
            "offset": idx,
            "size": info["size"],
            "sections": info["sections"],
            "machine": f"0x{info['machine']:04X}",
            "sha256": digest,
            "path": str(path),
        })
        pos = idx + info["size"]  # do not re-scan inside a carved image
    return results


def carve_pe_from_file(file_path: str, artifacts_dir: Path) -> dict:
    """Tool-facing wrapper: carve PEs from a file that already lives in
    the artifacts directory (e.g. a memory dump produced by this server).
    The path is jailed to the artifacts directory."""
    # A non-path file_path (an int / list / dict / bytes / None from
    # a malformed tool call) used to crash Path() with a bare
    # TypeError, while a path outside the jail or a missing file
    # answers with the named ValueError below. Refuse non-paths up
    # front so every wrong-shaped source takes the same ValueError
    # path, mirroring SampleStore.register(); a real Path stays
    # accepted.
    if not isinstance(file_path, (str, os.PathLike)):
        raise ValueError(f"file not found in artifacts: {file_path!r}")
    artifacts_root = Path(artifacts_dir).resolve()
    target = Path(file_path).resolve()
    if target != artifacts_root and artifacts_root not in target.parents:
        raise ValueError("carve_pe source must live inside the artifacts directory")
    if not target.is_file():
        raise ValueError(f"file not found in artifacts: {file_path}")
    carved = carve_pe(target.read_bytes(), artifacts_root)
    return {"ok": True, "source": str(target), "carved_count": len(carved),
            "carved": carved}


# ---------------------------------------------------------------------------
# Write -> execute transition detection (roadmap item 2, milestone 1)
# ---------------------------------------------------------------------------
#
# Pure function over the event stream the bundled
# frida_scripts/memory_write_monitor.js emits (the same {ts, type,
# payload: {api, args}} envelope every Frida script here uses). It
# answers the auto-unpacking question "when did bytes the sample
# wrote become executable, and where?" with evidence, not timing:
#
# * a write (WriteProcessMemory / NtWriteVirtualMemory / MemoryWrite)
#   followed by a protect-to-executable (VirtualProtect[Ex] /
#   NtProtectVirtualMemory / MemoryProtect) overlapping the written
#   range, or by an execute event inside it, is a high-confidence
#   transition;
# * a non-executable allocation later protected executable is the
#   classic VirtualAlloc(RW) -> copy -> VirtualProtect(RX) packer
#   shape and is medium confidence (the copy itself -- memcpy and
#   friends -- is deliberately not hooked, so no write is observed);
# * an executable allocation, or a protect-to-executable with no
#   observed write/allocation behind it (in-place unpacking into an
#   image section looks like this), is low confidence: a candidate
#   for the analyst, never a verdict.
#
# Cross-process writes/protects (a target handle that is not the
# current-process pseudo-handle) are ignored: their addresses belong
# to another process's address space and must not fabricate a
# transition in this one. Malformed events are counted and skipped,
# mirroring summarize_events(); nothing here returns sample bytes.

_WRITE_APIS = {"MemoryWrite", "WriteProcessMemory", "NtWriteVirtualMemory"}
_PROTECT_APIS = {"MemoryProtect", "VirtualProtect", "VirtualProtectEx",
                 "NtProtectVirtualMemory"}
_ALLOC_APIS = {"MemoryAllocate", "VirtualAlloc", "VirtualAllocEx",
               "NtAllocateVirtualMemory"}
_EXECUTE_APIS = {"MemoryExecute"}
# PAGE_EXECUTE / _READ / _READWRITE / _WRITECOPY (low byte; modifier
# bits such as PAGE_GUARD 0x100 sit above it).
_EXECUTE_PROTECTIONS = {0x10, 0x20, 0x40, 0x80}
_SELF_HANDLES = {None, -1, "-1", "0xffffffff", "0xffffffffffffffff"}


def _event_int(value) -> int | None:
    """Parse an address/size/protection from an event: int, or a
    decimal/0x-prefixed string (Frida pointers serialise as hex)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            return None
    return None


def _is_executable(protection) -> bool:
    prot = _event_int(protection)
    return prot is not None and (prot & 0xFF) in _EXECUTE_PROTECTIONS


def _hex(value: int) -> str:
    return f"0x{value:X}"


def _range_dict(start: int, end: int) -> dict:
    return {"start": _hex(start), "end": _hex(end), "size": end - start}


def _merge_written(ranges: list[dict], start: int, end: int,
                   index: int, ts, api: str) -> None:
    """Insert [start, end) into the written-range list, merging
    overlapping/adjacent ranges and keeping the evidence indices."""
    merged = {"start": start, "end": end, "event_indices": [index],
              "apis": {api}, "first_ts": ts, "last_ts": ts}
    kept = []
    for r in ranges:
        if r["start"] <= merged["end"] and merged["start"] <= r["end"]:
            merged["start"] = min(merged["start"], r["start"])
            merged["end"] = max(merged["end"], r["end"])
            merged["event_indices"] = sorted(
                set(merged["event_indices"]) | set(r["event_indices"]))
            merged["apis"] |= r["apis"]
            if merged["first_ts"] is None:
                merged["first_ts"] = r["first_ts"]
            if ts is not None:
                merged["last_ts"] = ts
        else:
            kept.append(r)
    kept.append(merged)
    kept.sort(key=lambda r: r["start"])
    ranges[:] = kept


def detect_write_execute_transitions(events) -> dict:
    """Detect write->execute transitions in a Frida event stream.

    `events` is the buffered event list of a Frida session (or any
    iterable of the same envelopes). Returns transitions with the
    trigger, confidence, overlapping ranges, candidate OEP and the
    event indices that support each claim, plus the merged written
    ranges still tracked at the end. An empty/benign stream yields
    an empty transition list -- no chain without evidence.
    """
    written: list[dict] = []
    allocations: list[dict] = []
    transitions: list[dict] = []
    by_key: dict[tuple, dict] = {}
    counts = {"events_seen": 0, "write_events": 0, "protect_events": 0,
              "alloc_events": 0, "execute_events": 0,
              "ignored_events": 0}

    def emit(trigger, confidence, start, end, index, ts, evidence,
             overlaps, candidate_oep, basis):
        key = (trigger, start, end)
        existing = by_key.get(key)
        if existing is not None:
            existing["repeat_count"] += 1
            existing["last_event_index"] = index
            existing["last_ts"] = ts
            return
        transition = {
            "trigger": trigger,
            "confidence": confidence,
            "region": _range_dict(start, end),
            "overlaps": [_range_dict(s, e) for s, e in overlaps],
            "written_bytes": sum(e - s for s, e in overlaps)
                             if confidence == "high" else None,
            "candidate_oep": _hex(candidate_oep),
            "candidate_oep_basis": basis,
            "evidence_event_indices": sorted(set(evidence)),
            "first_event_index": index,
            "last_event_index": index,
            "first_ts": ts,
            "last_ts": ts,
            "repeat_count": 1,
        }
        by_key[key] = transition
        transitions.append(transition)

    def overlaps_of(ranges, start, end):
        out = []
        for r in ranges:
            s, e = max(start, r["start"]), min(end, r["end"])
            if s < e:
                out.append((s, e, r))
        return out

    for index, event in enumerate(events or []):
        counts["events_seen"] += 1
        payload = event.get("payload") if isinstance(event, dict) else None
        api = payload.get("api") if isinstance(payload, dict) else None
        args = payload.get("args") if isinstance(payload, dict) else None
        if not isinstance(api, str) or not isinstance(args, dict):
            counts["ignored_events"] += 1
            continue
        if api not in _WRITE_APIS | _PROTECT_APIS | _ALLOC_APIS \
                | _EXECUTE_APIS:
            continue  # other monitors' events are not malformed
        handle = args.get("target_handle")
        if isinstance(handle, str):
            handle = handle.strip().lower()
        if handle not in _SELF_HANDLES:
            counts["ignored_events"] += 1
            continue
        address = _event_int(args.get("address", args.get("base_address")))
        size = _event_int(args.get("size", args.get("length")))
        ts = event.get("ts") if isinstance(event.get("ts"), str) else None
        if address is None or address < 0:
            counts["ignored_events"] += 1
            continue

        if api in _WRITE_APIS:
            if size is None or size <= 0:
                counts["ignored_events"] += 1
                continue
            counts["write_events"] += 1
            _merge_written(written, address, address + size, index, ts, api)
        elif api in _ALLOC_APIS:
            if size is None or size <= 0:
                counts["ignored_events"] += 1
                continue
            counts["alloc_events"] += 1
            executable = _is_executable(args.get("protection"))
            allocations.append({"start": address, "end": address + size,
                                "executable": executable,
                                "event_indices": [index]})
            if executable:
                hits = overlaps_of(written, address, address + size)
                if hits:
                    emit("executable_allocation", "high", address,
                         address + size, index, ts,
                         [i for _, _, r in hits
                          for i in r["event_indices"]] + [index],
                         [(s, e) for s, e, _ in hits],
                         hits[0][0], "first written byte in the region")
                else:
                    emit("executable_allocation", "low", address,
                         address + size, index, ts, [index],
                         [(address, address + size)], address,
                         "allocation base (no write observed)")
        elif api in _PROTECT_APIS:
            if size is None or size <= 0:
                counts["ignored_events"] += 1
                continue
            counts["protect_events"] += 1
            protection = args.get("new_protection",
                                  args.get("protection"))
            if not _is_executable(protection):
                continue
            end = address + size
            hits = overlaps_of(written, address, end)
            if hits:
                emit("protect_to_executable", "high", address, end,
                     index, ts,
                     [i for _, _, r in hits for i in r["event_indices"]]
                     + [index],
                     [(s, e) for s, e, _ in hits], hits[0][0],
                     "first written byte made executable")
                continue
            alloc_hits = [(s, e, r) for s, e, r in
                          overlaps_of(allocations, address, end)
                          if not r["executable"]]
            if alloc_hits:
                emit("protect_to_executable", "medium", address, end,
                     index, ts,
                     [i for _, _, r in alloc_hits
                      for i in r["event_indices"]] + [index],
                     [(s, e) for s, e, _ in alloc_hits],
                     alloc_hits[0][0],
                     "first byte of the non-executable allocation "
                     "made executable (copy not observed)")
            else:
                emit("protect_to_executable", "low", address, end,
                     index, ts, [index], [(address, end)], address,
                     "region base (no write or allocation observed; "
                     "in-place unpacking looks like this)")
        else:  # execute
            counts["execute_events"] += 1
            hits = overlaps_of(written, address, address + 1)
            if hits:
                emit("execute_after_write", "high", hits[0][2]["start"],
                     hits[0][2]["end"], index, ts,
                     [i for _, _, r in hits for i in r["event_indices"]]
                     + [index],
                     [(r["start"], r["end"]) for _, _, r in hits],
                     address, "executed address inside a written range")

    return {
        "ok": True,
        **counts,
        "written_ranges": [
            {**_range_dict(r["start"], r["end"]),
             "event_indices": r["event_indices"],
             "apis": sorted(r["apis"]),
             "first_ts": r["first_ts"], "last_ts": r["last_ts"]}
            for r in written],
        "transitions": transitions,
        "candidate_oeps": sorted({t["candidate_oep"]
                                  for t in transitions}),
        "note": "Candidates for analyst review, not a verdict: JITs and "
                "installers also write-then-execute. Direct in-process "
                "copies (memcpy) are not hooked, so the classic "
                "alloc(RW) -> copy -> protect(RX) shape reports at "
                "medium confidence.",
    }


# ---------------------------------------------------------------------------
# Candidate-OEP ranking + dump-at-transition (roadmap item 2, milestone 2)
# ---------------------------------------------------------------------------
#
# detect_write_execute_transitions() says *where* something became
# executable; the next step of the loop used to be choreographed by
# hand (pick a transition, dump_memory_region, carve_pe_from_dump,
# repeat for the next candidate). The two functions below close that
# gap without hiding the judgement: plan_transition_dumps() ranks the
# candidates with an explicit, evidence-derived score (every point is
# listed in score_reasons) and decides what would be dumped and what
# is skipped and why; dump_transition_candidates() executes the plan
# through the debugger backend and carves each dump, returning
# metadata only. A stream with no candidate at the requested
# confidence is a structured result carrying what *was* seen
# (written ranges, transitions), never a silent empty dump, and one
# candidate's dump failure does not abort the rest.

_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_CONFIDENCE_SCORE = {"low": 30, "medium": 65, "high": 100}
_TRIGGER_SCORE = {"execute_after_write": 25,
                  "protect_to_executable": 10,
                  "executable_allocation": 0}
DEFAULT_MAX_DUMP_REGION = 16 * 1024 * 1024


def _transition_list(transitions) -> list:
    """Accept the detector's result dict or a bare transition list."""
    if isinstance(transitions, dict):
        items = transitions.get("transitions")
        return items if isinstance(items, list) else []
    if isinstance(transitions, (list, tuple)):
        return list(transitions)
    return []


def plan_transition_dumps(transitions, min_confidence: str = "medium",
                          max_dumps: int = 3,
                          max_region_size: int = DEFAULT_MAX_DUMP_REGION
                          ) -> dict:
    """Rank write->execute transitions as dump candidates.

    Pure function: no backend, no I/O. Scoring is deliberately
    transparent -- confidence dominates, an actually-executed
    transition outranks a merely-protected one, and written-byte
    coverage, page alignment, a sane region size and an in-region
    candidate OEP each add their points with the reason recorded.
    Overlapping regions are de-duplicated in favour of the higher
    ranked candidate (dumping both would carve the same image
    twice); regions larger than `max_region_size` are dumped
    truncated from the region base, where a PE header would sit,
    and flagged as such rather than skipped outright.
    """
    if min_confidence not in _CONFIDENCE_RANK:
        raise ValueError(
            f"invalid min_confidence: {min_confidence!r} "
            f"(expected one of {sorted(_CONFIDENCE_RANK)})")
    try:
        max_dumps = int(max_dumps)
        max_region_size = int(max_region_size)
    except (TypeError, ValueError):
        raise ValueError("max_dumps and max_region_size must be "
                         "integers") from None
    if max_dumps < 1:
        raise ValueError("max_dumps must be at least 1")
    if max_region_size < 0x1000:
        raise ValueError("max_region_size must be at least 4096")

    candidates: list[dict] = []
    skipped: list[dict] = []
    for transition in _transition_list(transitions):
        if not isinstance(transition, dict):
            skipped.append({"transition": transition,
                            "reason": "malformed transition entry"})
            continue
        region = transition.get("region") or {}
        start = _event_int(region.get("start"))
        end = _event_int(region.get("end"))
        confidence = transition.get("confidence")
        base = {
            "trigger": transition.get("trigger"),
            "confidence": confidence,
            "region": region,
            "candidate_oep": transition.get("candidate_oep"),
            "candidate_oep_basis":
                transition.get("candidate_oep_basis"),
            "evidence_event_indices":
                transition.get("evidence_event_indices", []),
            "first_event_index": transition.get("first_event_index"),
            "last_event_index": transition.get("last_event_index"),
        }
        if start is None or end is None or end <= start \
                or confidence not in _CONFIDENCE_RANK:
            skipped.append({**base,
                            "reason": "unusable region or confidence"})
            continue
        if _CONFIDENCE_RANK[confidence] < _CONFIDENCE_RANK[min_confidence]:
            skipped.append({**base, "reason":
                            f"confidence {confidence} below "
                            f"min_confidence {min_confidence}"})
            continue

        size = end - start
        reasons: list[str] = []
        score = _CONFIDENCE_SCORE[confidence]
        reasons.append(f"{confidence} confidence (+{score})")
        trigger_points = _TRIGGER_SCORE.get(transition.get("trigger"), 0)
        if trigger_points:
            score += trigger_points
            reasons.append(f"trigger {transition.get('trigger')} "
                           f"(+{trigger_points})")
        written = transition.get("written_bytes")
        if isinstance(written, int) and written > 0:
            coverage = min(written, size) / size
            points = round(coverage * 20)
            if points:
                score += points
                reasons.append(
                    f"observed writes cover {coverage:.0%} of the "
                    f"region (+{points})")
        repeat = transition.get("repeat_count")
        if isinstance(repeat, int) and repeat > 1:
            points = min(repeat - 1, 5) * 2
            score += points
            reasons.append(f"transition repeated {repeat} times "
                           f"(+{points})")
        if start % 0x1000 == 0:
            score += 5
            reasons.append("page-aligned region base (+5)")
        if 0x1000 <= size <= max_region_size:
            score += 5
            reasons.append("region size within dump budget (+5)")
        oep = _event_int(transition.get("candidate_oep"))
        if oep is not None and start <= oep < end:
            score += 5
            reasons.append("candidate OEP inside the region (+5)")

        candidates.append({
            **base,
            "score": score,
            "score_reasons": reasons,
            "dump_address": _hex(start),
            "dump_size": min(size, max_region_size),
            "dump_truncated": size > max_region_size,
            "_start": start, "_end": end,
        })

    # Highest score first; ties go to the earliest evidence, so the
    # first thing the sample unpacked wins over later noise.
    candidates.sort(key=lambda c: (-c["score"],
                                   c["first_event_index"]
                                   if isinstance(c["first_event_index"],
                                                 int) else 1 << 62))
    selected: list[dict] = []
    for candidate in candidates:
        overlap = next(
            (s for s in selected
             if candidate["_start"] < s["_end"]
             and s["_start"] < candidate["_end"]), None)
        if overlap is not None:
            skipped.append({
                k: v for k, v in candidate.items()
                if not k.startswith("_")} | {
                "reason": "region overlaps higher-ranked candidate "
                          f"at {overlap['dump_address']}"})
            continue
        if len(selected) >= max_dumps:
            skipped.append({
                k: v for k, v in candidate.items()
                if not k.startswith("_")} | {
                "reason": f"beyond max_dumps={max_dumps}"})
            continue
        candidate["rank"] = len(selected) + 1
        selected.append(candidate)
    for candidate in selected:
        candidate.pop("_start")
        candidate.pop("_end")

    return {
        "ok": True,
        "min_confidence": min_confidence,
        "max_dumps": max_dumps,
        "max_region_size": max_region_size,
        "candidate_count": len(selected) + len(skipped),
        "selected": selected,
        "skipped": skipped,
    }


def dump_transition_candidates(backend: DebuggerBackend, events,
                               artifacts_dir: Path,
                               min_confidence: str = "medium",
                               max_dumps: int = 3,
                               max_region_size: int =
                               DEFAULT_MAX_DUMP_REGION) -> dict:
    """Dump + carve the top-ranked transitions in a Frida event stream.

    The deterministic middle of the auto-unpacking loop: detect
    write->execute transitions, rank them (plan_transition_dumps),
    dump each selected region through the debugger backend into
    artifacts/dumps/ and carve embedded PEs into artifacts/carved/.
    Only metadata is returned. Per-candidate failures are structured
    entries, not exceptions; `ok` is False only when candidates were
    selected and every dump failed. Import reconstruction on the
    carved images is the separate `rebuild_pe_imports` step
    (import_rebuild.py, roadmap milestone 3): it needs the
    loaded-module export list, which this Frida-event path does not
    carry.
    """
    detection = detect_write_execute_transitions(events)
    plan = plan_transition_dumps(detection, min_confidence, max_dumps,
                                 max_region_size)
    dumps: list[dict] = []
    for candidate in plan["selected"]:
        entry = {**candidate}
        try:
            dump = dump_memory_region(backend, candidate["dump_address"],
                                      candidate["dump_size"],
                                      artifacts_dir)
        except (DebuggerError, OSError) as exc:
            entry.update({"ok": False, "error": str(exc)})
            dumps.append(entry)
            continue
        entry["dump"] = dump
        if not dump["written_size"]:
            entry.update({"ok": False,
                          "error": "backend returned no bytes for "
                                   "the region"})
            dumps.append(entry)
            continue
        try:
            carved = carve_pe_from_file(dump["path"], artifacts_dir)
            entry.update({"ok": True,
                          "carved_count": carved["carved_count"],
                          "carved": carved["carved"]})
        except (OSError, ValueError) as exc:
            entry.update({"ok": False,
                          "error": f"carve failed: {exc}"})
        dumps.append(entry)

    succeeded = sum(1 for d in dumps if d["ok"])
    result = {
        "ok": not dumps or succeeded > 0,
        "partial": 0 < succeeded < len(dumps),
        "detection": {k: detection[k] for k in
                      ("events_seen", "write_events", "protect_events",
                       "alloc_events", "execute_events",
                       "ignored_events", "written_ranges",
                       "transitions", "candidate_oeps")},
        "plan": plan,
        "dumps": dumps,
        "dumped_count": succeeded,
        "carved_count": sum(d.get("carved_count", 0) for d in dumps),
    }
    if not dumps:
        result["note"] = (
            f"no write->execute transition at or above "
            f"{min_confidence} confidence in the buffered events; "
            "nothing dumped. detection carries what was seen "
            "(written ranges and any lower-confidence transitions).")
    return result


# ---------------------------------------------------------------------------
# Memory dumps via the debugger backend
# ---------------------------------------------------------------------------

def dump_memory_region(backend: DebuggerBackend, address, size: int,
                       artifacts_dir: Path) -> dict:
    """Read a region through the debugger backend (64 KiB chunks) and
    write it to artifacts/dumps/. Returns metadata, never the bytes."""
    addr = parse_address(address)
    try:
        size = int(size)
    except (TypeError, ValueError):
        # Like parse_address() in debugger/base.py: a malformed
        # argument is a DebuggerError, which the server's
        # dump_memory_region wrapper turns into the structured
        # {"ok": False, ...} result; a bare int() used to surface as
        # an unhandled tool error. The same applied to the
        # non-positive check below, which raised ValueError.
        raise DebuggerError(f"invalid size: {size!r}") from None
    if size <= 0:
        raise DebuggerError("size must be positive")
    out_dir = Path(artifacts_dir) / "dumps"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = out_dir / f"dump_{addr:X}_{size}_{stamp}.bin"
    digest = hashlib.sha256()
    written = 0
    with open(path, "wb") as fh:
        remaining = size
        cursor = addr
        while remaining > 0:
            chunk = min(remaining, MAX_READ_MEMORY)
            blob = backend.read_memory_bytes(cursor, chunk)
            if not blob:
                break
            fh.write(blob)
            digest.update(blob)
            written += len(blob)
            cursor += len(blob)
            remaining -= len(blob)
            if len(blob) < chunk:
                break
    return {"ok": True, "path": str(path), "address": f"0x{addr:X}",
            "requested_size": size, "written_size": written,
            "sha256": digest.hexdigest()}


# ---------------------------------------------------------------------------
# pe-sieve integration
# ---------------------------------------------------------------------------

def pe_sieve_scan(pesieve_path: str | None, pid: int,
                  artifacts_dir: Path, timeout: int = 180) -> dict:
    # pe-sieve degrades to structured results for every other failure,
    # so a non-numeric pid does the same instead of crashing the
    # subprocess call below on int() with an unhandled ValueError.
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {"ok": False, "configured": True,
                "error": f"invalid pid: {pid!r}"}
    if not pesieve_path:
        return {"ok": False, "configured": False,
                "error": "pe-sieve is not configured on the analysis host; "
                         "set RELAB_PESIEVE_PATH to the pe-sieve executable"}
    exe = Path(pesieve_path)
    if not exe.is_file():
        return {"ok": False, "configured": True,
                "error": f"pe-sieve executable not found at configured path: {pesieve_path}"}
    out_dir = Path(artifacts_dir) / "pe_sieve" / (
        f"pid{pid}_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            [str(exe), "/pid", str(pid), "/json"],
            capture_output=True, text=True, timeout=timeout, cwd=str(out_dir),
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "configured": True,
                "error": f"pe-sieve timed out after {timeout}s"}
    except OSError as exc:
        return {"ok": False, "configured": True, "error": f"failed to run pe-sieve: {exc}"}

    result: dict = {"ok": proc.returncode == 0, "configured": True, "pid": pid,
                    "output_dir": str(out_dir), "returncode": proc.returncode}
    stdout = proc.stdout or ""
    parsed = None
    start = stdout.find("{")
    if start >= 0:
        try:
            parsed = json.loads(stdout[start:])
        except json.JSONDecodeError:
            parsed = None
    if parsed is not None:
        result["scan"] = parsed
    else:
        result["raw_output"] = stdout[:8000]
    if proc.stderr:
        result["stderr"] = proc.stderr[:2000]
    return result
