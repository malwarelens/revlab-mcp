"""Auto-unpacking closed loop: transitions -> dump -> carve -> rebuild.

Roadmap item 2, milestone 4 (first stage). The earlier milestones
landed as separate tools an agent had to choreograph by hand:
``frida_unpack_transitions`` (evidence), ``unpack_dump_transitions``
(ranked dump + carve) and ``rebuild_pe_imports`` (import directory
reconstruction). ``run_auto_unpack`` chains them into one
deterministic sequence over a Frida session's buffered
memory-write-monitor events and the debugger backend, and answers
with a single verdict: how far the loop got (``stage``), the
evidence that triggered it, every per-candidate outcome, and the
best resulting image (rebuilt preferred over merely carved) as
metadata only -- sample bytes never leave the host.

Failure is structured at every stage, never a silent empty result:
no qualifying transition carries what was seen; a dump failure does
not abort the other candidates; a carved image whose imports cannot
be rebuilt (no module list supplied, or a structured refusal from
import_rebuild) is still reported as the best available artifact,
with the reason and the next step named. What this stage does not
do is run the loop against a real packed sample -- that fixture run
on the Windows analysis host (with roadmap item 1, milestone 3)
remains the acceptance proof.
"""

from __future__ import annotations

from pathlib import Path

import import_rebuild
import unpack
from debugger.base import DebuggerBackend


def _as_int(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def _suggested_entry_rva(candidate: dict, carved: dict) -> str | None:
    """Candidate OEP expressed as an RVA into the carved image.

    The carved image sat in the dump at ``carved["offset"]``, so its
    in-memory base was dump_address + offset; an OEP inside the
    dumped region maps to ``oep - base``. This is a suggestion for
    the analyst/disassembler (the image's own AddressOfEntryPoint is
    left untouched), and only reported when the arithmetic is
    unambiguous: OEP known, at or after the image base, and inside
    the region that was actually dumped.
    """
    oep = _as_int(candidate.get("candidate_oep"))
    dump_address = _as_int(candidate.get("dump_address"))
    dump_size = candidate.get("dump_size")
    offset = carved.get("offset")
    if oep is None or dump_address is None \
            or not isinstance(dump_size, int) \
            or not isinstance(offset, int):
        return None
    image_base = dump_address + offset
    if image_base <= oep < dump_address + dump_size:
        return f"0x{oep - image_base:X}"
    return None


def run_auto_unpack(backend: DebuggerBackend, events,
                    artifacts_dir: Path, modules=None,
                    min_confidence: str = "medium",
                    max_dumps: int = 3, min_run: int = 2) -> dict:
    """Run the unpacking loop end to end; metadata-only result.

    ``modules`` is the loaded-module export list rebuild_pe_imports
    consumes; when omitted (or empty) the loop still dumps and
    carves, and reports import reconstruction as skipped with the
    reason, so the caller knows exactly what to supply next.
    Invalid min_confidence / max_dumps / min_run raise ValueError
    from the stage that validates them, mirroring the individual
    tools.
    """
    outcome = unpack.dump_transition_candidates(
        backend, events, artifacts_dir,
        min_confidence=min_confidence, max_dumps=max_dumps)
    dumps = outcome["dumps"]
    have_modules = bool(modules)

    rebuilt: list[dict] = []
    carved_all: list[dict] = []
    for entry in dumps:
        for carved in entry.get("carved", []):
            record = {
                "rank": entry.get("rank"),
                "confidence": entry.get("confidence"),
                "candidate_oep": entry.get("candidate_oep"),
                "suggested_entry_rva":
                    _suggested_entry_rva(entry, carved),
                "carved": carved,
            }
            if not have_modules:
                record["rebuild"] = {
                    "ok": False, "skipped": True,
                    "reason": "no loaded-module export list supplied; "
                              "pass `modules` (as rebuild_pe_imports "
                              "takes) to reconstruct imports",
                }
            else:
                try:
                    record["rebuild"] = \
                        import_rebuild.rebuild_imports_from_file(
                            carved["path"], modules, artifacts_dir,
                            min_run=min_run)
                except ValueError as exc:
                    record["rebuild"] = {"ok": False, "error": str(exc)}
            carved_all.append(record)
            if record["rebuild"].get("ok"):
                rebuilt.append(record)
        if entry.get("carved"):
            entry["images"] = [r for r in carved_all
                               if r["rank"] == entry.get("rank")]

    best = None
    if rebuilt:
        # Most imports resolved wins; ties go to the higher-ranked
        # (earlier, better-evidenced) transition.
        winner = max(rebuilt, key=lambda r: (
            r["rebuild"].get("import_count", 0), -(r["rank"] or 0)))
        best = {
            "kind": "rebuilt",
            "path": winner["rebuild"]["path"],
            "sha256": winner["rebuild"]["sha256"],
            "size": winner["rebuild"]["size"],
            "rank": winner["rank"],
            "confidence": winner["confidence"],
            "candidate_oep": winner["candidate_oep"],
            "suggested_entry_rva": winner["suggested_entry_rva"],
            "import_count": winner["rebuild"].get("import_count"),
            "run_count": winner["rebuild"].get("run_count"),
            "source_carved_sha256": winner["carved"]["sha256"],
        }
    elif carved_all:
        winner = max(carved_all, key=lambda r: (
            -(r["rank"] or 0), r["carved"].get("size", 0)))
        best = {
            "kind": "carved",
            "path": winner["carved"]["path"],
            "sha256": winner["carved"]["sha256"],
            "size": winner["carved"]["size"],
            "rank": winner["rank"],
            "confidence": winner["confidence"],
            "candidate_oep": winner["candidate_oep"],
            "suggested_entry_rva": winner["suggested_entry_rva"],
        }

    dumped = outcome["dumped_count"]
    if not dumps:
        stage = "no_transition"
        note = outcome.get("note")
        next_step = ("keep the memory-write monitor loaded and let "
                     "the sample run, or lower min_confidence if a "
                     "lower-confidence transition was seen")
    elif dumped == 0:
        stage = "dump_failed"
        note = ("every selected region failed to dump; per-candidate "
                "errors are in dumps[]")
        next_step = ("check the debugger session is still attached "
                     "to a live debuggee, then re-run")
    elif not carved_all:
        stage = "dumped_no_carve"
        note = ("regions dumped but no embedded PE carved; the "
                "unpacked image may be headerless or shellcode -- "
                "the raw dumps are in artifacts/dumps/")
        next_step = ("inspect the dump metadata and candidate OEPs; "
                     "consider pe_sieve_scan for hollowed/injected "
                     "images")
    elif rebuilt:
        stage = "rebuilt"
        note = None
        next_step = ("open the rebuilt image in the disassembler; "
                     "suggested_entry_rva is the candidate OEP "
                     "relative to the carved image base")
    elif not have_modules:
        stage = "carved_rebuild_skipped"
        note = ("carved image(s) ready; import reconstruction was "
                "skipped because no module export list was supplied")
        next_step = ("re-run with `modules` from the analysis host, "
                     "or call rebuild_pe_imports on the carved path")
    else:
        stage = "carved_rebuild_refused"
        note = ("carved image(s) ready but import reconstruction "
                "refused every one; per-image reasons are in "
                "dumps[].images[].rebuild")
        next_step = ("check the module export list covers the DLLs "
                     "the sample resolved, or lower min_run")

    partial = bool(outcome["partial"]) or (
        bool(carved_all) and not rebuilt and have_modules) or (
        0 < len(rebuilt) < len(carved_all))
    return {
        "ok": stage not in ("dump_failed",),
        "stage": stage,
        "partial": partial,
        "evidence": {
            "events_seen": outcome["detection"]["events_seen"],
            "transitions": outcome["detection"]["transitions"],
            "candidate_oeps": outcome["detection"]["candidate_oeps"],
            "plan": outcome["plan"],
        },
        "dumps": dumps,
        "dumped_count": dumped,
        "carved_count": len(carved_all),
        "rebuilt_count": len(rebuilt),
        "best": best,
        "note": note,
        "next_step": next_step,
    }
