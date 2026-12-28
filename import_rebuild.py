"""Import reconstruction for dumped PEs (roadmap item 2, milestone 3).

A carved dump usually keeps whatever import table the in-memory image
happened to contain -- often none, because the packer resolved imports
itself and never wrote a directory a disassembler can read. What the
dump *does* contain is the resolved import address table: runs of
pointer-sized slots whose values point at the exports of the DLLs the
process had loaded. This module turns that evidence back into an
import directory:

* :func:`scan_iat` is a pure function over the image bytes and a
  loaded-module list (name, base, exports) as reported by the
  debugger/Frida on the analysis host. It finds aligned pointer slots
  whose value is exactly a known export address, groups consecutive
  same-DLL slots into IAT runs, and reports isolated pointers,
  ambiguous targets (one address claimed by two exports) and
  in-module pointers that match no export separately instead of
  guessing at them.
* :func:`rebuild_import_directory` appends a new ``.rimp`` section
  holding import descriptors, import lookup tables and hint/name
  entries for the qualifying runs, points the import data directory
  at it, and returns the rebuilt image. Each descriptor's
  ``FirstThunk`` is the original slot run, so the loader (and
  Ghidra) associates the names with the slots the code actually
  calls through. When the headers have no room for one more section
  header, or the image carries a certificate table that appending
  would corrupt, it refuses with a structured reason and the scan
  results -- it never overwrites existing section data to make room.
* :func:`rebuild_imports_from_file` is the tool-facing wrapper: the
  source is jailed to the artifacts directory, the rebuilt image is
  written to ``artifacts/rebuilt/`` and only metadata is returned.
  Sample bytes never leave the analysis host.

Nothing here executes the image or resolves forwarded exports; an
export address that is really a forwarder string in the source DLL
is indistinguishable from a function address in a module list, and
the real-host packed-fixture run (roadmap item 1, milestone 3) is
still what validates this against a live dump.
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

_MAX_UNRESOLVED_REPORTED = 100


# ---------------------------------------------------------------------------
# PE header parsing (only what reconstruction needs)
# ---------------------------------------------------------------------------

def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _is_power_of_two(value: int) -> bool:
    return value > 0 and value & (value - 1) == 0


class _PeImage:
    """Parsed header facts for a PE32/PE32+ image held in memory."""

    def __init__(self, data: bytes):
        if not isinstance(data, (bytes, bytearray)) or len(data) < 0x40 \
                or data[:2] != b"MZ":
            raise ValueError("not a PE image (missing MZ header)")
        self.data = bytes(data)
        (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
        if e_lfanew < 0x40 or e_lfanew + 24 > len(data) \
                or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("not a PE image (missing PE signature)")
        self.pe_off = e_lfanew
        (self.machine, self.num_sections, _ts, _symtab, _nsyms,
         self.opt_size, _chars) = struct.unpack_from(
            "<HHIIIHH", data, e_lfanew + 4)
        self.opt_off = e_lfanew + 24
        if not (1 <= self.num_sections <= 96) \
                or self.opt_off + self.opt_size > len(data) \
                or self.opt_size < 96:
            raise ValueError("not a PE image (implausible optional header)")
        (magic,) = struct.unpack_from("<H", data, self.opt_off)
        if magic == 0x10B:
            self.is_64 = False
            (self.image_base,) = struct.unpack_from(
                "<I", data, self.opt_off + 28)
            self.num_rva_off = self.opt_off + 92
            self.dirs_off = self.opt_off + 96
        elif magic == 0x20B:
            self.is_64 = True
            (self.image_base,) = struct.unpack_from(
                "<Q", data, self.opt_off + 24)
            self.num_rva_off = self.opt_off + 108
            self.dirs_off = self.opt_off + 112
        else:
            raise ValueError(f"unsupported optional-header magic 0x{magic:X}")
        if self.dirs_off + 16 > self.opt_off + self.opt_size:
            raise ValueError("optional header too small for an import "
                             "data directory")
        (self.section_alignment,) = struct.unpack_from(
            "<I", data, self.opt_off + 32)
        (self.file_alignment,) = struct.unpack_from(
            "<I", data, self.opt_off + 36)
        (self.size_of_image,) = struct.unpack_from(
            "<I", data, self.opt_off + 56)
        (self.size_of_headers,) = struct.unpack_from(
            "<I", data, self.opt_off + 60)
        (self.num_rva_and_sizes,) = struct.unpack_from(
            "<I", data, self.num_rva_off)
        if self.num_rva_and_sizes < 2:
            raise ValueError("image declares no import data directory slot")
        self.sections_off = self.opt_off + self.opt_size
        if self.sections_off + self.num_sections * 40 > len(data):
            raise ValueError("section table runs past the end of the image")
        self.sections = []
        for i in range(self.num_sections):
            off = self.sections_off + i * 40
            name = bytes(data[off:off + 8]).split(b"\x00", 1)[0]
            vsize, va, raw_size, raw_ptr = struct.unpack_from(
                "<IIII", data, off + 8)
            self.sections.append({
                "name": name.decode("ascii", "replace"),
                "virtual_size": vsize, "virtual_address": va,
                "raw_size": raw_size, "raw_ptr": raw_ptr,
            })
        self.import_dir = self._directory(1)
        self.certificate_dir = self._directory(4)

    def _directory(self, index: int) -> tuple[int, int]:
        if index >= self.num_rva_and_sizes:
            return (0, 0)
        off = self.dirs_off + index * 8
        if off + 8 > self.opt_off + self.opt_size:
            return (0, 0)
        rva, size = struct.unpack_from("<II", self.data, off)
        return (rva, size)

    @property
    def ptr_size(self) -> int:
        return 8 if self.is_64 else 4

    @property
    def ordinal_flag(self) -> int:
        return 1 << 63 if self.is_64 else 1 << 31


def _parse(data: bytes) -> _PeImage:
    return _PeImage(data)


# ---------------------------------------------------------------------------
# Loaded-module normalisation
# ---------------------------------------------------------------------------

def _as_int(value) -> int | None:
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


def _normalise_modules(modules) -> tuple[list[dict], dict, list[str]]:
    """Validate the caller-supplied module list.

    Returns (modules, export_by_address, warnings). Each export is
    {module, name, ordinal, address}; an address claimed by two
    different exports maps to None in export_by_address (ambiguous --
    reported, never guessed).
    """
    if not isinstance(modules, (list, tuple)):
        raise ValueError("modules must be a list of "
                         "{name, base, exports} objects")
    warnings: list[str] = []
    normalised: list[dict] = []
    by_address: dict[int, dict | None] = {}
    for entry in modules:
        if not isinstance(entry, dict):
            warnings.append(f"skipped non-object module entry: {entry!r}")
            continue
        raw_name = entry.get("name") or entry.get("dll") \
            or entry.get("module") or entry.get("path")
        if not isinstance(raw_name, str) or not raw_name.strip():
            warnings.append("skipped module without a name")
            continue
        name = raw_name.replace("\\", "/").rsplit("/", 1)[-1].strip()
        try:
            name.encode("ascii")
        except UnicodeEncodeError:
            warnings.append(f"skipped module with non-ASCII name: {name!r}")
            continue
        base = _as_int(entry.get("base", entry.get(
            "base_address", entry.get("address",
                                      entry.get("image_base")))))
        if base is None or base < 0:
            warnings.append(f"skipped module {name}: no usable base address")
            continue
        size = _as_int(entry.get("size", entry.get("image_size")))
        module = {"name": name, "base": base,
                  "size": size if size and size > 0 else None,
                  "exports": []}
        exports = entry.get("exports")
        if not isinstance(exports, (list, tuple)):
            warnings.append(f"module {name} carries no export list; "
                            "its slots cannot be named")
            exports = []
        for exp in exports:
            if not isinstance(exp, dict):
                continue
            exp_name = exp.get("name")
            if exp_name is not None:
                if not isinstance(exp_name, str) or not exp_name:
                    exp_name = None
                else:
                    try:
                        exp_name.encode("ascii")
                    except UnicodeEncodeError:
                        warnings.append(
                            f"skipped non-ASCII export name in {name}")
                        exp_name = None
            ordinal = _as_int(exp.get("ordinal"))
            if ordinal is not None and not (0 < ordinal < 0x10000):
                ordinal = None
            if exp_name is None and ordinal is None:
                continue  # nothing to write into a lookup table
            address = _as_int(exp.get("address", exp.get("va")))
            if address is None:
                rva = _as_int(exp.get("rva"))
                if rva is None or rva < 0:
                    continue
                address = base + rva
            record = {"module": name, "name": exp_name,
                      "ordinal": ordinal, "address": address}
            module["exports"].append(record)
            existing = by_address.get(address, record)
            if existing is not record and existing is not None and (
                    existing["module"].lower() != name.lower()
                    or existing["name"] != exp_name
                    or existing["ordinal"] != ordinal):
                by_address[address] = None  # ambiguous
            else:
                by_address[address] = existing
        normalised.append(module)
    return normalised, by_address, warnings


# ---------------------------------------------------------------------------
# IAT scan
# ---------------------------------------------------------------------------

def scan_iat(data: bytes, modules, min_run: int = 2) -> dict:
    """Find resolved-IAT slot runs in `data` against `modules`.

    Pure: no I/O, no sample bytes in the result. A slot qualifies
    when its aligned pointer value is exactly a known export
    address; consecutive same-DLL slots form a run, and runs shorter
    than `min_run` are reported as isolated pointers (a lone pointer
    into a DLL is as likely a vtable or callback as an import, so
    the default requires a run of at least two). Pointers into a
    module's range that match no export are counted as unresolved --
    evidence the module list is incomplete, not material for a
    fabricated import.
    """
    try:
        min_run = int(min_run)
    except (TypeError, ValueError):
        raise ValueError("min_run must be an integer") from None
    if min_run < 1:
        raise ValueError("min_run must be at least 1")
    pe = _parse(data)
    mods, by_address, warnings = _normalise_modules(modules)
    ptr = pe.ptr_size
    fmt = "<Q" if pe.is_64 else "<I"

    slots: list[dict] = []
    ambiguous: list[dict] = []
    unresolved: list[dict] = []
    unresolved_count = 0
    for section in pe.sections:
        raw_ptr, raw_size = section["raw_ptr"], section["raw_size"]
        if raw_ptr == 0 or raw_size == 0:
            continue
        start = raw_ptr
        end = min(raw_ptr + raw_size, len(data))
        # First slot whose RVA is pointer-aligned.
        rva0 = section["virtual_address"]
        start += (-rva0) % ptr
        for off in range(start, end - ptr + 1, ptr):
            (value,) = struct.unpack_from(fmt, data, off)
            if value == 0:
                continue
            rva = rva0 + (off - raw_ptr)
            if value in by_address:
                record = by_address[value]
                slot = {"slot_rva": f"0x{rva:X}", "_rva": rva,
                        "section": section["name"],
                        "target": f"0x{value:X}"}
                if record is None:
                    ambiguous.append(slot)
                else:
                    slots.append({**slot, "module": record["module"],
                                  "name": record["name"],
                                  "ordinal": record["ordinal"]})
                continue
            for module in mods:
                if module["size"] and module["base"] < value \
                        < module["base"] + module["size"]:
                    unresolved_count += 1
                    if len(unresolved) < _MAX_UNRESOLVED_REPORTED:
                        unresolved.append({
                            "slot_rva": f"0x{rva:X}",
                            "section": section["name"],
                            "target": f"0x{value:X}",
                            "module": module["name"],
                            "target_rva": f"0x{value - module['base']:X}",
                        })
                    break

    slots.sort(key=lambda s: s["_rva"])
    runs: list[dict] = []
    for slot in slots:
        if runs and slot["module"].lower() == runs[-1]["module"].lower() \
                and slot["_rva"] == runs[-1]["_end_rva"]:
            runs[-1]["imports"].append(slot)
            runs[-1]["_end_rva"] = slot["_rva"] + ptr
        else:
            runs.append({"module": slot["module"],
                         "section": slot["section"],
                         "_start_rva": slot["_rva"],
                         "_end_rva": slot["_rva"] + ptr,
                         "imports": [slot]})
    selected, isolated = [], []
    for run in runs:
        public = {
            "module": run["module"],
            "section": run["section"],
            "iat_rva": f"0x{run['_start_rva']:X}",
            "slot_count": len(run["imports"]),
            "imports": [{k: v for k, v in s.items()
                         if not k.startswith("_")}
                        for s in run["imports"]],
        }
        (selected if len(run["imports"]) >= min_run
         else isolated).append(public)

    return {
        "ok": True,
        "is_64": pe.is_64,
        "image_base": f"0x{pe.image_base:X}",
        "existing_import_directory": (
            {"rva": f"0x{pe.import_dir[0]:X}", "size": pe.import_dir[1]}
            if pe.import_dir[0] else None),
        "min_run": min_run,
        "modules_considered": [
            {"name": m["name"], "base": f"0x{m['base']:X}",
             "size": m["size"], "export_count": len(m["exports"])}
            for m in mods],
        "runs": selected,
        "run_count": len(selected),
        "import_count": sum(r["slot_count"] for r in selected),
        "isolated_pointers": isolated,
        "ambiguous_pointers": [
            {k: v for k, v in s.items() if not k.startswith("_")}
            for s in ambiguous],
        "unresolved_in_module_count": unresolved_count,
        "unresolved_in_module": unresolved,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Import-directory rebuild
# ---------------------------------------------------------------------------

def _build_import_blob(pe: _PeImage, runs: list[dict],
                       new_rva: int) -> bytes:
    """Descriptors + lookup tables + names for `runs`, laid out to
    sit at `new_rva`. FirstThunk of each descriptor is the original
    slot run; OriginalFirstThunk is the lookup table built here."""
    ptr = pe.ptr_size
    fmt = "<Q" if pe.is_64 else "<I"
    descriptor_size = (len(runs) + 1) * 20
    ilt_offsets = []
    cursor = descriptor_size
    for run in runs:
        ilt_offsets.append(cursor)
        cursor += (run["slot_count"] + 1) * ptr
    name_offsets: dict[str, int] = {}
    for run in runs:
        key = run["module"].lower()
        if key not in name_offsets:
            name_offsets[key] = cursor
            cursor += len(run["module"].encode("ascii")) + 1
    hint_offsets: list[list[int | None]] = []
    for run in runs:
        offsets = []
        for imp in run["imports"]:
            if imp["name"] is None:
                offsets.append(None)
                continue
            cursor = _align_up(cursor, 2)
            offsets.append(cursor)
            cursor += 2 + len(imp["name"].encode("ascii")) + 1
        hint_offsets.append(offsets)

    blob = bytearray(cursor)
    for i, run in enumerate(runs):
        struct.pack_into(
            "<IIIII", blob, i * 20,
            new_rva + ilt_offsets[i],          # OriginalFirstThunk
            0,                                  # TimeDateStamp
            0xFFFFFFFF,                         # ForwarderChain
            new_rva + name_offsets[run["module"].lower()],
            int(run["iat_rva"], 16))            # FirstThunk: real slots
        for j, imp in enumerate(run["imports"]):
            if imp["name"] is not None:
                value = new_rva + hint_offsets[i][j]
            else:
                value = pe.ordinal_flag | imp["ordinal"]
            struct.pack_into(fmt, blob, ilt_offsets[i] + j * ptr, value)
    for run in runs:
        off = name_offsets[run["module"].lower()]
        encoded = run["module"].encode("ascii")
        blob[off:off + len(encoded)] = encoded
    for i, run in enumerate(runs):
        for imp, off in zip(run["imports"], hint_offsets[i]):
            if off is None:
                continue
            encoded = imp["name"].encode("ascii")
            struct.pack_into("<H", blob, off, 0)  # hint: unknown
            blob[off + 2:off + 2 + len(encoded)] = encoded
    return bytes(blob)


def rebuild_import_directory(data: bytes, modules,
                             min_run: int = 2) -> dict:
    """Scan `data` and return a rebuilt image with an import directory.

    The result carries the scan report either way; on success it
    also carries ``image`` (bytes -- internal callers only, the
    tool-facing wrapper strips it). Refusals are structured:
    ``ok`` False with a ``reason`` of ``no_iat_candidates``,
    ``no_header_slack``, ``certificate_table_present`` or
    ``implausible_alignment``, and no image.
    """
    pe = _parse(data)
    scan = scan_iat(data, modules, min_run=min_run)
    result = {**scan, "rebuilt": False}
    runs = scan["runs"]
    if not runs:
        result.update({"ok": False, "reason": "no_iat_candidates",
                       "error": "no run of resolved import slots at or "
                                f"above min_run={min_run} matched the "
                                "supplied module exports; nothing rebuilt"})
        return result
    if pe.certificate_dir[1]:
        result.update({"ok": False, "reason": "certificate_table_present",
                       "error": "image carries a certificate table; "
                                "appending a section would corrupt the "
                                "signature layout, so nothing was rebuilt"})
        return result
    if not (_is_power_of_two(pe.section_alignment)
            and _is_power_of_two(pe.file_alignment)
            and 0x200 <= pe.file_alignment <= 0x10000):
        result.update({"ok": False, "reason": "implausible_alignment",
                       "error": "section/file alignment in the optional "
                                "header is not usable for appending a "
                                "section; nothing rebuilt"})
        return result
    header_end = pe.sections_off + pe.num_sections * 40
    first_raw = min((s["raw_ptr"] for s in pe.sections if s["raw_ptr"]),
                    default=len(data))
    slack_limit = min(pe.size_of_headers or len(data), first_raw,
                      len(data))
    if header_end + 40 > slack_limit:
        result.update({"ok": False, "reason": "no_header_slack",
                       "error": "no room in the headers for one more "
                                "section header (section table ends at "
                                f"0x{header_end:X}, headers/raw data "
                                f"bound it at 0x{slack_limit:X}); the "
                                "scan results above are still usable"})
        return result

    section_end = max(
        (s["virtual_address"] + max(s["virtual_size"], s["raw_size"])
         for s in pe.sections), default=0)
    new_rva = _align_up(max(section_end, pe.size_of_image),
                        pe.section_alignment)
    blob = _build_import_blob(pe, runs, new_rva)
    raw_ptr = _align_up(len(data), pe.file_alignment)
    raw_size = _align_up(len(blob), pe.file_alignment)

    image = bytearray(data)
    image.extend(b"\x00" * (raw_ptr - len(image)))
    image.extend(blob)
    image.extend(b"\x00" * (raw_size - len(blob)))

    existing_names = {s["name"].lower() for s in pe.sections}
    section_name = b".rimp" if ".idata" in existing_names else b".idata"
    hdr = bytearray(40)
    hdr[:len(section_name)] = section_name
    struct.pack_into("<IIII", hdr, 8, len(blob), new_rva, raw_size,
                     raw_ptr)
    # INITIALIZED_DATA | READ | WRITE: lookup tables are read by the
    # loader; write keeps debuggers from faulting on bound fixups.
    struct.pack_into("<I", hdr, 36, 0xC0000040)
    image[header_end:header_end + 40] = hdr
    struct.pack_into("<H", image, pe.pe_off + 6, pe.num_sections + 1)
    struct.pack_into("<I", image, pe.opt_off + 56,
                     new_rva + _align_up(len(blob), pe.section_alignment))
    struct.pack_into("<I", image, pe.opt_off + 64, 0)  # stale checksum
    struct.pack_into("<II", image, pe.dirs_off + 1 * 8, new_rva, len(blob))
    if pe.num_rva_and_sizes > 11:  # bound imports describe the old table
        struct.pack_into("<II", image, pe.dirs_off + 11 * 8, 0, 0)
    if pe.num_rva_and_sizes > 12:  # IAT directory spans the real slots
        first = min(int(r["iat_rva"], 16) for r in runs)
        last = max(int(r["iat_rva"], 16) + r["slot_count"] * pe.ptr_size
                   for r in runs)
        struct.pack_into("<II", image, pe.dirs_off + 12 * 8,
                         first, last - first)

    result.update({
        "ok": True,
        "rebuilt": True,
        "image": bytes(image),
        "new_section": {"name": section_name.decode(),
                        "rva": f"0x{new_rva:X}",
                        "virtual_size": len(blob),
                        "raw_ptr": raw_ptr, "raw_size": raw_size},
        "import_directory": {"rva": f"0x{new_rva:X}", "size": len(blob)},
        "replaced_existing_import_directory":
            bool(pe.import_dir[0]),
    })
    return result


# ---------------------------------------------------------------------------
# Tool-facing wrapper (artifacts jail, metadata only)
# ---------------------------------------------------------------------------

def rebuild_imports_from_file(file_path: str, modules,
                              artifacts_dir: Path,
                              min_run: int = 2) -> dict:
    """Rebuild imports on a carved PE inside the artifacts directory.

    Writes the rebuilt image to artifacts/rebuilt/<sha256>.bin and
    returns metadata plus the scan report -- never image bytes. A
    refusal (no candidates, no header slack, certificate table)
    returns the structured scan result with ``ok`` False and writes
    nothing.
    """
    if not isinstance(file_path, (str, os.PathLike)):
        raise ValueError(f"file not found in artifacts: {file_path!r}")
    artifacts_root = Path(artifacts_dir).resolve()
    target = Path(file_path).resolve()
    if target != artifacts_root and artifacts_root not in target.parents:
        raise ValueError("rebuild_pe_imports source must live inside "
                         "the artifacts directory")
    if not target.is_file():
        raise ValueError(f"file not found in artifacts: {file_path}")
    data = target.read_bytes()
    outcome = rebuild_import_directory(data, modules, min_run=min_run)
    image = outcome.pop("image", None)
    outcome["source"] = str(target)
    outcome["source_sha256"] = hashlib.sha256(data).hexdigest()
    if image is None:
        return outcome
    out_dir = artifacts_root / "rebuilt"
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(image).hexdigest()
    path = out_dir / f"{digest}.bin"
    if not path.is_file():
        path.write_bytes(image)
    outcome.update({"path": str(path), "sha256": digest,
                    "size": len(image)})
    return outcome
