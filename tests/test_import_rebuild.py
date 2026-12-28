"""Unit tests for import reconstruction (import_rebuild.py).

Roadmap item 2, milestone 3: a carved dump's resolved IAT slots,
matched against the loaded-module export list from the analysis
host, become a real import directory in an appended section. The
fixtures plant resolved slots into synthetic PEs (PE32 from
make_samples, a hand-built PE32+ here) and then parse the rebuilt
image's descriptors back independently -- descriptor fields, lookup
table entries, hint/name strings and the FirstThunk association
with the original slots are all checked against the PE format, not
against the builder's own bookkeeping.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import make_samples  # noqa: E402
from import_rebuild import (  # noqa: E402
    rebuild_import_directory, rebuild_imports_from_file, scan_iat)

KERNEL32 = 0x76000000
USER32 = 0x77000000
WS2 = 0x78000000

MODULES = [
    {"name": "KERNEL32.dll", "base": KERNEL32, "size": 0x100000,
     "exports": [
         {"name": "CreateFileW", "rva": 0x1100},
         {"name": "VirtualAlloc", "rva": 0x1200},
         {"ordinal": 42, "rva": 0x1300},
     ]},
    {"name": r"C:\Windows\System32\USER32.dll", "base": hex(USER32),
     "size": 0x100000,
     "exports": [
         {"name": "MessageBoxW", "address": USER32 + 0x2100},
         {"name": "GetForegroundWindow", "rva": 0x2200},
     ]},
    {"name": "WS2_32.dll", "base": WS2, "size": 0x80000,
     "exports": [{"name": "WSAStartup", "rva": 0x3100}]},
]


def _pe32_with_iat() -> bytes:
    """make_samples PE32 (.data VA 0x2000, raw 0x400) with resolved
    slots: a 3-slot KERNEL32 run (one ordinal-only), a null, a
    2-slot USER32 run, an isolated WS2 pointer, and a pointer into
    KERNEL32 that matches no export."""
    image = bytearray(make_samples.build_min_pe())
    slots = [
        KERNEL32 + 0x1100, KERNEL32 + 0x1200, KERNEL32 + 0x1300, 0,
        USER32 + 0x2100, USER32 + 0x2200, 0,
        WS2 + 0x3100, 0,
        KERNEL32 + 0x9999,
    ]
    for i, value in enumerate(slots):
        struct.pack_into("<I", image, 0x400 + i * 4, value)
    return bytes(image)


def _parse_imports(image: bytes) -> list[dict]:
    """Independently walk the import directory of a rebuilt image."""
    (e_lfanew,) = struct.unpack_from("<I", image, 0x3C)
    num_sections, opt_size = struct.unpack_from(
        "<H", image, e_lfanew + 6)[0], struct.unpack_from(
        "<H", image, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    (magic,) = struct.unpack_from("<H", image, opt)
    is_64 = magic == 0x20B
    dirs = opt + (112 if is_64 else 96)
    import_rva, import_size = struct.unpack_from("<II", image, dirs + 8)
    sections = []
    for i in range(num_sections):
        off = opt + opt_size + i * 40
        name = image[off:off + 8].split(b"\x00")[0].decode()
        vsize, va, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", image, off + 8)
        sections.append((name, va, max(vsize, raw_size), raw_ptr))

    def rva_to_off(rva: int) -> int:
        for _name, va, span, raw_ptr in sections:
            if va <= rva < va + span:
                return raw_ptr + (rva - va)
        raise AssertionError(f"RVA 0x{rva:X} not in any section")

    def cstr(rva: int) -> str:
        off = rva_to_off(rva)
        return image[off:image.index(b"\x00", off)].decode()

    ptr = 8 if is_64 else 4
    fmt = "<Q" if is_64 else "<I"
    ordinal_flag = 1 << (63 if is_64 else 31)
    descriptors = []
    cursor = rva_to_off(import_rva)
    while True:
        oft, _ts, _fwd, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", image, cursor)
        cursor += 20
        if oft == name_rva == first_thunk == 0:
            break
        imports = []
        ilt = rva_to_off(oft)
        while True:
            (value,) = struct.unpack_from(fmt, image, ilt)
            ilt += ptr
            if value == 0:
                break
            if value & ordinal_flag:
                imports.append({"ordinal": value & 0xFFFF})
            else:
                imports.append({"name": cstr(value + 2)})
        descriptors.append({"dll": cstr(name_rva),
                            "first_thunk": first_thunk,
                            "imports": imports,
                            "import_size": import_size,
                            "sections": [s[0] for s in sections]})
    return descriptors


# ---------------------------------------------------------------------------
# scan_iat
# ---------------------------------------------------------------------------

def test_scan_groups_runs_and_reports_the_rest():
    scan = scan_iat(_pe32_with_iat(), MODULES)
    assert scan["ok"] is True
    assert scan["run_count"] == 2
    assert scan["import_count"] == 5
    kernel, user = scan["runs"]
    assert kernel["module"] == "KERNEL32.dll"
    assert kernel["iat_rva"] == "0x2000"
    assert [i["name"] for i in kernel["imports"]] == [
        "CreateFileW", "VirtualAlloc", None]
    assert kernel["imports"][2]["ordinal"] == 42
    # Path-qualified module names are reduced to the DLL name the
    # import directory must carry.
    assert user["module"] == "USER32.dll"
    assert user["iat_rva"] == "0x2010"
    # The lone WS2 pointer is evidence, not an import run.
    assert [r["module"] for r in scan["isolated_pointers"]] == ["WS2_32.dll"]
    # The in-module non-export pointer is unresolved, not fabricated.
    assert scan["unresolved_in_module_count"] == 1
    assert scan["unresolved_in_module"][0]["module"] == "KERNEL32.dll"
    assert scan["ambiguous_pointers"] == []


def test_scan_min_run_one_promotes_isolated_pointer():
    scan = scan_iat(_pe32_with_iat(), MODULES, min_run=1)
    assert scan["run_count"] == 3
    assert scan["import_count"] == 6


def test_scan_ambiguous_export_address_is_never_guessed():
    modules = MODULES + [{"name": "NTDLL.dll", "base": KERNEL32,
                          "size": 0x100000,
                          "exports": [{"name": "RtlAllocateHeap",
                                       "rva": 0x1100}]}]
    scan = scan_iat(_pe32_with_iat(), modules)
    assert len(scan["ambiguous_pointers"]) == 1
    assert scan["ambiguous_pointers"][0]["slot_rva"] == "0x2000"
    # The ambiguous slot breaks the KERNEL32 run; the remaining two
    # slots still form one, starting after it.
    assert scan["runs"][0]["iat_rva"] == "0x2004"
    assert scan["import_count"] == 4


def test_scan_rejects_malformed_inputs():
    with pytest.raises(ValueError, match="not a PE"):
        scan_iat(b"not a pe at all" * 8, MODULES)
    with pytest.raises(ValueError, match="modules must be a list"):
        scan_iat(_pe32_with_iat(), {"name": "KERNEL32.dll"})
    with pytest.raises(ValueError, match="min_run"):
        scan_iat(_pe32_with_iat(), MODULES, min_run=0)


# ---------------------------------------------------------------------------
# rebuild_import_directory
# ---------------------------------------------------------------------------

def test_rebuild_pe32_produces_parseable_import_directory():
    original = _pe32_with_iat()
    outcome = rebuild_import_directory(original, MODULES)
    assert outcome["ok"] is True and outcome["rebuilt"] is True
    image = outcome["image"]
    descriptors = _parse_imports(image)
    assert [d["dll"] for d in descriptors] == ["KERNEL32.dll", "USER32.dll"]
    assert descriptors[0]["first_thunk"] == 0x2000
    assert descriptors[0]["imports"] == [
        {"name": "CreateFileW"}, {"name": "VirtualAlloc"},
        {"ordinal": 42}]
    assert descriptors[1]["first_thunk"] == 0x2010
    assert descriptors[1]["imports"] == [
        {"name": "MessageBoxW"}, {"name": "GetForegroundWindow"}]
    assert descriptors[0]["sections"] == [".text", ".data", ".idata"]
    assert outcome["new_section"]["name"] == ".idata"
    assert outcome["replaced_existing_import_directory"] is False
    # Original section bytes are untouched; only headers grew a
    # section and the image gained the appended raw data.
    assert image[0x200:0x600] == original[0x200:0x600]
    assert len(image) > len(original)


def _pe32plus_with_iat() -> bytes:
    header_size, file_alignment = 0x200, 0x200
    rdata = bytearray(0x200)
    base = 0x7FF600000000
    for i, rva in enumerate([0x1100, 0x1200, 0]):
        struct.pack_into("<Q", rdata, i * 8, base + rva if rva else 0)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, file_alignment)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, header_size)
    struct.pack_into("<I", opt, 108, 16)
    hdr = bytearray(40)
    hdr[:6] = b".rdata"
    struct.pack_into("<IIII", hdr, 8, 0x200, 0x1000, 0x200, header_size)
    struct.pack_into("<I", hdr, 36, 0x40000040)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    headers = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + bytes(hdr)
    headers += b"\x00" * (header_size - len(headers))
    return headers + bytes(rdata), base


def test_rebuild_pe32plus_uses_64bit_lookup_entries():
    image, base = _pe32plus_with_iat()
    modules = [{"name": "KERNEL32.dll", "base": base, "size": 0x100000,
                "exports": [{"name": "CreateFileW", "rva": 0x1100},
                            {"ordinal": 7, "rva": 0x1200}]}]
    outcome = rebuild_import_directory(image, modules)
    assert outcome["ok"] is True
    descriptors = _parse_imports(outcome["image"])
    assert descriptors[0]["dll"] == "KERNEL32.dll"
    assert descriptors[0]["first_thunk"] == 0x1000
    assert descriptors[0]["imports"] == [{"name": "CreateFileW"},
                                         {"ordinal": 7}]


def test_rebuild_without_candidates_is_structured_refusal():
    outcome = rebuild_import_directory(
        make_samples.build_min_pe(), MODULES)
    assert outcome["ok"] is False
    assert outcome["reason"] == "no_iat_candidates"
    assert "image" not in outcome
    assert outcome["run_count"] == 0


def test_rebuild_without_header_slack_refuses_but_keeps_scan():
    image = bytearray(_pe32_with_iat())
    # Shrink SizeOfHeaders to exactly the end of the section table:
    # no room for one more 40-byte section header.
    (e_lfanew,) = struct.unpack_from("<I", image, 0x3C)
    opt = e_lfanew + 24
    struct.pack_into("<I", image, opt + 60, opt + 0xE0 + 2 * 40)
    outcome = rebuild_import_directory(bytes(image), MODULES)
    assert outcome["ok"] is False
    assert outcome["reason"] == "no_header_slack"
    assert "image" not in outcome
    assert outcome["import_count"] == 5  # scan still reported


# ---------------------------------------------------------------------------
# rebuild_imports_from_file: artifacts jail + metadata only
# ---------------------------------------------------------------------------

def test_rebuild_from_file_writes_rebuilt_artifact(tmp_path):
    artifacts = tmp_path / "artifacts"
    carved = artifacts / "carved"
    carved.mkdir(parents=True)
    source = carved / "dump.bin"
    source.write_bytes(_pe32_with_iat())
    result = rebuild_imports_from_file(str(source), MODULES, artifacts)
    assert result["ok"] is True
    assert "image" not in result
    rebuilt = Path(result["path"])
    assert rebuilt.parent == artifacts.resolve() / "rebuilt"
    assert result["sha256"] == hashlib.sha256(
        rebuilt.read_bytes()).hexdigest()
    assert [d["dll"] for d in _parse_imports(rebuilt.read_bytes())] == [
        "KERNEL32.dll", "USER32.dll"]


def test_rebuild_from_file_jails_source(tmp_path):
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(_pe32_with_iat())
    with pytest.raises(ValueError, match="inside the artifacts"):
        rebuild_imports_from_file(str(outside), MODULES, artifacts)
    with pytest.raises(ValueError, match="file not found"):
        rebuild_imports_from_file(str(artifacts / "nope.bin"),
                                  MODULES, artifacts)
