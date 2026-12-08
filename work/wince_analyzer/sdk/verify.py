"""Host verifier for a generated kit (DESIGN.md §9: sdk/verify.py).

Written FRESH here (the old on-device verify_kit.py was deleted;
this uses only the checks documented in DESIGN.md §9 / §6.3 / §8
plus the old kit's check ideas as documented in DESIGN.md).

Checks (all must pass):
  1. manifest.json parses and is internally consistent.
  2. Every module's .def export count == manifest; no duplicate
     ordinals inside a def; LIBRARY name matches the module stem.
  3. Every module's .h accounts for every export: one ``extern``
     declaration per export, with the right C name (real name, or
     ``Ordinal_N`` for ordinal-only / mangled names); every export
     carries a §6.3 sig_source + confidence marking in its comment.
     3b. Naming (Phase B, naming/SPEC.md §6): every export carries
     exactly one NAMING-GENERATED comment (or NAMING-PENDING for a
     frozen v3 record), and every renamed parameter in its
     declaration is listed in that comment ("a{i} -> <name> [").
  4. def/ALL.def lists every kit module; include/wince.h includes
     every kit header.
  5. COVERAGE.txt contains ``overall: PASS`` plus provenance / sig /
     callsites / headers-compile / naming lines.
  6. inventory.txt line counts match manifest (ROM modules + ROM
     files + FAT files); registry.txt states the parsed counts and
     is HKLM-only (no HKCU content).
  7. Provenance: every kit module is classified SHIPPED with
     non-empty evidence; no USER_ADDED / RUNTIME_GENERATED module
     is in the kit; exclusions are listed with reasons; every kit
     file row has a class + evidence.
  8. Header-compile: every include/*.h compiles STANDALONE with
     clang-18 --target=armv5te-none-eabi -ffreestanding -fshort-wchar
     -fsyntax-only (FAIL if any header does not compile).
  9. Old-kit subset (only with --old-kit): every export name in the
     old on-device kit is present in the new kit (same module).
     The old kit's 351 exports must be a strict subset of the new
     kit's real exports.

Ground-truth export totals for a particular image are
NOT asserted here: this tool must stay generic across images.  They
are asserted in tests/ instead.

Usage: verify.py <kit-dir> [--old-kit <old-kit-dir>] [--clang clang-18]
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

__all__ = ["verify_kit", "main"]

CLANG_FLAGS = ["--target=armv5te-none-eabi", "-march=armv5te",
               "-mfloat-abi=soft", "-ffreestanding", "-fshort-wchar",
               "-fsyntax-only"]

DEF_LINE = re.compile(r"^(\S+)\s+@(\d+)(?:\s+NONAME)?")
SIG_SOURCES = {"inferred", "unknown"}


def _norm_path(p: str) -> str:
    """Normalise a WinCE path for matching (case + separators).

    Local equivalent of extract.model.normalize_ce_path, kept local
    so verify.py stays runnable standalone: manifest and provenance
    rows carry the same path strings, so case/separator normalising
    is all the matching needs.
    """
    return re.sub(r"\\+", r"\\", p.replace("/", "\\")).lower()


def _parse_def(text: str) -> tuple[str, list[tuple[str, int, bool]]]:
    """(library, [(name, ordinal, noname)]) from a .def file."""
    library = ""
    exports: list[tuple[str, int, bool]] = []
    in_exports = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("LIBRARY"):
            library = line.split(None, 1)[1].strip()
        elif line == "EXPORTS":
            in_exports = True
        elif in_exports and line and not line.startswith(";"):
            m = DEF_LINE.match(line)
            if m:
                exports.append((m.group(1), int(m.group(2)),
                                "NONAME" in line))
    return library, exports


def _header_declarations(text: str) -> list[str]:
    """C names declared by ``extern ... Name(...);`` lines -- and,
    since round 25, by data-export ``extern <type> Name[];``
    lines (no ``(`` follows the name there, so the function
    pattern misses them; the array pattern catches them)."""
    names = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("extern "):
            continue
        rest = line[len("extern "):]
        m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", rest)
        if m:
            names.append(m.group(1))
            continue
        m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[", rest)
        if m:
            names.append(m.group(1))
    return names


def _naming_pairs(text: str) -> list[tuple[str, str]]:
    """(comment block, extern declaration) pairs in a header.

    The generator writes, per export, the §6.3 comment, then the
    NAMING-GENERATED / NAMING-PENDING block, then optional
    FORWARDER / real-name comments, then one ``extern`` line. A
    pair is the text since the previous ``extern`` line (or the
    header start) together with the ``extern`` line itself.
    """
    pairs: list[tuple[str, str]] = []
    block: list[str] = []
    for line in text.splitlines():
        if line.strip().startswith("extern "):
            pairs.append(("\n".join(block), line.strip()))
            block = []
        else:
            block.append(line)
    return pairs


def _split_top_level_commas(s: str) -> list[str]:
    parts, cur, depth = [], "", 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


def _decl_param_names(decl: str) -> list[str]:
    """Parameter names of one ``extern ... Name(T name, ...);`` line.

    "void" / "..." contribute nothing. A function-pointer
    parameter keeps its whole declarator text as one chunk, so
    only its trailing identifier (if any) is taken as the name;
    the inner signature's types are not names.
    """
    m = re.search(r"\((.*)\)\s*;?\s*$", decl, re.S)
    if not m:
        return []
    inner = m.group(1).strip()
    if inner in ("", "void"):
        return []
    names = []
    for chunk in _split_top_level_commas(inner):
        chunk = chunk.strip()
        if chunk == "...":
            continue
        if "(" in chunk:
            # Function-pointer parameter: the name is the trailing
            # identifier inside the declarator, e.g. (*pfn).
            mm = re.search(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)", chunk)
            if mm:
                names.append(mm.group(1))
            continue
        toks = re.findall(r"[A-Za-z_]\w*", chunk)
        if toks:
            names.append(toks[-1])
    return names


def verify_kit(kit_dir: str | Path,
               old_kit: str | Path | None = None,
               clang: str = "clang-18") -> tuple[bool, list[str]]:
    """Verify a kit directory.  Returns (passed, failure messages)."""
    kit = Path(kit_dir)
    failures: list[str] = []

    def fail(msg: str) -> None:
        failures.append(msg)

    # -- 1. manifest ---------------------------------------------------
    manifest_path = kit / "manifest.json"
    if not manifest_path.exists():
        return False, ["manifest.json missing"]
    try:
        manifest = json.loads(manifest_path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        return False, [f"manifest.json does not parse: {exc}"]
    counts = manifest.get("counts", {})
    modules = manifest.get("modules", [])
    if not modules:
        fail("manifest lists no modules")

    # -- 2/3. defs + headers per module --------------------------------
    total_def = total_hdr = 0
    new_names: dict[str, set[str]] = {}
    for mod in modules:
        name = mod.get("name", "")
        stem = name.rsplit(".", 1)[0] if "." in name else name
        expected = mod.get("exports", 0)
        def_path = kit / "def" / mod.get("def", f"{stem}.def")
        hdr_path = kit / "include" / mod.get("header", f"{stem}.h")
        if not def_path.exists():
            fail(f"{name}: def missing: {def_path.name}")
            continue
        if not hdr_path.exists():
            fail(f"{name}: header missing: {hdr_path.name}")
            continue
        library, defs = _parse_def(def_path.read_text(errors="replace"))
        # The LIBRARY name must match the def FILE's own stem: several
        # modules can share a file name (e.g. many AppMain.exe) with
        # disambiguated stems (AppMain, AppMain_2, ...), so the
        # name-derived stem is the wrong comparison.
        if library != def_path.stem:
            fail(f"{name}: def LIBRARY {library!r} != def stem "
                 f"{def_path.stem!r}")
        if len(defs) != expected:
            fail(f"{name}: def export count {len(defs)} != manifest "
                 f"{expected}")
        ordinals = [o for _, o, _ in defs]
        if len(set(ordinals)) != len(ordinals):
            fail(f"{name}: duplicate ordinals in def")
        # Union per name: duplicate file names (AppMain.exe x28) must
        # not overwrite each other — the old-kit subset check reads
        # the union of a shared name's exports.
        new_names.setdefault(name.lower(), set()).update(
            n for n, _, _ in defs)
        total_def += len(defs)

        hdr_text = hdr_path.read_text(errors="replace")
        decls = _header_declarations(hdr_text)
        if len(decls) != expected:
            fail(f"{name}: header declares {len(decls)} prototypes != "
                 f"manifest exports {expected}")
        total_hdr += len(decls)
        # §6.3 markings: every export needs a sig comment.
        # Only two markings exist since the dictionary was dropped
        # (2026-12-05 redirect): INFERRED and UNKNOWN SIGNATURE.
        sig_marks = sum(1 for line in hdr_text.splitlines()
                        if line.strip().startswith("/* INFERRED")
                        or line.strip().startswith("/* UNKNOWN SIGNATURE"))
        if sig_marks != expected:
            fail(f"{name}: {sig_marks} sig-marking comments != "
                 f"exports {expected}")
        # Naming (Phase B, naming/SPEC.md §6): every export carries
        # exactly one NAMING-GENERATED comment (or NAMING-PENDING
        # for a frozen v3 record), and every renamed parameter in
        # its declaration is listed in that comment as
        # "a{i} -> <name> [". A renamed name with no comment line
        # is a name presented without its evidence.
        naming_blocks = len(re.findall(
            r"/\* NAMING-(?:GENERATED|PENDING)", hdr_text))
        if naming_blocks != expected:
            fail(f"{name}: {naming_blocks} naming comments != "
                 f"exports {expected}")
        for _block, _decl in _naming_pairs(hdr_text):
            if "NAMING-PENDING" in _block:
                continue  # pending records keep placeholders
            for pname in _decl_param_names(_decl):
                if re.fullmatch(r"a\d+", pname):
                    continue
                if not re.search(r"-> " + re.escape(pname) + r" \[",
                                 _block):
                    fail(f"{name}: renamed parameter {pname!r} in "
                         f"{_decl.strip()[:80]} has no NAMING-GENERATED "
                         f"comment line")
                    break
        # sig counts in the manifest must sum to the export count.
        sig = mod.get("sig", {})
        if sum(sig.get(k, 0) for k in SIG_SOURCES) != expected:
            fail(f"{name}: manifest sig counts do not sum to exports")
        if set(sig) - SIG_SOURCES:
            fail(f"{name}: manifest has unknown sig_source keys: "
                 f"{sorted(set(sig) - SIG_SOURCES)}")

    if counts.get("exports_total") != total_def:
        fail(f"manifest exports_total {counts.get('exports_total')} != "
             f"sum of def counts {total_def}")
    if total_hdr != total_def:
        fail(f"header prototype total {total_hdr} != def total {total_def}")

    # -- 4. ALL.def + wince.h completeness ------------------------------
    all_def = kit / "def" / "ALL.def"
    if not all_def.exists():
        fail("def/ALL.def missing")
    else:
        listed = {l.split()[1] for l in
                  all_def.read_text(errors="replace").splitlines()
                  if l.startswith("MODULE ")}
        want = {mod.get("def", "") for mod in modules}
        if listed != want:
            fail(f"ALL.def lists {len(listed)} modules, manifest has "
                 f"{len(want)}; missing={sorted(want - listed)[:5]} "
                 f"extra={sorted(listed - want)[:5]}")
    wince_h = kit / "include" / "wince.h"
    if not wince_h.exists():
        fail("include/wince.h missing")
    else:
        included = set(re.findall(r'#include\s+"([^"]+)"',
                                  wince_h.read_text(errors="replace")))
        want_h = {mod.get("header", "") for mod in modules}
        want_h.add("wince_types.h")
        if included != want_h:
            fail(f"wince.h includes {len(included)} headers, expected "
                 f"{len(want_h)}; missing={sorted(want_h - included)[:5]}")
    if not (kit / "include" / "wince_types.h").exists():
        fail("include/wince_types.h missing")

    # -- 4b. Conventional headers + no-alias rule (DESIGN.md §8.1) -----
    # windows.h is the genuine umbrella: it must include wince.h.
    # (Conditional only so a kit generated before windows.h existed
    # still verifies; every current kit has it.)
    # No alias/shim headers (round 12): the kit emits the correct
    # header names from the start.  A header is a shim when it
    # declares nothing (no extern prototype) and its only content
    # is an #include of another kit header -- windows.h and
    # wince.h are the two genuine umbrellas and are exempt by
    # name; wince_types.h is the shared base-types header, so
    # including it does not make a header a shim.  A 0-export
    # module header (e.g. control.h) declares nothing but includes
    # nothing but wince_types.h, so it is not a shim.  The two
    # removed alias names must be absent outright.
    _win = kit / "include" / "windows.h"
    if _win.exists():
        _text = _win.read_text(errors="replace")
        if '#include "wince.h"' not in _text:
            fail('include/windows.h does not include "wince.h"')
    for _gone in ("ws2.h", "shlwapi.h"):
        if (kit / "include" / _gone).exists():
            fail(f"include/{_gone} must not exist (no alias/shim "
                 f"headers; see DESIGN.md section 8.1)")
    _inc = kit / "include"
    if _inc.is_dir():
        _kit_headers = {p.name for p in _inc.glob("*.h")}
        for _hdr in sorted(_kit_headers - {"windows.h", "wince.h"}):
            _text = (_inc / _hdr).read_text(errors="replace")
            if "extern " not in _text:
                _includes = set(re.findall(
                    r'#include\s+"([^"]+)"', _text))
                _kit_includes = {_i for _i in _includes
                                 if _i in _kit_headers
                                 and _i != "wince_types.h"}
                if _kit_includes:
                    fail(f"include/{_hdr} is an alias/shim header "
                         f"(declares nothing, only includes "
                         f"{sorted(_kit_includes)}); no shim headers "
                         f"are allowed (DESIGN.md section 8.1)")

    # -- 5. COVERAGE.txt --------------------------------------------------
    cov_path = kit / "COVERAGE.txt"
    if not cov_path.exists():
        fail("COVERAGE.txt missing")
    else:
        cov = cov_path.read_text(errors="replace")
        if "overall: PASS" not in cov:
            fail("COVERAGE.txt lacks 'overall: PASS'")
        for key in ("provenance:", "sig:", "callsites:",
                    "headers-compile:", "naming:"):
            if key not in cov:
                fail(f"COVERAGE.txt lacks '{key}' line")

    # -- 6. inventory / registry counts ----------------------------------
    inv_path = kit / "inventory.txt"
    if not inv_path.exists():
        fail("inventory.txt missing")
    else:
        inv_lines = [l for l in inv_path.read_text(errors="replace")
                     .splitlines() if l.startswith("FILE ")]
        expect_inv = (counts.get("modules", 0) + counts.get("rom_files", 0)
                      + counts.get("fat_files", 0))
        if len(inv_lines) != expect_inv:
            fail(f"inventory.txt has {len(inv_lines)} FILE lines, "
                 f"expected {expect_inv} (modules + rom_files + fat_files)")
    reg_path = kit / "registry.txt"
    if not reg_path.exists():
        fail("registry.txt missing")
    else:
        reg = reg_path.read_text(errors="replace")
        if "HKCU" in reg and "no HKCU" not in reg:
            fail("registry.txt mentions HKCU data (must be HKLM-only)")
        if "keys 0" not in reg:
            fail("registry.txt does not state parsed key count")

    # -- 7. provenance ----------------------------------------------------
    prov_path = kit / "provenance.json"
    if not prov_path.exists():
        fail("provenance.json missing")
    else:
        try:
            prov = json.loads(prov_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            fail(f"provenance.json does not parse: {exc}")
            prov = None
        if prov is not None:
            # v5 provenance adds an optional top-level "checks"
            # section (DESIGN.md §7.5) recording the dormant/active
            # status of the registry / flash-folder / content-data
            # checks. Kits written before v5 have the 6-key set;
            # both are accepted.
            if set(prov) not in (
                    {"tool", "image", "files", "modules",
                     "excluded", "counts"},
                    {"tool", "image", "files", "modules",
                     "excluded", "counts", "checks"}):
                fail(f"provenance.json keys unexpected: {sorted(prov)}")
            if "checks" in prov:
                _checks = prov["checks"]
                if not isinstance(_checks, dict):
                    fail("provenance.json checks is not an object")
                else:
                    for _name in ("registry", "flash_folders",
                                  "content_data"):
                        _entry = _checks.get(_name)
                        if not isinstance(_entry, dict) or \
                                not isinstance(_entry.get("status"), str):
                            fail(f"provenance.json checks.{_name} "
                                 f"missing status")
            if "shipped_content" in prov.get("counts", {}):
                _sc = prov["counts"]["shipped_content"]
                if not isinstance(_sc, int) or _sc < 0:
                    fail("provenance.json counts.shipped_content "
                         "is not a non-negative integer")
            # Provenance module rows are matched by normalised PATH,
            # not by name: several modules share one file name (many
            # AppMain.exe), and name-keying would apply one row's
            # verdict to all of them.
            kit_mod_rows = {}
            for m in prov.get("modules", []):
                key = (_norm_path(m["path"]) if m.get("path")
                       else m.get("name", "").lower())
                kit_mod_rows[key] = m
            for mod in modules:
                key = (_norm_path(mod["path"]) if mod.get("path")
                       else mod.get("name", "").lower())
                row = kit_mod_rows.get(key)
                if row is None:
                    fail(f"{mod.get('name')}: no provenance module row")
                elif row.get("class") != "SHIPPED":
                    fail(f"{mod.get('name')}: in kit but provenance "
                         f"class is {row.get('class')}")
                elif not row.get("evidence"):
                    fail(f"{mod.get('name')}: provenance row has no "
                         f"evidence")
                elif not row.get("in_kit"):
                    fail(f"{mod.get('name')}: provenance says not in kit")
            bad_in_kit = [m["name"] for m in prov.get("modules", [])
                          if m.get("in_kit") and m.get("class")
                          in ("USER_ADDED", "RUNTIME_GENERATED",
                              "SHIPPED_CONTENT")]
            if bad_in_kit:
                fail("USER_ADDED/RUNTIME_GENERATED/SHIPPED_CONTENT "
                     f"modules in kit: {bad_in_kit[:5]}")
            for row in prov.get("files", []):
                if not row.get("class") or not row.get("evidence"):
                    fail(f"provenance file row without class/evidence: "
                         f"{row.get('path')}")
                    break
            for row in prov.get("excluded", []):
                if not row.get("reason"):
                    fail(f"excluded row without reason: {row.get('path')}")
                    break
            pc = prov.get("counts", {})
            if counts.get("provenance") != pc:
                fail("manifest provenance counts != provenance.json counts")

    # -- 8. header-compile -------------------------------------------------
    inc_dir = kit / "include"
    headers = sorted(inc_dir.glob("*.h")) if inc_dir.exists() else []
    if not headers:
        fail("no headers to compile")
    compile_failures = []
    for hdr in headers:
        r = subprocess.run([clang, *CLANG_FLAGS, "-I", str(inc_dir),
                            str(hdr)], capture_output=True, text=True,
                           timeout=120)
        if r.returncode != 0:
            compile_failures.append(hdr.name)
            fail(f"header does not compile: {hdr.name}: "
                 f"{(r.stderr or '').strip().splitlines()[:3]}")
    if compile_failures:
        fail(f"{len(compile_failures)} headers failed to compile")

    # -- 9. old-kit subset -------------------------------------------------
    # Scoped to modules present in BOTH kits (format-discovery.md):
    # the old kit also contains FAT / SD content (e.g. user-area DLLs)
    # that the provenance filter correctly excludes from the new kit.
    # An absent old module is an EXPLAINED exclusion, not a failure,
    # when its basename appears in provenance.json's excluded rows.
    if old_kit is not None:
        old = Path(old_kit)
        old_def_dir = old / "def"
        if not old_def_dir.exists():
            fail(f"old kit def dir missing: {old_def_dir}")
        else:
            excluded_basenames = set()
            if prov_path.exists():
                try:
                    _prov = json.loads(prov_path.read_text())
                    for row in _prov.get("excluded", []):
                        excluded_basenames.add(
                            row.get("path", "").rsplit("\\", 1)[-1].lower())
                    for row in _prov.get("files", []):
                        if not row.get("in_kit"):
                            excluded_basenames.add(
                                row.get("path", "").rsplit("\\", 1)[-1]
                                .lower())
                except (json.JSONDecodeError, OSError):
                    pass
            missing: list[str] = []
            explained: list[str] = []
            checked = 0
            for old_def in sorted(old_def_dir.glob("*.def")):
                if old_def.name == "ALL.def":
                    continue
                _lib, old_exports = _parse_def(
                    old_def.read_text(errors="replace"))
                stem = old_def.stem
                candidates = [m for m in modules
                              if (m.get("name", "").rsplit(".", 1)[0]
                                  .lower() == stem.lower())]
                if not candidates:
                    named_old = [n for n, _o, nn in old_exports if not nn]
                    if named_old:
                        # Explained if the file is a provenance
                        # exclusion (FAT / user content, not ROM).
                        if any(f"{stem.lower()}.dll" == b
                               or f"{stem.lower()}.exe" == b
                               or f"{stem.lower()}.cpl" == b
                               for b in excluded_basenames):
                            explained.append(
                                f"{stem}: absent from new kit "
                                f"({len(named_old)} named old exports), "
                                f"explained by provenance exclusion")
                        else:
                            missing.append(
                                f"{stem}: module absent from new kit, "
                                f"{len(named_old)} old exports")
                    continue
                have = new_names.get(
                    candidates[0].get("name", "").lower(), set())
                for oname, _o, _nn in old_exports:
                    checked += 1
                    if oname not in have:
                        missing.append(
                            f"{candidates[0].get('name')}: old export "
                            f"{oname} missing from new kit")
            if explained:
                pass  # explained exclusions are audited, not failures
            if missing:
                fail(f"old-kit subset FAIL: {len(missing)} missing "
                     f"(checked {checked}); e.g. {missing[:5]}")

    return (not failures), failures


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Verify a generated WinCE kit.")
    ap.add_argument("kit", help="kit directory to verify")
    ap.add_argument("--old-kit", help="old on-device kit dir (subset check)")
    ap.add_argument("--clang", default="clang-18")
    args = ap.parse_args(argv)
    passed, failures = verify_kit(args.kit, args.old_kit, args.clang)
    if passed:
        print(f"VERIFY PASS: {args.kit}")
        return 0
    print(f"VERIFY FAIL: {args.kit} ({len(failures)} failures)")
    for f in failures:
        print("  FAIL:", f)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
