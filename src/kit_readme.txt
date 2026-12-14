wince-analyzer 1.0 -- per-device Windows CE development kit
======================================================

This kit was generated on the host by the Windows CE Firmware /
ROM Analyzer from a firmware image of the device it describes.
It describes exactly the modules present in that image.
Do not copy it to a different device and expect it to match.
The kit itself is per-device and is never published; the tool
that generated it is the publishable part.

Layout
------
  COVERAGE.txt        self-verification result (PASS/FAIL per category)
  manifest.json       image, OS and counts, per-module hashes
  provenance.json     origin of every file/module (DESIGN.md section 7)
  profile.txt         OS version, CPU, memory, screen
  inventory.txt       every file found, with size and SHA-256
  modules.txt         every PE module found, with exports/imports
  registry.txt        registry hives parsed (0 if none found)
  include/            one .h per module + wince.h + wince_types.h
                      + windows.h (umbrella) + winsock2.h (ws2 content)
                      + Shlwapi.h (shlwapi content, documented casing)
  def/                one .def per module + ALL.def index
  build-import-libs.sh  host script: .def -> import .lib

Conventional headers
--------------------
The headers are one per module, named after the module
(coredll.h, gwes.h, ...).  Most module names have no
single conventional equivalent -- coredll.dll's exports
are spread across the SDK's winbase.h / winuser.h /
wingdi.h / ... -- so those module headers are kept, and
the conventional entry point for them is windows.h, an
umbrella that includes wince.h (which includes every
per-module header).  Two names are conventional:
winsock2.h carries the ws2.dll (Winsock 2) content --
Microsoft Learn attributes WSAStartup to Winsock2.h --
and Shlwapi.h carries the shlwapi.dll content under
its documented casing (Learn: Header: Shlwapi.h).
There are no alias or shim headers: each renamed
module's content is emitted under its conventional
name only.  See DESIGN.md section 8.1 for the full
mapping.  The contents behind these names are the kit's
own device-derived declarations, never the SDK's.

Signatures
---------
Each prototype carries a comment marking its provenance
(DESIGN.md section 6.3): INFERRED (code evidence, with its
confidence and the evidence that supports it) or UNKNOWN
(no evidence; declared as void* Ordinal_N(void)). There is
no dictionary in this tool: every signature comes from the
device image itself (own code, call sites, IR lifting,
call-graph propagation), never from documentation.
Inferred prototypes are never presented as documented fact;
their confidence says how much evidence stands behind them.
Where a second opinion exists it is printed, not hidden:
a GHIDRA line under a prototype prints Ghidra's actual
prototype text when Ghidra disagreed (or supplied the form
for an angr-0 record), and a RETIRED CONFLICT line prints
the historical Win32/documented form that competed with a
kept device-derived form before the dictionary was dropped
(a historical record only, never a live signature). An
UNKNOWN export that carries evidence (for example a Ghidra
disagreement) prints that evidence instead of claiming
"no evidence".

Parameter naming
----------------
Parameter names and placeholder types in the headers are
evidence-derived by the naming engine (naming/SPEC.md),
under the {convention} convention. Hungarian is the
default, chosen by user delegation, and reversible:
regenerate with --convention own-dialect for the tool's
own labels (same evidence analysis, only the label map
switches). Every renamed parameter carries a
NAMING-GENERATED comment citing the device evidence for
that choice; where the evidence is thin the comment says
the name is a GUESS. Names are plausible, never
documented: no dictionary is consulted, and a parameter
with no per-argument evidence keeps its a0/a1 placeholder
rather than inventing a kind. The ABI is unchanged: only
names and placeholder types move, never the argument
count or the 32-bit layout.

Export counting
---------------
An export is a NON-ZERO export-address-table slot only.  A
zero slot is a gap in the ordinal range, not an export.
