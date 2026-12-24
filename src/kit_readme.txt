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
  provenance.json     origin of every file/module
  profile.txt         OS version, CPU, memory, screen
  inventory.txt       every file found, with size and SHA-256
  modules.txt         every PE module found, with exports/imports
  registry.txt        registry hives parsed (0 if none found)
  include/            one .h per module + wince.h + wince_types.h
                      + windows.h (user-mode umbrella)
                      + wince_kernel.h (kernel-mode master header)
                      + wince_driver.h (stream-driver master header)
                      + winsock2.h (ws2 content)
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
user-space per-module
header).  Two names are conventional:
winsock2.h carries the ws2.dll (Winsock 2) content --
Microsoft Learn attributes WSAStartup to Winsock2.h --
and Shlwapi.h carries the shlwapi.dll content under
its documented casing (Learn: Header: Shlwapi.h).
There are no alias or shim headers: each renamed
module's content is emitted under its conventional
name only.  The contents behind these names are the kit's
own device-derived declarations, never the SDK's.

User / kernel / driver boundary
--------------------------------
Following SDK/WDK practice, windows.h is the user-mode
surface only.  Kernel-space modules (preferred load address
in the kernel half of the address space; not importable
from user mode) sit behind wince_kernel.h, the master
header kernel-mode code includes explicitly -- the role
ntddk.h/wdm.h play in the WDK.  Modules exposing a
stream-driver interface sit behind wince_driver.h; their
entry points are invoked by the device manager / services host after
registration, not called directly.  Every module header
also stands alone, and each carries a Context note derived
from image evidence (address space, kernel twin, in-image
importers, stream-driver pattern); prerequisites the image
does not establish are marked unknown, never guessed.
manifest.json records the same classification per module.

Macro controls (SDK-style): WIN32_LEAN_AND_MEAN keeps both
Winsock headers (1.1 and 2) out of windows.h -- include
winsock2.h explicitly, before or after windows.h, for
Winsock 2 (winsock2.h defines _WINSOCKAPI_, which also
blocks the 1.1 header).  Without LEAN, windows.h carries
winsock2.h with the rest of the user surface.  NOMINMAX
is honored by construction: the kit never defines min/max
macros.  UNDER_CE is a presence flag with value 1 (the
value the WinCE toolchain driver predefines, so it is the
same either way); the OS version is _WIN32_WCE (0x0600 for
CE 6.0, derived from the image) -- write version tests
against _WIN32_WCE.  With the kit include directory on
the search path, the kit's windows.h is the one found,
ahead of any toolchain floor header of the same name:
that is deliberate (the kit is the full per-device
surface) and the two must not be mixed in one translation
unit.  The umbrella does not redeclare the C or POSIX
libraries (WINCE_KIT_NO_CRT_DECLS / WINCE_KIT_NO_POSIX_DECLS;
define WINCE_KIT_POSIX_DECLS before windows.h to get the
kit's own socket declarations instead of <sys/socket.h>'s).
CRT suppression covers the standard and MSVC CRT names
(including the <wctype.h> family) and the reserved
underscore namespace (_snprintf, _fileno, ... from
<io.h>/<stdio.h>), so windows.h combines with the CRT
headers -- and with C++ <string> -- in either order; a
module header included standalone still declares them.
Every header carries its own extern "C" guard for C++.

Basic types (wince_types.h)
---------------------------
The inferred prototypes use only coarse types (DWORD /
LPVOID / LPWSTR / BOOL / ...): which handle or struct a
word really is cannot be derived from the image.
wince_types.h therefore carries the conventional basic
surface in full -- scalar / handle / pointer typedefs
(HWND, HMODULE, HANDLE, UINT, LPARAM, ...), TCHAR,
POINT / SIZE / RECT, FILETIME / SYSTEMTIME, GUID / IID /
CLSID, LARGE_INTEGER, SOCKET -- so existing WinCE code
can name the values the kit declares (casting a returned
LPVOID to HWND and the like).  Names and meaning only; no
SDK content.  CRITICAL_SECTION is opaque storage: declare
instances, pass pointers, never touch fields.  Structs
beyond these conventional shapes are not emitted, because
their layouts are not derivable from image evidence;
pass such objects as LPVOID.  One exception in form only:
LPVOID parameters the body dereferences at a dense column
of field offsets spanning at least 16 bytes are declared
WINCE_KIT_OPAQUE_MIN16/32/64/128/256 * (bucket = observed
size lower bound, never the exact struct size).  By
default that type is void, so the declaration is exactly
LPVOID; define WINCE_KIT_STRICT_OPAQUE before any kit
header to make it an opaque union of at least the named
size, so passing an unrelated pointer needs a cast.
Fields must not be touched either way.  String-pointer parameters
are declared const (LPCWSTR / LPCSTR): whether a callee
writes through the pointer is not derivable, the const
form accepts both literals and mutable buffers, and the
ABI is identical -- but passing a literal to a function
that actually writes through it is then not caught, so
check the INFERRED comment / evidence for out-buffer
APIs.  Return types keep their mutable form.
Kernel-only declarations carry a deprecated-attribute
warning on use from user mode; kernel/driver code defines
WINCE_KIT_KERNEL_DECLS (wince_kernel.h/wince_driver.h do)
to silence it, or WINCE_KIT_NO_KERNEL_DECLS to omit
kernel-space declarations entirely.

Signatures
---------
Each prototype carries a comment marking its provenance:
INFERRED (code evidence, with its
argc-confidence tier and the evidence that supports it)
or UNKNOWN
(declared with the best device-derived form available, or
as void* Ordinal_N(void) when no form could be derived;
the comment says which). There is
no dictionary in this tool: every signature comes from the
device image itself (own code, call sites, IR lifting,
call-graph propagation), never from documentation.
Inferred prototypes are never presented as documented fact;
their confidence says how much evidence stands behind them.
That single confidence label measures argc evidence volume
only, so each prototype also carries a CONFIDENCE AXES line
separating three questions (the same axes are structured in
manifest.json export_prototypes[].confidence_axes, with
distributions in counts.confidence_axes):
  argc=<tier>  evidence volume behind the argument count
    (the legacy confidence label; high = many agreeing
    call sites).  It says nothing about the types.
  type=<tier>  specificity of the declared slots (return +
    parameters): high = every slot has a specific type
    (not DWORD/LPVOID/void*) backed by at least two kinds
    of per-position evidence; medium = at least half the
    slots specific; low = mostly generic placeholders;
    none = unknown placeholder; n/a = data export.
    Specificity is not correctness: a slot whose true type
    really is DWORD still counts as generic.
  proof=<state>  whether the signature is proven:
    independent / semi-circular (several design-consumed
    evidence sources agree -- explicitly NOT independent
    proof) / unproven / contradiction (position evidence
    contradicts the declared argc; the argN:flow-inflow-*
    census tags record where a producer's return value was
    seen residing at a call -- register/frame-slot residue,
    not an argument position -- so they are listed in the
    manifest proof reasons as flow-census-beyond-argc
    instead of counting as a contradiction; the
    argN:pair-setup-* caller-shape census tags are listed
    the same way as pair-setup-census-beyond-argc, and
    evidence positions are dword positions, so arg3
    evidence on a (DOUBLE, DOUBLE) declaration is inside
    it, not beyond it) / n/a (data).
    Unless the line says
    "independently proven", treat the signature as not
    proven; an unused trailing argument is in principle
    invisible to both caller and callee analysis, so argc
    is at best partially identified.  Stream-driver Init
    declarations carry this explicitly: where the second
    argument is not witnessed in the body or at a call
    site, the proof reasons state the interval
    stream-init-argc-interval:[1,2]-contract-adopted-2 --
    argc 2 is the family-contract value, not a point
    identification, and absence of use does not prove
    argc 1 either.
    Semi-circular is split by original-evidence class
    count, in the header line and as proof_substate in
    the manifest (distribution in
    counts.confidence_axes.proof_substate, summing to the
    legacy proof distribution):
    semi-circular(single-original-evidence) means the
    agreeing sources all read effectively one original
    evidence class -- body (callee body bytes; the own-code
    analysis and the IR-lifting second opinions read the
    same bytes, so their agreement is one vote, not
    several), caller (call sites), name-table (export
    name/forwarder strings) or reg-table (registration /
    descriptor tables).  Derived tags (twin/joint/donor
    propagation) and unmapped tags are zero votes.
    semi-circular(multiple-original-evidence) means two
    or more of those classes stand behind the declaration.
    Neither substate is independent proof: every class
    listed in original_evidence_classes was consumed by
    the design that produced the signature.  The class
    mapping is by evidence-tag family only; a more
    generous mapping (counting twin propagation or
    unmapped tags as a vote) would move some
    single-original-evidence rows to multiple, so the
    single count is the conservative reading, not a
    claim that those signatures are wrong.
    Semi-circular rows whose classes include caller also
    show the caller agreement scale in the header line,
    as caller-matched-sites=0, =1 or >=2 inside the
    proof display, and as caller_site_support in the
    manifest (distribution in
    counts.confidence_axes.caller_site_support): the
    number of distinct call sites that per-tag records
    reconcile to the declared argc.  It is a lower bound
    -- caller tags outside the per-tag scope and tags
    that do not reconcile at the declared argc (for
    example forwarder-cloned or variadic declarations)
    contribute nothing, so caller-matched-sites=0 does
    not mean there is no caller evidence, and >=2 is
    not a vote count.  Rows without a caller class show
    no site suffix.  This dimension is display only; the
    proof state and substate above are unchanged and no
    site count makes a row independently proven.
    Count definitions (manifest.json counts): the usable
    contract flag is counted at three stages.
    sig_usable_inference counts inference entries with
    the flag set.  sig_usable_before_dup_normalization
    counts analyzed exports after generate-stage
    resolution, where unknown-placeholder rows drop the
    flag.  sig_usable counts kit exports after
    duplicate-name normalization adopts the canonical
    copy's flag.  The three can differ without any
    signature changing; sig_usable is the kit-facing
    count.  In counts.interval_display,
    variadic_declarations is prototype-basis (the final
    declaration contains "...", including
    duplicate-normalized copies of a variadic canonical
    form), while stub_variadic_tagged_declarations and
    format_variadic_tagged_declarations count the
    evidence tags; a stub-tagged row whose canonical form
    is fixed is in the tag count but not the prototype
    count, and a duplicate copy of a format-proven
    variadic is in the prototype count but not the tag
    count.
64-bit values: a DOUBLE / LONGLONG / ULONGLONG slot means
the image shows one 8-byte value there -- pair consumption
at call sites (the high word is read, stored adjacently,
or forwarded as a pair) plus kind evidence (soft-float
exponent-unpack shape in the body for DOUBLE, carry-chain
/ 64-bit-multiply shape for the integer types, sign- or
zero-extension setup for signedness), or the kind carried
across a recorded value flow from a slot decided that way.
Pair width without kind evidence is not typed: the
evidence carries retval:width-pair-unresolved (or
retval:width-int64-unknown-sign) and the slot stays DWORD,
so a DWORD return next to that tag is half of an 8-byte
value whose kind the image did not decide.
Each prototype also carries an INTERVAL line (structured in
manifest.json as confidence_axes.argc_interval and
confidence_axes.type_class_sets, aggregates in
counts.interval_display).  argc is partially identified:
"body-use>=L" is the highest dword position the callee body
is observed using, plus one -- a lower bound from body
evidence only (caller setup never raises it, because setup
beyond argc can be register/frame residue).  "declared=Ddword"
is the dword width of the declared parameters (an 8-byte
slot counts 2; variadic counts the fixed part only), and
"width" is declared minus the lower bound: the freedom the
point declaration hides.  The upper bound is unproven
unless the line says upper=psl-info-exact (the descriptor
info argc read from the image equals the declared argc);
upper=stream-contract-adopted is the family-contract value,
not a proven ceiling.  An unused trailing argument cannot
be excluded either way.  Unknown placeholders are marked
powerless: their declared form is not a claim.  Wide
intervals are the expected state, not an error.
The type-classes part shows, per slot, the class set the
image evidence supports: a specific declared slot shows its
declared class; a generic slot (DWORD/LPVOID/void*) narrowed
by evidence (deref, string stride, call-through, handle
flow, constant shape, caller stack-address, out-value flow)
shows the supported classes; a generic slot with no
narrowing evidence shows the full dword-width set
{scalar|pointer|handle|bool|string|function-pointer} marked
powerless -- the image did not decide that slot's class.
Supported is not proven exclusion, except deref/call-through
body observations.  The flow-inflow census tags
(argN:flow-inflow-*) never witness a type: they record where
a producer's return value was seen residing at a call.
The tiers are ordinal evidence labels, not calibrated
probabilities.
{loso_calibration}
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
Other per-export annotation lines, all display only (none
of them changes the declaration, and none is evidence for
the signature): STUB-VARIADIC marks a stub that reads no
arguments whose argc is unconfirmed, declared variadic by
construction rather than because it is known to take
varargs (STUB EVIDENCE SUPERSEDED is the same stub
evidence under a fixed duplicate-name canonical form);
FORMAT-VARIADIC marks a format-string function whose
fixed part plus varargs is witnessed at call sites, with
vararg specifier types not claimed; DATA EXPORT marks an
export classified as data, declared as an untyped byte
array, and DATA SIZE gives its exact size or an upper
bound whose basis is named (sizeof must not be trusted
for the upper-bound form); FORWARDER names the module
and export the PE forwards to.  OBSERVED ARG DOMAIN marks
a generic DWORD argument the function body compares
against a few distinct small values (compare-chain) or
unsigned bounds-checks against a small bound
(bounds-check): an observation only, not a closed value
set and not an enum/flags/count claim, with
protocol-dispatch shapes not separated and the declared
DWORD type unchanged.  DATA OBSERVED gives a data
export's head initial-value class (zero head,
small-number head word, pointer/string head shapes) and
its observed reference shape in this image: the initial
bytes are a region property (a zero/small-value area),
runtime writes may change the value, and no
scalar/array/struct type is claimed.
OBSERVED RETURN DOMAIN (negative-code) marks a
DWORD-return function
whose body returns one of a few distinct constant values
at every analyzed return point, all zero or negative
(including a value below -1), under a conservative
constant-set analysis: an observation only, not a signed
status-code type claim, with no per-value meaning, no
coverage of unexercised or indirectly reached paths,
literal-pool-sourced constants excluded, and the declared
DWORD return type unchanged.
OBSERVED ARG DIRECTION (read-only / write-only) marks a
generic LPVOID/opaque argument the function body is
observed reading through (at least two deref reads, no
write or escape observed in the body sweep) or writing
through (no read or escape observed): an observation
only, not a const or out-parameter claim, with aliasing
or interprocedural accesses not excluded and the declared
type unchanged.  OBSERVED ARG LOOP-COUNT marks a generic
DWORD argument whose origin register is decremented by 1
in place (subs rn,rn,#1 shape) with a conditional backward
branch within the next two instructions in the function
body: an observation only, not a count/length type claim,
with element-count vs byte-count/remaining-amount uses not
separated, an intervening instruction possibly overwriting
the flags, and the declared DWORD type unchanged.
OBSERVED ARG UNREAD-OVERWRITE marks a function whose last
declared argument is overwritten before it is read in the
entry straight-line prefix (unconditional instructions from
the entry, up to 128, stopping at the first conditional,
branch, call, return or unknown instruction): an observation
only, not showing the argument is unused or absent in the
calling contract, with reserved/compatibility arguments not
separated, entry through another entry point that bypasses
the overwrite not covered, and the declared signature
unchanged.  OBSERVED RETURN SELECTION (constant-pair)
marks a DWORD-return function whose body contains a
return-deciding complementary conditional
constant-selection pair (two consecutive conditional
mov/mvn instructions to r0 with complementary conditions,
distinct constant values in [-64,64] with at least one
outside {0,1}, followed within four instructions by an
unconditional return with no intervening r0 write, branch,
call or unknown instruction): an observation only, not an
enum, status-code or error-code type claim, with the
meaning of each value not claimed, other return paths and
selection shapes (branch, single conditional move, table)
not covered, the pair possibly belonging to an internal
function within the analyzed body extent, and the declared
DWORD return type unchanged.  All seven are counted in
manifest.json counts.observed_annotations.  The .def files carry
names and ordinals only; signature and confidence
annotation lives in the module headers and manifest.json.

Parameter naming
----------------
Parameter names and placeholder types in the headers are
evidence-derived by the naming engine,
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
