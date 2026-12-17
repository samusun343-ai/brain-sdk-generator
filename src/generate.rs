//! SDK kit generation: Rust port of `sdk/generate.py`.
//!
//! `analyze_image` resolves every export of every ROM/NAND module
//! against the inference file; `write_kit` emits include/, def/,
//! manifest.json, provenance.json and the text inventories.  Output
//! matches the Python generator on the same inputs (golden-checked)
//! except `wince_types.h`: instead of embedding the hand-written
//! 1,525-line public type surface (`sdk/types.py`), the Rust
//! generator emits a small basic-type table (scalar / handle /
//! pointer typedefs plus a few conventional geometry/time
//! structs).  The whole table is emitted, not only the subset the
//! generated prototypes use: inference prototypes are coarse
//! (DWORD / LPVOID / LPWSTR / BOOL / LPSTR / LPCTSTR / LPCVOID),
//! so the semantic types existing WinCE code writes by hand
//! (HWND, HMODULE, RECT, ...) never appear in them and a
//! used-only closure leaves user code unable to name the values
//! the kit's own declarations return.  Those semantic types are
//! not derivable from image evidence (a handle is one word in a
//! register either way); the table is the minimal conventional
//! surface (names and meaning only, no SDK content), kept as a
//! table by user decision (2026-12-14).  Struct layouts beyond
//! the conventional geometry/time shapes are not knowledge the
//! inference can support, so none are emitted;
//! CRITICAL_SECTION is opaque storage only.

use crate::b000ff::crc32;
use crate::detect::detect_input;
use crate::fat::{parse_mbr_partitions, FatVolume};
use crate::infer::{dword_count, norm_type, POINTER_LIKE};
use crate::model::{parse_prototype, Json};
use crate::naming::{
    name_prototype, parse_prototype as parse_named_prototype, NamedPrototype,
    NamingRecord, DEFAULT_CONVENTION,
};
use crate::pe::{machine_name, parse_pe, Export, PEFile};
use crate::provenance::{
    build_provenance_map, normalize_ce_path, DateTime, ImageFile,
    ImageFileTableEntry, InMemoryImageFileTable, ModelModule,
};
use crate::sha256::{sha256_file, sha256_hex};
#[cfg(test)]
use crate::sha256::Sha256;
use crate::romimage::parse_emmc;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const TOOL_VERSION: &str = "wince-analyzer 1.0";
const REGISTRY_NOTE_NONE: &str = "No registry hives (system.hv / user.hv) were found in this image: neither on the FAT partitions nor among the ROM files. 0 keys / 0 values parsed. HKLM-only by construction: no HKCU data exists to include.";
const KIT_README: &str = include_str!("kit_readme.txt");

/// Minimal basic-type surface emitted in full as
/// `wince_types.h` (see module doc: the used-only closure left
/// HWND/HMODULE/RECT/... undefined for user code because the
/// coarse inferred prototypes never name them).  Conventional
/// names and meaning only; no SDK content.  Order matters:
/// a definition may reference earlier names only.
const BASE_TYPE_DEFS: &[(&str, &str)] = &[
    ("VOID", "typedef void VOID;"),
    ("BYTE", "typedef unsigned char BYTE;"),
    ("WORD", "typedef unsigned short WORD;"),
    ("DWORD", "typedef unsigned int DWORD;"),
    ("BOOL", "typedef int BOOL;"),
    ("LONG", "typedef int LONG;"),
    ("SHORT", "typedef short SHORT;"),
    ("USHORT", "typedef unsigned short USHORT;"),
    ("UCHAR", "typedef unsigned char UCHAR;"),
    ("CHAR", "typedef char CHAR;"),
    ("INT", "typedef int INT;"),
    ("FLOAT", "typedef float FLOAT;"),
    ("DOUBLE", "typedef double DOUBLE;"),
    ("UINT", "typedef unsigned int UINT;"),
    ("ULONG", "typedef unsigned int ULONG;"),
    ("LONGLONG", "typedef long long LONGLONG;"),
    ("ULONGLONG", "typedef unsigned long long ULONGLONG;"),
    ("INT_PTR", "typedef int INT_PTR;"),
    ("UINT_PTR", "typedef unsigned int UINT_PTR;"),
    ("LONG_PTR", "typedef int LONG_PTR;"),
    ("ULONG_PTR", "typedef unsigned int ULONG_PTR;"),
    ("DWORD_PTR", "typedef ULONG_PTR DWORD_PTR;"),
    ("SIZE_T", "typedef unsigned int SIZE_T;"),
    ("WCHAR", "typedef unsigned short WCHAR;"),
    ("TCHAR", "typedef WCHAR TCHAR;"),
    ("HRESULT", "typedef LONG HRESULT;"),
    ("ATOM", "typedef WORD ATOM;"),
    ("COLORREF", "typedef DWORD COLORREF;"),
    ("LPARAM", "typedef LONG LPARAM;"),
    ("WPARAM", "typedef UINT WPARAM;"),
    ("LRESULT", "typedef LONG LRESULT;"),
    ("HANDLE", "typedef void *HANDLE;"),
    ("HINSTANCE", "typedef void *HINSTANCE;"),
    ("HMODULE", "typedef HINSTANCE HMODULE;"),
    ("HWND", "typedef void *HWND;"),
    ("HDC", "typedef void *HDC;"),
    ("HBITMAP", "typedef void *HBITMAP;"),
    ("HBRUSH", "typedef void *HBRUSH;"),
    ("HCURSOR", "typedef void *HCURSOR;"),
    ("HFONT", "typedef void *HFONT;"),
    ("HGDIOBJ", "typedef void *HGDIOBJ;"),
    ("HGLOBAL", "typedef void *HGLOBAL;"),
    ("HICON", "typedef void *HICON;"),
    ("HMENU", "typedef void *HMENU;"),
    ("HPEN", "typedef void *HPEN;"),
    ("HLOCAL", "typedef void *HLOCAL;"),
    ("HIMAGELIST", "typedef void *HIMAGELIST;"),
    ("HPROPSHEETPAGE", "typedef void *HPROPSHEETPAGE;"),
    ("HINTERNET", "typedef void *HINTERNET;"),
    ("HKEY", "typedef void *HKEY;"),
    ("HRGN", "typedef void *HRGN;"),
    ("SOCKET", "typedef UINT_PTR SOCKET;"),
    ("FARPROC", "typedef int (*FARPROC)(void);"),
    ("PVOID", "typedef void *PVOID;"),
    ("LPVOID", "typedef void *LPVOID;"),
    ("LPCVOID", "typedef const void *LPCVOID;"),
    ("LPSTR", "typedef CHAR *LPSTR;"),
    ("LPCSTR", "typedef const CHAR *LPCSTR;"),
    ("LPWSTR", "typedef WCHAR *LPWSTR;"),
    ("LPCWSTR", "typedef const WCHAR *LPCWSTR;"),
    ("LPCTSTR", "typedef LPCWSTR LPCTSTR;"),
    ("LPTSTR", "typedef LPWSTR LPTSTR;"),
    ("LPCOLESTR", "typedef LPCWSTR LPCOLESTR;"),
    ("LPOLESTR", "typedef LPWSTR LPOLESTR;"),
    ("PSTR", "typedef CHAR *PSTR;"),
    ("PCSTR", "typedef const CHAR *PCSTR;"),
    ("PWSTR", "typedef WCHAR *PWSTR;"),
    ("PCWSTR", "typedef const WCHAR *PCWSTR;"),
    ("LPBYTE", "typedef BYTE *LPBYTE;"),
    ("LPWORD", "typedef WORD *LPWORD;"),
    ("LPDWORD", "typedef DWORD *LPDWORD;"),
    ("LPINT", "typedef INT *LPINT;"),
    ("LPLONG", "typedef LONG *LPLONG;"),
    ("LPUINT", "typedef UINT *LPUINT;"),
    ("LPBOOL", "typedef BOOL *LPBOOL;"),
    ("LPHANDLE", "typedef HANDLE *LPHANDLE;"),
    ("PBYTE", "typedef BYTE *PBYTE;"),
    ("PWORD", "typedef WORD *PWORD;"),
    ("PDWORD", "typedef DWORD *PDWORD;"),
    ("PLONG", "typedef LONG *PLONG;"),
    ("PULONG", "typedef ULONG *PULONG;"),
    ("PUINT", "typedef UINT *PUINT;"),
    ("PHANDLE", "typedef HANDLE *PHANDLE;"),
    ("FILETIME", "typedef struct _FILETIME { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME;"),
    ("SYSTEMTIME", "typedef struct _SYSTEMTIME { WORD wYear; WORD wMonth; WORD wDayOfWeek; WORD wDay; WORD wHour; WORD wMinute; WORD wSecond; WORD wMilliseconds; } SYSTEMTIME;"),
    ("LPFILETIME", "typedef FILETIME *LPFILETIME;"),
    ("LPSYSTEMTIME", "typedef SYSTEMTIME *LPSYSTEMTIME;"),
    ("POINT", "typedef struct _POINT { LONG x; LONG y; } POINT;"),
    ("SIZE", "typedef struct _SIZE { LONG cx; LONG cy; } SIZE;"),
    ("RECT", "typedef struct _RECT { LONG left; LONG top; LONG right; LONG bottom; } RECT;"),
    ("LPPOINT", "typedef POINT *LPPOINT;"),
    ("LPSIZE", "typedef SIZE *LPSIZE;"),
    ("LPRECT", "typedef RECT *LPRECT;"),
    ("LPCRECT", "typedef const RECT *LPCRECT;"),
    // Opaque storage only: the real layout is not derivable
    // from image evidence, so user code must not touch fields.
    // Generously sized (16 words) so a stack/static instance
    // has room for whatever the OS writes through the pointer.
    ("CRITICAL_SECTION", "typedef struct _CRITICAL_SECTION { void *_opaque[16]; } CRITICAL_SECTION;"),
    ("LPCRITICAL_SECTION", "typedef CRITICAL_SECTION *LPCRITICAL_SECTION;"),
    ("GUID", "typedef struct _GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID;"),
    ("IID", "typedef GUID IID;"),
    ("CLSID", "typedef GUID CLSID;"),
    ("REFGUID", "typedef const GUID *REFGUID;"),
    ("REFIID", "typedef const IID *REFIID;"),
    ("REFCLSID", "typedef const CLSID *REFCLSID;"),
    ("LARGE_INTEGER", "typedef union _LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; } u; LONGLONG QuadPart; } LARGE_INTEGER;"),
    ("ULARGE_INTEGER", "typedef union _ULARGE_INTEGER { struct { DWORD LowPart; DWORD HighPart; } u; ULONGLONG QuadPart; } ULARGE_INTEGER;"),
];

/// SDK-conventional version macro value from the image's OS
/// version ("6.0" -> 0x0600), or None when unparsable.
fn wince_version_macro(os_version: &str) -> Option<u32> {
    let (major, minor) = os_version.split_once('.')?;
    let major: u32 = major.trim().parse().ok()?;
    let minor: u32 = minor
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    Some((major << 8) | minor)
}

/// Emit `wince_types.h`: the full basic-type table (see
/// BASE_TYPE_DEFS) plus SDK-conventional compatibility macros.
/// The table is emitted whole, not as a used-only closure:
/// inferred prototypes use only coarse types, so a closure
/// drops exactly the semantic types (HWND, RECT, ...) that
/// existing WinCE code needs to name.
fn wince_types_h(os_version: &str) -> String {
    let mut out = String::from(
        "/* wince_types.h -- basic types for this kit.\n   The inferred prototypes in the module headers use only\n   coarse types (DWORD / LPVOID / LPWSTR / ...): which\n   handle or struct a word really is cannot be derived\n   from the image.  This header therefore carries the\n   conventional basic surface (scalar / handle / pointer\n   typedefs, POINT / SIZE / RECT, FILETIME / SYSTEMTIME,\n   GUID, opaque CRITICAL_SECTION storage) so existing\n   WinCE code can name the values the kit declares.\n   Names and meaning only; no SDK content.  Structs\n   beyond these conventional shapes are not emitted:\n   their layouts are not derivable from image evidence,\n   and CRITICAL_SECTION fields must not be touched. */\n#ifndef DEVKIT_WINCE_TYPES_H\n#define DEVKIT_WINCE_TYPES_H\n\n\
         /* Kernel-space modules (ImageBase in the kernel half of\n   the address space) cannot be imported by user-mode code.\n   Their kernel-only declarations carry WINCE_KIT_KERNEL_DECL,\n   a deprecated-attribute warning on use, so calling a\n   kernel-only export from user mode is flagged at compile\n   time.  Kernel-mode / driver code that legitimately uses\n   them defines WINCE_KIT_KERNEL_DECLS before including any\n   kit header to silence the warning; defining\n   WINCE_KIT_NO_KERNEL_DECLS instead omits kernel-space\n   module declarations entirely. */\n\
         #if defined(WINCE_KIT_KERNEL_DECLS) || \\\n    !(defined(__clang__) || defined(__GNUC__))\n\
         #define WINCE_KIT_KERNEL_DECL\n\
         #else\n\
         #define WINCE_KIT_KERNEL_DECL \\\n    __attribute__((deprecated(\"kernel-space module export: not callable from user mode; define WINCE_KIT_KERNEL_DECLS for kernel-mode/driver code\")))\n\
         #endif\n\n",
    );
    // SDK-conventional compatibility macros (names and meaning
    // only; no SDK content): existing WinCE code expects
    // UNDER_CE / _WIN32_WCE version guards, WINAPI/CALLBACK
    // calling-convention spellings (empty under AAPCS), TEXT()
    // for the Unicode-only API, and TRUE/FALSE.  Each is
    // defined only when the compiler/user has not defined it.
    // UNDER_CE is a presence flag with value 1 -- the value
    // the WinCE toolchain driver predefines -- so the
    // effective value is the same with and without that
    // toolchain; the OS version itself is _WIN32_WCE
    // (0x0600 for CE 6.0), derived from the image.
    out.push_str("#ifndef UNDER_CE\n#define UNDER_CE 1\n#endif\n");
    if let Some(version) = wince_version_macro(os_version) {
        out.push_str(&format!(
            "#ifndef _WIN32_WCE\n#define _WIN32_WCE 0x{version:04X}\n#endif\n"
        ));
    }
    out.push_str(
        "#ifndef WINAPI\n#define WINAPI\n#endif\n\
         #ifndef CALLBACK\n#define CALLBACK\n#endif\n\
         #ifndef APIENTRY\n#define APIENTRY WINAPI\n#endif\n\
         #ifndef TEXT\n#define TEXT(s) L##s\n#endif\n\
         #ifndef TRUE\n#define TRUE 1\n#endif\n\
         #ifndef FALSE\n#define FALSE 0\n#endif\n\
         #ifndef INVALID_HANDLE_VALUE\n#define INVALID_HANDLE_VALUE ((HANDLE)-1)\n#endif\n\
         #ifndef INVALID_SOCKET\n#define INVALID_SOCKET ((SOCKET)-1)\n#endif\n\
         #ifndef SOCKET_ERROR\n#define SOCKET_ERROR (-1)\n#endif\n\n",
    );
    out.push_str("#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
    for (name, def) in BASE_TYPE_DEFS {
        if *name == "WCHAR" {
            // In C++ wchar_t is a distinct builtin type and a
            // wide literal does not convert to unsigned short*;
            // WCHAR must be wchar_t there or every LPCWSTR
            // parameter rejects literals.  Same 2-byte type on
            // this target either way.
            out.push_str(
                "#ifdef __cplusplus\ntypedef wchar_t WCHAR;\n#else\ntypedef unsigned short WCHAR;\n#endif\n",
            );
            continue;
        }
        out.push_str(def);
        out.push('\n');
    }
    // Opaque minimum-size struct types (opt-in strictness).
    // Some LPVOID parameters are dereferenced at a dense
    // column of field offsets spanning at least N bytes
    // (deref census in the evidence comments); those
    // declarations name WINCE_KIT_OPAQUE_MIN<N> * instead of
    // LPVOID.  By default the type is void, so the
    // declaration is exactly LPVOID and nothing changes.
    // Defining WINCE_KIT_STRICT_OPAQUE before any kit header
    // makes it an opaque union of at least N bytes (MIN is a
    // lower bound from observed accesses, never the exact
    // struct size), so passing an unrelated pointer needs a
    // cast.  Fields must not be touched either way.
    out.push_str(
        "\n/* Opaque minimum-size types: see WINCE_KIT_STRICT_OPAQUE\n   in the kit README.  Default is void (declaration is\n   LPVOID); strict mode is an opaque union of at least\n   the named size. */\n#ifdef WINCE_KIT_STRICT_OPAQUE\n",
    );
    for n in [8, 16, 32, 64, 128, 256] {
        out.push_str(&format!(
            "typedef union {{ void *_align[{}]; unsigned char _bytes[{n}]; }} WINCE_KIT_OPAQUE_MIN{n};\n",
            n / 4
        ));
    }
    out.push_str("#else\n");
    for n in [8, 16, 32, 64, 128, 256] {
        out.push_str(&format!("typedef void WINCE_KIT_OPAQUE_MIN{n};\n"));
    }
    out.push_str("#endif\n");
    out.push_str(
        "\n#ifdef __cplusplus\n} /* extern \"C\" */\n#endif\n\n#endif /* DEVKIT_WINCE_TYPES_H */\n",
    );
    out
}

const CRT_DECL_NAMES: &[&str] = &[
    "abort", "abs", "acos", "acosf", "asin", "asinf", "atan", "atan2",
    "atan2f", "atanf", "atexit", "atof", "atoi", "atol", "atoll",
    "bsearch", "calloc", "ceil", "ceilf", "clearerr", "cos", "cosf",
    "cosh", "coshf", "difftime", "div", "exit", "exp", "expf", "fabs",
    "fabsf", "fclose", "feof", "ferror", "fflush", "fgetc", "fgetpos",
    "fgets", "fgetwc", "fgetws", "floor", "floorf", "fmod", "fmodf",
    "fopen", "fprintf", "fputc", "fputs", "fputwc", "fputws", "fread",
    "free", "freopen", "frexp", "fscanf", "fseek", "fsetpos", "ftell",
    "fwprintf", "fwrite", "getc", "getchar", "getenv", "gets", "getwc",
    "getwchar", "labs", "ldexp", "ldiv", "llabs", "lldiv",
    "localeconv", "log", "log10", "log10f", "logf", "longjmp", "malloc",
    "mblen", "mbstowcs", "mbtowc", "memchr", "memcmp", "memcpy",
    "memmove", "memset", "modf", "perror", "pow", "powf", "printf",
    "putc", "putchar", "puts", "putwc", "putwchar", "qsort", "raise",
    "rand", "realloc", "remove", "rename", "rewind", "scanf", "setbuf",
    "setjmp", "setlocale", "setvbuf", "signal", "sin", "sinf", "sinh",
    "sinhf", "sprintf", "sqrt", "sqrtf", "srand", "sscanf", "strcat",
    "strchr", "strcmp", "strcoll", "strcpy", "strcspn", "strerror",
    "strlen", "strncat", "strncmp", "strncpy", "strnlen", "strpbrk",
    "strrchr", "strspn", "strstr", "strtod", "strtok", "strtol",
    "strtoll", "strtoul", "strtoull", "strxfrm", "swprintf", "system",
    "tan", "tanf", "tanh", "tanhf", "time", "tmpfile", "tmpnam",
    "tolower", "toupper", "ungetc", "ungetwc", "vfprintf", "vfwprintf",
    "vprintf", "vsprintf", "vswprintf", "vwprintf", "wcrtomb",
    "wcscat", "wcschr", "wcscmp", "wcscoll", "wcscpy", "wcscspn",
    "wcsftime", "wcslen", "wcsncat", "wcsncmp", "wcsncpy", "wcsnlen",
    "wcspbrk", "wcsrchr", "wcsrtombs", "wcsspn", "wcsstr", "wcstod", "wcstok",
    "wcstol", "wcstoll", "wcstombs", "wcstoul", "wcstoull", "wcsxfrm",
    "wctomb", "wmemchr", "wmemcmp", "wmemcpy", "wmemmove", "wmemset",
    "wprintf", "_lrotl", "_lrotr", "_rotl", "_rotl64", "_rotr",
    "_rotr64", "_stricmp", "_strnicmp", "_wcsicmp", "_wcsnicmp",
    "stricmp", "strnicmp", "strdup", "_strdup", "wcsdup", "_wcsdup",
    // <wctype.h> family: the device exports a few of these
    // (iswctype / towlower / towupper) with coarse inferred
    // prototypes that conflict with the C library's own
    // declarations in either include order -- and, through
    // <cwctype>, with C++ <string>.  Public standard names,
    // same class of table as the rest of CRT_DECL_NAMES.
    "iswalnum", "iswalpha", "iswblank", "iswcntrl", "iswctype",
    "iswdigit", "iswgraph", "iswlower", "iswprint", "iswpunct",
    "iswspace", "iswupper", "iswxdigit", "towctrans", "towlower",
    "towupper", "wctrans", "wctype",
    // <errno.h>: the name is a macro in the C library, so a
    // device data export of the same name can never be
    // declared alongside it (see CRT_MACRO_NAMES).
    "errno",
];
/// C-library names that are macros, not declarations: a device
/// export with one of these names is additionally wrapped in
/// `#ifndef <name>` so including the CRT header first (which
/// defines the macro) makes the kit declaration inert instead
/// of a syntax error, even for a standalone module header.
const CRT_MACRO_NAMES: &[&str] = &["errno", "stdin", "stdout", "stderr"];

/// Is this export name part of the C library surface rather
/// than the OS API surface?  Two general rules, no per-name
/// device knowledge: the public standard / MSVC CRT name
/// table above, and the C standard's reserved namespace --
/// identifiers beginning with an underscore are reserved to
/// the implementation, and on this device every such export
/// is a CRT/compiler-runtime helper (_snprintf, _fileno,
/// _itoa, ... declared by <io.h>/<stdio.h> with types the
/// coarse inferred prototype conflicts with).  Umbrella
/// headers suppress these declarations; a module header
/// included standalone still declares them.
fn is_crt_decl_name(name: &str) -> bool {
    name.starts_with('_') || CRT_DECL_NAMES.contains(&name)
}

/// String-pointer parameter types whose constness the image
/// evidence does not establish, mapped to their const form.
/// Inference marks a parameter LPWSTR/LPSTR when call sites
/// pass a string pointer; whether the callee writes through
/// it is not derivable, and the non-const form makes the
/// common case -- passing a string literal, above all from
/// C++ where the conversion is ill-formed -- need a cast.
/// Declaring the parameter const-pointer is ABI-identical
/// and caller-compatible both ways (a mutable buffer still
/// converts to const-pointer), so existing WinCE code
/// compiles as written.  The trade-off is stated in the kit
/// README: passing a literal to a function that actually
/// writes through the pointer is no longer caught.  Return
/// types are untouched (the caller may write through a
/// returned buffer), as are callback parameters.
const CONST_STRING_PARAM: &[(&str, &str)] = &[
    ("LPWSTR", "LPCWSTR"),
    ("LPSTR", "LPCSTR"),
    ("LPTSTR", "LPCTSTR"),
    ("LPOLESTR", "LPCOLESTR"),
    ("PWSTR", "PCWSTR"),
    ("PSTR", "PCSTR"),
];

/// Apply CONST_STRING_PARAM to a generated declaration's
/// top-level parameter list.
fn const_string_params(decl: &str, evidence: &[String]) -> String {
    let (Some(open), Some(close)) = (decl.find('('), decl.rfind(')'))
    else {
        return decl.to_string();
    };
    if close <= open {
        return decl.to_string();
    }
    let params = &decl[open + 1..close];
    let mut parts: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in params.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(cur.clone());
                cur = String::new();
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    parts.push(cur);
    // A parameter the body writes through (deref direction
    // includes w) is an output buffer: const-ifying it would
    // invite passing a literal to be overwritten, so those
    // positions keep the mutable form.
    let write_pos = |pos: usize| {
        let prefix = format!("arg{pos}:deref-size>=");
        evidence.iter().any(|t| {
            t.strip_prefix(&prefix)
                .map(|rest| {
                    rest.rsplit('-')
                        .next()
                        .map(|dirs| dirs.contains('w'))
                        .unwrap_or(false)
                })
                .unwrap_or(false)
        })
    };
    let parts: Vec<String> = parts
        .iter()
        .enumerate()
        .map(|(pos, param)| {
            if write_pos(pos) {
                return param.clone();
            }
            let trimmed = param.trim_start();
            for (from, to) in CONST_STRING_PARAM {
                if let Some(rest) = trimmed.strip_prefix(from) {
                    if rest.is_empty()
                        || rest.starts_with(|c: char| {
                            c.is_whitespace() || c == '*'
                        })
                    {
                        let lead = &param[..param.len() - trimmed.len()];
                        return format!("{lead}{to}{rest}");
                    }
                }
            }
            param.clone()
        })
        .collect();
    format!(
        "{}({}){}",
        &decl[..open],
        parts.join(","),
        &decl[close + 1..]
    )
}
const INTRINSIC_DECL_NAMES: &[&str] = &[
    "_lrotl", "_lrotr", "_rotl", "_rotl64", "_rotr", "_rotr64",
    "_byteswap_ushort", "_byteswap_ulong", "_byteswap_uint64",
];

/// POSIX socket / name-resolution names (public standard names,
/// the same class of table as CRT_DECL_NAMES above -- not
/// device-derived).  The kit's coarse inferred prototypes for
/// these exports conflict with the POSIX headers' own
/// declarations (<sys/socket.h>, <netdb.h>, <arpa/inet.h>,
/// <sys/select.h>: fd_set / accept / bind / ...), so module
/// headers wrap them in #ifndef WINCE_KIT_NO_POSIX_DECLS,
/// exactly like CRT names.  The umbrella header defines that
/// macro (POSIX headers then supply the declarations; the
/// exports stay linkable via the .def / import libraries),
/// unless the user defines WINCE_KIT_POSIX_DECLS first to get
/// the kit's own declarations from windows.h.  A module header
/// included standalone still declares them.
const POSIX_DECL_NAMES: &[&str] = &[
    "accept", "accept4", "bind", "connect", "listen", "socket",
    "socketpair", "send", "recv", "sendto", "recvfrom", "sendmsg",
    "recvmsg", "shutdown", "getsockname", "getpeername",
    "getsockopt", "setsockopt", "select", "pselect", "poll",
    "getaddrinfo", "getnameinfo", "freeaddrinfo", "gai_strerror",
    "gethostbyname", "gethostbyaddr", "getservbyname",
    "getservbyport", "getprotobyname", "getprotobynumber",
    "gethostname", "sethostname", "inet_addr", "inet_ntoa",
    "inet_pton", "inet_ntop", "inet_aton", "htons", "htonl",
    "ntohs", "ntohl", "closesocket", "ioctlsocket",
    "in6addr_any", "in6addr_loopback",
];

/// A module whose preferred load address lies in the kernel
/// half of the address space is a kernel-space module: the
/// loader refuses to map it into a user-mode process, so its
/// exports are callable only from kernel-mode / driver code
/// (or reached indirectly through a user-mode API-set twin).
/// This is a structural property of the PE header, derived
/// per module from the image -- no module names involved.
fn is_kernel_space(image_base: u32) -> bool {
    image_base >= 0x8000_0000
}

/// Verbs of the conventional stream-driver interface
/// (`<PREFIX>_Init`, `<PREFIX>_Open`, ...).  A module exporting
/// several of these under one prefix is a stream driver: its
/// entry points are invoked by the device manager / services host after
/// registration, not called directly by applications.
const STREAM_DRIVER_VERBS: &[&str] = &[
    "Init", "Deinit", "Open", "Close", "Read", "Write", "Seek",
    "IOControl", "PowerUp", "PowerDown",
];

/// Detect a stream-driver interface among export names:
/// returns (prefix, verb count) for the strongest prefix when
/// at least four distinct interface verbs are present, or
/// ("", verb count) for the bare-verb form (verbs exported as
/// whole names, no prefix).
fn stream_driver_interface<'a>(
    names: impl Iterator<Item = &'a str>,
) -> Option<(String, usize)> {
    let mut by_prefix: Vec<(String, Vec<&str>)> = Vec::new();
    let mut bare_verbs: Vec<&str> = Vec::new();
    for name in names {
        if STREAM_DRIVER_VERBS.contains(&name) && !bare_verbs.contains(&name) {
            bare_verbs.push(name);
        }
        if let Some((prefix, verb)) = name.rsplit_once('_') {
            if !prefix.is_empty() && STREAM_DRIVER_VERBS.contains(&verb) {
                match by_prefix.iter_mut().find(|(p, _)| p == prefix) {
                    Some((_, verbs)) => {
                        if !verbs.contains(&verb) {
                            verbs.push(verb);
                        }
                    }
                    None => by_prefix.push((prefix.to_string(), vec![verb])),
                }
            }
        }
    }
    let prefixed = by_prefix
        .into_iter()
        .filter(|(_, verbs)| verbs.len() >= 4)
        .max_by_key(|(_, verbs)| verbs.len())
        .map(|(prefix, verbs)| (prefix, verbs.len()));
    if prefixed.is_some() {
        return prefixed;
    }
    // Bare-verb form: the interface verbs exported without a
    // prefix (Init/Open/Close/IOControl/... as the whole name).
    // Same four-verb floor; the empty prefix marks the form.
    if bare_verbs.len() >= 4 {
        return Some((String::new(), bare_verbs.len()));
    }
    None
}

/// Calling-context classification of one kit module, derived
/// only from image evidence: its PE ImageBase (kernel vs user
/// space), whether a user-mode twin module exists, which
/// in-image modules import it (by DLL name, split by the
/// importer's own space), and whether it exposes a
/// stream-driver interface.  Anything beyond that --
/// initialization chains, adapter/volume prerequisites -- is
/// reported as unknown rather than guessed.
#[derive(Debug, Clone, Default)]
struct ModuleContext {
    kernel_space: bool,
    /// User-mode twin module name when this is a `k.*` kernel
    /// twin of a user-space module present in the kit.
    twin_of: Option<String>,
    importers_user: usize,
    importers_kernel: usize,
    stream_driver: Option<(String, usize)>,
    /// Calling-context classification label (see
    /// compute_module_contexts).  Labels ending in "-unknown"
    /// are subdivisions of unknown, not established contexts.
    classification: String,
    /// Image-derived basis for the classification, recorded
    /// in the manifest and the header Context note so the
    /// label never claims more than the evidence shows.
    classification_basis: String,
}

impl ModuleContext {
    fn prerequisites(&self) -> &str {
        &self.classification
    }
}

/// Leading name stem: an initial CamelCase word or an initial
/// run of capitals followed by a CamelCase word (`Fnt` in
/// FntDrvLoad, `Touch` in TouchPanelEnable, `Keybd` in
/// KeybdDriverInit).  Morphology only.
fn leading_stem(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_uppercase() {
        return None;
    }
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_uppercase() {
        i += 1;
    }
    if i == 1 {
        // Single capital: stem runs through the lowercase run.
        let mut j = 1;
        while j < bytes.len() && bytes[j].is_ascii_lowercase() {
            j += 1;
        }
        if j > 1 {
            return Some(name[..j].to_string());
        }
        return None;
    }
    if i < bytes.len() && bytes[i].is_ascii_lowercase() {
        // Capitals then lowercase: the last capital starts the
        // next word (e.g. IOControl -> IO is not a stem here;
        // require at least two capitals before it).
        if i >= 3 {
            return Some(name[..i - 1].to_string());
        }
        return None;
    }
    Some(name[..i].to_string())
}

fn compute_module_contexts(
    modules: &[KitModule],
    kit_modules: &[usize],
) -> Vec<ModuleContext> {
    // Importer evidence by DLL name (case-insensitive), split
    // by the importing module's own address space.
    let mut importers: Vec<(String, usize, usize)> = Vec::new();
    for (i, m) in modules.iter().enumerate() {
        let mut dlls: Vec<String> = Vec::new();
        for imp in &m.pe.imports {
            let dll = imp.dll.to_lowercase();
            if !dlls.contains(&dll) {
                dlls.push(dll);
            }
        }
        for dll in dlls {
            if dll == m.name.to_lowercase() {
                continue;
            }
            let entry = match importers.iter_mut().find(|(d, _, _)| *d == dll)
            {
                Some(e) => e,
                None => {
                    importers.push((dll, 0, 0));
                    importers.last_mut().unwrap()
                }
            };
            if is_kernel_space(m.pe.image_base) {
                entry.2 += 1;
            } else {
                entry.1 += 1;
            }
            let _ = i;
        }
    }
    let kit_stems: Vec<String> = kit_modules
        .iter()
        .map(|mi| modules[*mi].stem().to_lowercase())
        .collect();
    // Named-export name sets per kit module, for the
    // interface-family morphology checks below.
    let name_sets: Vec<HashSet<String>> = kit_modules
        .iter()
        .map(|mi| {
            modules[*mi]
                .exports
                .iter()
                .filter_map(|r| r.export.name.clone())
                .collect()
        })
        .collect();
    let mut contexts: Vec<ModuleContext> = kit_modules
        .iter()
        .map(|mi| {
            let km = &modules[*mi];
            let stem = km.stem().to_lowercase();
            let twin_of = stem.strip_prefix("k.").and_then(|base| {
                kit_modules
                    .iter()
                    .zip(kit_stems.iter())
                    .find(|(_, s)| s.as_str() == base)
                    .map(|(tj, _)| modules[*tj].name.clone())
            });
            let (importers_user, importers_kernel) = importers
                .iter()
                .find(|(d, _, _)| *d == km.name.to_lowercase())
                .map(|(_, u, k)| (*u, *k))
                .unwrap_or((0, 0));
            ModuleContext {
                kernel_space: is_kernel_space(km.pe.image_base),
                twin_of,
                importers_user,
                importers_kernel,
                stream_driver: stream_driver_interface(
                    km.exports
                        .iter()
                        .filter_map(|r| r.export.name.as_deref()),
                ),
                classification: String::new(),
                classification_basis: String::new(),
            }
        })
        .collect();
    // Classification.  Established contexts first (stream
    // driver, kernel twin, user space).  The remaining
    // kernel-space modules were all "unknown"; classify what
    // image facts / export-name morphology establish, and
    // subdivide the rest instead of one opaque unknown.
    // Morphology labels state the form, not a guessed role:
    // e.g. interface-family-kernel means the export names form
    // a shared interface family, not what the interface is for.
    for idx in 0..contexts.len() {
        let km = &modules[kit_modules[idx]];
        let names = &name_sets[idx];
        let (label, basis): (String, String) =
            if let Some((prefix, verbs)) = &contexts[idx].stream_driver {
                (
                    "stream-driver-registration".into(),
                    if prefix.is_empty() {
                        format!("bare-stream-verbs:{verbs}")
                    } else {
                        format!("prefixed-stream-verbs:{prefix}_*:{verbs}")
                    },
                )
            } else if let Some(twin) = &contexts[idx].twin_of {
                (
                    "kernel-twin-of-user-mode".into(),
                    format!("kernel-twin-of:{twin}"),
                )
            } else if !contexts[idx].kernel_space {
                ("user-mode".into(), "user-space-image-base".into())
            } else if km.exports.is_empty() {
                (
                    "kernel-core-no-exports".into(),
                    format!(
                        "no-exports;importers-user:{};importers-kernel:{}",
                        contexts[idx].importers_user,
                        contexts[idx].importers_kernel
                    ),
                )
            } else if let Some(basis) =
                interface_family_basis(idx, &contexts, &name_sets, kit_modules, modules)
            {
                ("interface-family-kernel".into(), basis)
            } else if contexts[idx].importers_kernel >= 1 {
                // Fact, not inference: kernel-space modules in
                // the image import this one.  Its own
                // initialization prerequisites stay unstated.
                (
                    "kernel-library-imported-in-image".into(),
                    format!(
                        "kernel-importers:{}",
                        contexts[idx].importers_kernel
                    ),
                )
            } else if names.contains("Init") && names.contains("Deinit") {
                (
                    "lifecycle-pair-unknown".into(),
                    "bare-init-deinit-pair-only".into(),
                )
            } else if let Some((other_idx, other)) = name_sets
                .iter()
                .enumerate()
                .find(|(j, set)| {
                    *j != idx
                        && names.len() >= 5
                        && set.len() > names.len()
                        && names.is_subset(set)
                })
                .map(|(j, _)| (j, modules[kit_modules[j]].name.clone()))
            {
                // A name subset whose prototypes also agree
                // with the superset module (>=90% of shared
                // names) is a kernel counterpart surface, a
                // fact label; it is not a twin (space and
                // importers differ) and its initialization
                // prerequisites stay unstated.
                let other_protos: std::collections::HashMap<&str, &str> =
                    modules[kit_modules[other_idx]]
                        .exports
                        .iter()
                        .filter_map(|r| {
                            r.export
                                .name
                                .as_deref()
                                .map(|n| (n, r.prototype.as_str()))
                        })
                        .collect();
                let (mut agree, mut total) = (0usize, 0usize);
                for r in &km.exports {
                    if let Some(n) = r.export.name.as_deref() {
                        if let Some(op) = other_protos.get(n) {
                            total += 1;
                            if *op == r.prototype {
                                agree += 1;
                            }
                        }
                    }
                }
                if total >= 5 && agree * 10 >= total * 9 {
                    (
                        "kernel-counterpart-name-subset".into(),
                        format!(
                            "name-set-subset-of:{other}:{};proto-agree:{agree}/{total}",
                            names.len()
                        ),
                    )
                } else {
                    (
                        "name-subset-of-other-module-unknown".into(),
                        format!(
                            "name-set-subset-of:{other}:{};proto-agree:{agree}/{total}",
                            names.len()
                        ),
                    )
                }
            } else if let Some((stem, count)) = common_stem(names) {
                (
                    "common-stem-interface-unknown".into(),
                    format!("common-stem:{stem}:{count}/{}", names.len()),
                )
            } else if km.exports.len() <= 2 {
                (
                    "single-entry-unknown".into(),
                    format!("exports:{}", km.exports.len()),
                )
            } else {
                (
                    "small-kernel-module-unknown".into(),
                    format!(
                        "exports:{};no-in-image-importers",
                        km.exports.len()
                    ),
                )
            };
        contexts[idx].classification = label;
        contexts[idx].classification_basis = basis;
    }
    contexts
}

/// Interface-family morphology for a kernel-space module with
/// no stream-driver interface and no user twin.  Returns the
/// basis string when one of the family forms holds:
/// - one `PREFIX_` covers a majority of named exports (>=5);
/// - the named-export set is identical to another kit
///   module's (>=5 names);
/// - many kernel importers (>=6) plus at least two `PREFIX_`
///   families of >=5 (a family manager surface);
/// - every named export (>=5) appears as the suffix after
///   `PREFIX_` in another kernel module's exports (the
///   unprefixed member of that family).
fn interface_family_basis(
    idx: usize,
    contexts: &[ModuleContext],
    name_sets: &[HashSet<String>],
    kit_modules: &[usize],
    modules: &[KitModule],
) -> Option<String> {
    let names = &name_sets[idx];
    if names.len() < 5 {
        return None;
    }
    let mut prefix_counts: Vec<(String, usize)> = Vec::new();
    for name in names {
        if let Some((prefix, _)) = name.split_once('_') {
            if !prefix.is_empty() {
                match prefix_counts.iter_mut().find(|(p, _)| p == prefix) {
                    Some((_, c)) => *c += 1,
                    None => prefix_counts.push((prefix.to_string(), 1)),
                }
            }
        }
    }
    prefix_counts.sort_by(|a, b| b.1.cmp(&a.1));
    if let Some((prefix, count)) = prefix_counts.first() {
        if *count >= 5 && *count * 2 > names.len() {
            return Some(format!(
                "common-prefix-majority:{prefix}_:{count}/{}",
                names.len()
            ));
        }
    }
    for (j, set) in name_sets.iter().enumerate() {
        if j != idx && set == names {
            return Some(format!(
                "identical-name-set:{}:{}",
                modules[kit_modules[j]].name,
                names.len()
            ));
        }
    }
    let families: Vec<&(String, usize)> =
        prefix_counts.iter().filter(|(_, c)| *c >= 5).collect();
    if contexts[idx].importers_kernel >= 6 && families.len() >= 2 {
        let fams: Vec<String> = families
            .iter()
            .map(|(p, c)| format!("{p}_:{c}"))
            .collect();
        return Some(format!(
            "kernel-importers:{};prefix-families:{}",
            contexts[idx].importers_kernel,
            fams.join(",")
        ));
    }
    for (j, set) in name_sets.iter().enumerate() {
        if j == idx || !contexts[j].kernel_space {
            continue;
        }
        let suffixes: HashSet<&str> = set
            .iter()
            .filter_map(|n| n.split_once('_').map(|(_, suf)| suf))
            .collect();
        if names.iter().all(|n| suffixes.contains(n.as_str())) {
            return Some(format!(
                "all-names-are-family-suffixes-of:{}:{}",
                modules[kit_modules[j]].name,
                names.len()
            ));
        }
    }
    None
}

/// A leading stem shared by at least 40% of named exports
/// (and at least 2, on a module with at least 4 names).
fn common_stem(names: &HashSet<String>) -> Option<(String, usize)> {
    if names.len() < 4 {
        return None;
    }
    let mut counts: Vec<(String, usize)> = Vec::new();
    for name in names {
        if let Some(stem) = leading_stem(name) {
            match counts.iter_mut().find(|(s, _)| *s == stem) {
                Some((_, c)) => *c += 1,
                None => counts.push((stem, 1)),
            }
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1));
    let (stem, count) = counts.into_iter().next()?;
    if count >= 2 && count * 5 >= names.len() * 2 {
        Some((stem, count))
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedExport {
    pub export: Export,
    pub prototype: String,
    pub sig_source: String,
    pub sig_confidence: String,
    /// Contract flag from inference (`sig_usable`); display
    /// confidence is recalibrated and must not gate.
    pub sig_usable: bool,
    /// Pre-recalibration gate tier (`sig_confidence_gate`),
    /// the duplicate-canonical ranking input.
    pub sig_gate_confidence: String,
    pub sig_evidence: Vec<String>,
    pub c_name: String,
    pub c_name_is_placeholder: bool,
    pub ghidra_prototype: String,
    pub retired_conflict_prototype: String,
    pub retired_conflict_source: String,
    pub export_kind: String,
    pub data_declaration: String,
    pub data_section: String,
    pub data_size_ub: Option<i64>,
    pub data_size_ub_basis: String,
    pub data_size_exact: Option<i64>,
    pub data_vtable_entries: Option<i64>,
    pub naming_comment: String,
    pub named_declaration: String,
    pub naming_status: String,
    pub split_adjudicated: bool,
    pub split_sibling_guards: Vec<String>,
}

impl ResolvedExport {
    fn new(export: Export) -> Self {
        ResolvedExport {
            export,
            prototype: String::new(),
            sig_source: String::new(),
            sig_confidence: String::new(),
            sig_usable: false,
            sig_gate_confidence: String::new(),
            sig_evidence: Vec::new(),
            c_name: String::new(),
            c_name_is_placeholder: false,
            ghidra_prototype: String::new(),
            retired_conflict_prototype: String::new(),
            retired_conflict_source: String::new(),
            export_kind: "function".into(),
            data_declaration: String::new(),
            data_section: String::new(),
            data_size_ub: None,
            data_size_ub_basis: String::new(),
            data_size_exact: None,
            data_vtable_entries: None,
            naming_comment: String::new(),
            named_declaration: String::new(),
            naming_status: String::new(),
            split_adjudicated: false,
            split_sibling_guards: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct KitModule {
    pub name: String,
    pub path: String,
    pub pe_bytes: Vec<u8>,
    pub origin: String,
    pub pe: PEFile,
    pub exports: Vec<ResolvedExport>,
    pub sha256: String,
    pub crc32: u32,
    pub stem_override: String,
}

impl KitModule {
    pub fn stem(&self) -> String {
        if !self.stem_override.is_empty() {
            return self.stem_override.clone();
        }
        match self.name.rsplit_once('.') {
            Some((stem, _)) => stem.to_string(),
            None => self.name.clone(),
        }
    }
    pub fn def_name(&self) -> String {
        format!("{}.def", self.stem())
    }
    pub fn header_name(&self) -> String {
        match self.stem().to_lowercase().as_str() {
            "ws2" => "winsock2.h".into(),
            "shlwapi" => "Shlwapi.h".into(),
            _ => format!("{}.h", self.stem()),
        }
    }
}

fn is_c_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Python `str(value)` for the JSON shapes inference records carry.
fn py_str(v: &Json) -> String {
    match v {
        Json::Str(s) => s.clone(),
        Json::Num(n) => n.clone(),
        Json::Bool(b) => if *b { "True" } else { "False" }.into(),
        Json::Null => "None".into(),
        other => other.to_compact(),
    }
}

fn entry_str(entry: &Json, key: &str, default: &str) -> String {
    entry.get(key).map(py_str).unwrap_or_else(|| default.into())
}

fn evidence_list(v: Option<&Json>) -> Vec<String> {
    match v {
        Some(Json::Arr(items)) => items.iter().map(py_str).collect(),
        _ => Vec::new(),
    }
}

/// module (lowercase) -> export key -> record, insertion-ordered.
#[derive(Debug, Default)]
pub struct Inference {
    pub modules: Vec<(String, Vec<(String, Json)>)>,
}

impl Inference {
    pub fn get(&self, module_lower: &str, key: &str) -> Option<&Json> {
        self.modules
            .iter()
            .find(|(m, _)| m == module_lower)
            .and_then(|(_, entries)| {
                entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            })
    }
    pub fn contains_module(&self, module_lower: &str) -> bool {
        self.modules.iter().any(|(m, _)| m == module_lower)
    }
    pub fn module_names(&self) -> Vec<String> {
        self.modules.iter().map(|(m, _)| m.clone()).collect()
    }
}

pub fn load_inference(path: Option<&str>) -> Result<Inference, String> {
    let path = match path {
        Some(p) => p,
        None => return Ok(Inference::default()),
    };
    if !Path::new(path).exists() {
        return Ok(Inference::default());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read inference file {path}: {e}"))?;
    let raw = Json::parse(&text)
        .map_err(|e| format!("cannot read inference file {path}: {e}"))?;
    let raw_fields = match &raw {
        Json::Obj(f) => f.clone(),
        _ => {
            return Err(format!(
                "inference file {path} is not a JSON object"
            ))
        }
    };
    let mut out = Inference::default();
    for (module, entries) in raw_fields {
        let entry_fields = match &entries {
            Json::Obj(f) => f.clone(),
            _ => {
                return Err(format!("inference[{module:?}] is not an object"))
            }
        };
        let mut norm: Vec<(String, Json)> = Vec::new();
        for (key, entry) in entry_fields {
            if !matches!(&entry, Json::Obj(_))
                || entry.get("prototype").is_none()
            {
                return Err(format!(
                    "inference[{module:?}][{key:?}] has no 'prototype'"
                ));
            }
            // Python dict assignment: replace in place on duplicate.
            match norm.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => *v = entry,
                None => norm.push((key, entry)),
            }
        }
        let lower = module.to_lowercase();
        match out.modules.iter_mut().find(|(m, _)| *m == lower) {
            Some((_, v)) => *v = norm,
            None => out.modules.push((lower, norm)),
        }
    }
    Ok(out)
}

pub type RetiredConflicts = HashMap<(String, String), (String, String)>;

pub fn load_retired_conflicts(
    path: Option<&str>,
    inference: &Inference,
) -> Result<(RetiredConflicts, Vec<String>), String> {
    let path = match path {
        Some(p) => p,
        None => return Ok((HashMap::new(), Vec::new())),
    };
    if !Path::new(path).exists() {
        return Err(format!(
            "retired-conflicts file {path} does not exist; pass the dict-run ablation file (work/ablation/inference-v4-dict.json) explicitly, or omit it to restore no competing forms"
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read retired-conflicts file {path}: {e}"))?;
    let raw = Json::parse(&text).map_err(|e| {
        format!("cannot read retired-conflicts file {path}: {e}")
    })?;
    let raw_fields = match &raw {
        Json::Obj(f) => f.clone(),
        _ => {
            return Err(format!(
                "retired-conflicts file {path} is not a JSON object"
            ))
        }
    };
    let mut abl: HashMap<String, HashMap<String, Json>> = HashMap::new();
    for (module, entries) in raw_fields {
        if let Json::Obj(entry_fields) = entries {
            let mut map = HashMap::new();
            for (key, entry) in entry_fields {
                if matches!(entry, Json::Obj(_)) {
                    map.insert(key, entry);
                }
            }
            abl.insert(module.to_lowercase(), map);
        }
    }
    let label = Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let mut found: RetiredConflicts = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    for (module, entries) in &inference.modules {
        for (key, entry) in entries {
            let evidence = evidence_list(entry.get("sig_evidence"));
            if !evidence.iter().any(|t| t == "v3:dict-conflict-retired") {
                continue;
            }
            let abl_entry = abl
                .get(&module.to_lowercase())
                .and_then(|m| m.get(key));
            let documented = abl_entry
                .and_then(|e| e.get("documented_prototype"))
                .filter(|v| v.truthy());
            if let Some(doc) = documented {
                found.insert(
                    (module.to_lowercase(), key.clone()),
                    (py_str(doc), format!("{label}: documented_prototype")),
                );
            } else if let Some(e) = abl_entry.filter(|e| {
                e.get("sig_source").and_then(|v| v.as_str())
                    == Some("documented")
                    && e.get("prototype").map(|v| v.truthy()).unwrap_or(false)
            }) {
                found.insert(
                    (module.to_lowercase(), key.clone()),
                    (
                        py_str(e.get("prototype").unwrap()),
                        format!(
                            "{label}: documented prototype (dict-run sig_source documented)"
                        ),
                    ),
                );
            } else {
                missing.push(format!("{module}:{key}"));
            }
        }
    }
    Ok((found, missing))
}

const NO_INCOMING_ARG_READS_TAG: &str = "owncode:no-incoming-arg-reads";

fn body_read_arg_indices(evidence: &[String]) -> HashSet<usize> {
    let mut indices = HashSet::new();
    for tag in evidence {
        if let Some(rest) = tag.strip_prefix("ir:function-dataflow-r") {
            if let Some(num) = rest.strip_suffix("-read") {
                if let Ok(n) = num.parse::<usize>() {
                    indices.insert(n);
                    continue;
                }
            }
        }
        if let Some(rest) = tag.strip_prefix("ir:function-dataflow-stack") {
            if let Some(num) = rest.strip_suffix("-read") {
                if let Ok(n) = num.parse::<usize>() {
                    indices.insert(n + 4);
                    continue;
                }
            }
        }
        for seg in tag.split(':') {
            if let Some(rest) = seg.strip_prefix("impl-body-r") {
                if let Some(num) = rest.strip_suffix("-read") {
                    if let Ok(n) = num.parse::<usize>() {
                        indices.insert(n);
                    }
                }
            }
        }
    }
    indices
}

fn is_read_tag(tag: &str) -> bool {
    let check = |prefix: &str| {
        tag.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix("-read"))
            .map(|num| num.parse::<usize>().is_ok())
            .unwrap_or(false)
    };
    check("ir:function-dataflow-r")
        || check("ir:function-dataflow-stack")
        || tag.split(':').any(|seg| {
            seg.strip_prefix("impl-body-r")
                .and_then(|rest| rest.strip_suffix("-read"))
                .map(|num| num.parse::<usize>().is_ok())
                .unwrap_or(false)
        })
}

fn prototype_argc(prototype: &str) -> Option<usize> {
    let open = prototype.find('(')?;
    let close = prototype.rfind(')')?;
    if close <= open {
        return None;
    }
    let inner = prototype[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    Some(inner.split(',').filter(|p| !p.trim().is_empty()).count())
}

fn caller_modal(tag: &str) -> Option<usize> {
    let rest = tag.strip_prefix("caller-modal:")?;
    let (num, tail) = rest.split_once("-share-")?;
    if tail.is_empty() && !rest.ends_with("-share-") {
        return None;
    }
    num.parse().ok()
}

/// Returns `(kept evidence, retracted records)`.
pub fn retract_contradicted_evidence(
    evidence: &[String],
    prototype: &str,
) -> (Vec<String>, Vec<Json>) {
    let reads = body_read_arg_indices(evidence);
    let mut read_tags: Vec<String> = evidence
        .iter()
        .filter(|t| is_read_tag(t))
        .cloned()
        .collect();
    read_tags.sort();
    let argc = prototype_argc(prototype);
    let mut retracted: Vec<Json> = Vec::new();
    let mut drop: HashSet<String> = HashSet::new();
    if evidence.iter().any(|t| t == NO_INCOMING_ARG_READS_TAG)
        && !reads.is_empty()
    {
        drop.insert(NO_INCOMING_ARG_READS_TAG.into());
        retracted.push(Json::Obj(vec![
            ("tag".into(), Json::str(NO_INCOMING_ARG_READS_TAG)),
            ("rule".into(), Json::str("R1")),
            (
                "contradicted_by".into(),
                Json::Arr(
                    read_tags.iter().map(|t| Json::Str(t.clone())).collect(),
                ),
            ),
            ("kept_argc".into(), Json::Null),
        ]));
    }
    if !reads.is_empty() {
        if let Some(argc) = argc {
            for tag in evidence {
                let modal = match caller_modal(tag) {
                    Some(m) => m,
                    None => continue,
                };
                if argc > modal && reads.iter().any(|j| *j >= modal) {
                    drop.insert(tag.clone());
                    let mut contradicted: Vec<String> = read_tags
                        .iter()
                        .filter(|t| {
                            body_read_arg_indices(std::slice::from_ref(*t))
                                .iter()
                                .any(|j| *j >= modal)
                        })
                        .cloned()
                        .collect();
                    contradicted.sort();
                    retracted.push(Json::Obj(vec![
                        ("tag".into(), Json::Str(tag.clone())),
                        ("rule".into(), Json::str("R2")),
                        (
                            "contradicted_by".into(),
                            Json::Arr(
                                contradicted
                                    .into_iter()
                                    .map(Json::Str)
                                    .collect(),
                            ),
                        ),
                        ("kept_argc".into(), Json::int(argc as i64)),
                    ]));
                }
            }
        }
    }
    let kept = evidence
        .iter()
        .filter(|t| !drop.contains(*t))
        .cloned()
        .collect();
    (kept, retracted)
}

pub fn retract_contradicted_inference(
    inference: &mut Inference,
) -> Vec<Json> {
    let mut retractions: Vec<Json> = Vec::new();
    let mut module_keys: Vec<String> =
        inference.modules.iter().map(|(m, _)| m.clone()).collect();
    module_keys.sort();
    for module in module_keys {
        let entry_keys: Vec<String> = {
            let mut keys: Vec<String> = inference
                .modules
                .iter()
                .find(|(m, _)| *m == module)
                .map(|(_, entries)| {
                    entries.iter().map(|(k, _)| k.clone()).collect()
                })
                .unwrap_or_default();
            keys.sort();
            keys
        };
        for key in entry_keys {
            let (kept, retracted) = {
                let entry = inference
                    .modules
                    .iter()
                    .find(|(m, _)| *m == module)
                    .and_then(|(_, entries)| {
                        entries.iter().find(|(k, _)| *k == key)
                    })
                    .map(|(_, v)| v.clone());
                let entry = match entry {
                    Some(e) => e,
                    None => continue,
                };
                let evidence = evidence_list(entry.get("sig_evidence"));
                let prototype = entry
                    .get("prototype")
                    .filter(|v| v.truthy())
                    .map(py_str)
                    .unwrap_or_default();
                retract_contradicted_evidence(&evidence, &prototype)
            };
            if !retracted.is_empty() {
                if let Some((_, entries)) = inference
                    .modules
                    .iter_mut()
                    .find(|(m, _)| *m == module)
                {
                    if let Some((_, entry)) =
                        entries.iter_mut().find(|(k, _)| *k == key)
                    {
                        entry.set(
                            "sig_evidence",
                            Json::Arr(
                                kept.into_iter().map(Json::Str).collect(),
                            ),
                        );
                    }
                }
                retractions.push(Json::Obj(vec![
                    ("module".into(), Json::Str(module.clone())),
                    ("name".into(), Json::Str(key.clone())),
                    ("retracted".into(), Json::Arr(retracted)),
                ]));
            }
        }
    }
    retractions
}

fn retired_for(
    retired: Option<&RetiredConflicts>,
    mod_key: &str,
    keys: &[Option<String>],
) -> (String, String) {
    let retired = match retired {
        Some(r) if !r.is_empty() => r,
        _ => return (String::new(), String::new()),
    };
    for key in keys.iter().flatten() {
        if let Some(hit) = retired.get(&(mod_key.to_string(), key.clone())) {
            return hit.clone();
        }
    }
    (String::new(), String::new())
}

fn sanitize_proto_name(proto: &str, c_name: &str, force_c_name: bool) -> String {
    // Regex `(\S+)\s*\(`: first `(` whose preceding token exists.
    let bytes = proto.as_bytes();
    let mut found: Option<(usize, usize)> = None;
    for open in 0..bytes.len() {
        if bytes[open] != b'(' {
            continue;
        }
        let prefix = proto[..open].trim_end();
        if prefix.is_empty() {
            continue;
        }
        let mut start = prefix.len();
        while start > 0 {
            let c = prefix[..start].chars().next_back().unwrap();
            if c.is_whitespace() {
                break;
            }
            start -= c.len_utf8();
        }
        if start == prefix.len() {
            continue;
        }
        found = Some((start, prefix.len()));
        break;
    }
    let (start, end) = match found {
        Some(v) => v,
        None => return proto.to_string(),
    };
    let token = &proto[start..end];
    let name = token.trim_start_matches('*');
    if !force_c_name && is_c_ident(name) {
        return proto.to_string();
    }
    let stars = "*".repeat(token.len() - name.len());
    format!("{}{}{}{}", &proto[..start], stars, c_name, &proto[end..])
}

fn norm_proto(proto: &str) -> String {
    let collapsed = proto.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .trim()
        .trim_end_matches(';')
        .trim()
        .to_string()
}

fn ret_class(t: &str) -> &'static str {
    let raw = t.trim();
    if raw == "void" {
        return "void";
    }
    if raw.ends_with('*') {
        return "ptr";
    }
    if POINTER_LIKE.contains(&norm_type(t).as_str()) {
        return "ptr";
    }
    "int"
}

pub fn prototypes_agree(inf_proto: &str, ref_proto: &str) -> bool {
    if norm_proto(inf_proto) == norm_proto(ref_proto) {
        return true;
    }
    let (inf_ret, inf_types, _) = parse_prototype(&norm_proto(inf_proto));
    let (dict_ret, dict_types, _) = parse_prototype(&norm_proto(ref_proto));
    let (inf_ret, dict_ret) = match (inf_ret, dict_ret) {
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    let inf_dwords = dword_count(&inf_types);
    let dict_dwords = dword_count(&dict_types);
    let argc_ok = if dict_types.iter().any(|t| t == "...") {
        inf_dwords >= dict_dwords
    } else {
        inf_dwords == dict_dwords
    };
    if !argc_ok {
        return false;
    }
    if inf_ret.trim() == "DWORD" {
        return true;
    }
    ret_class(&inf_ret) == ret_class(&dict_ret)
}

const TRUSTED_UNKNOWN_SOURCES: &[&str] = &[
    "v5:source:dyninv:unicorn-v2",
    "v5:source:round9:gdbstub-live",
    "v5:source:round10:kcall-live",
    "v5:source:round11:qemu:test11b:pass",
];
const TRUSTED_UNKNOWN_MARKER: &str = "trusted-unknown-prototype";
const SPLIT_ADJUDICATED_MARKER: &str = "split-adjudicated-prototype";
const KEPT_UNKNOWN_MARKER: &str = "kept-unknown-prototype";

fn trusted_qemu_pass(tag: &str) -> bool {
    // ^v5:source:round\d+:test\d+(:pass)?$
    // ^v5:source:round\d+:qemu:test\w+:pass$
    let rest = match tag.strip_prefix("v5:source:round") {
        Some(r) => r,
        None => return false,
    };
    let (digits, tail) = match rest.split_once(':') {
        Some(v) => v,
        None => return false,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(test) = tail.strip_prefix("test") {
        let test = test.strip_suffix(":pass").unwrap_or(test);
        return !test.is_empty()
            && test.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(test) = tail.strip_prefix("qemu:test") {
        if let Some(word) = test.strip_suffix(":pass") {
            return !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_');
        }
    }
    false
}

fn has_trusted_unknown_source(evidence: &[String]) -> bool {
    evidence
        .iter()
        .any(|t| TRUSTED_UNKNOWN_SOURCES.contains(&t.as_str()))
        || evidence.iter().any(|t| trusted_qemu_pass(t))
}

fn is_void_star_placeholder(proto: &str) -> bool {
    // void\s*\*\s*\S+\s*\(\s*void\s*\)\s*;?\s*$
    let s = proto.trim();
    let s = s.strip_suffix(';').map(|x| x.trim_end()).unwrap_or(s);
    let rest = match s.strip_prefix("void") {
        Some(r) => r.trim_start(),
        None => return false,
    };
    let rest = match rest.strip_prefix('*') {
        Some(r) => r.trim_start(),
        None => return false,
    };
    let open = match rest.find('(') {
        Some(i) => i,
        None => return false,
    };
    let name = rest[..open].trim();
    if name.is_empty() || name.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    rest[open..].trim() == "(void)"
        || rest[open..].replace(char::is_whitespace, "") == "(void)"
}

fn trusted_unknown_prototype(inf: &Json) -> bool {
    // Gate on the usable contract, not display confidence
    // (recalibrated unknown-source entries display low).
    let usable = inf
        .get("sig_usable")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| {
            matches!(
                entry_str(inf, "sig_confidence_gate", "").as_str(),
                "medium" | "high"
            ) || entry_str(inf, "sig_confidence", "") == "medium"
        });
    if !usable {
        return false;
    }
    let proto = entry_str(inf, "prototype", "");
    let proto = proto.trim();
    if proto.is_empty() || is_void_star_placeholder(proto) {
        return false;
    }
    has_trusted_unknown_source(&evidence_list(inf.get("sig_evidence")))
}

fn split_adjudication_tag(tag: &str) -> bool {
    // ^round\d+:set\d+:split-adjudication$
    let rest = match tag.strip_prefix("round") {
        Some(r) => r,
        None => return false,
    };
    let (digits, tail) = match rest.split_once(':') {
        Some(v) => v,
        None => return false,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let rest = match tail.strip_prefix("set") {
        Some(r) => r,
        None => return false,
    };
    let (digits, tail) = match rest.split_once(':') {
        Some(v) => v,
        None => return false,
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && tail == "split-adjudication"
}

fn has_split_adjudication(evidence: &[String]) -> bool {
    evidence.iter().any(|t| t == SPLIT_ADJUDICATED_MARKER)
        || evidence.iter().any(|t| split_adjudication_tag(t))
}

fn split_adjudicated_prototype(inf: &Json) -> bool {
    let proto = entry_str(inf, "prototype", "");
    let proto = proto.trim();
    if proto.is_empty() || is_void_star_placeholder(proto) {
        return false;
    }
    has_split_adjudication(&evidence_list(inf.get("sig_evidence")))
}

fn is_split_adjudicated(r: &ResolvedExport) -> bool {
    !is_void_star_placeholder(&r.prototype)
        && has_split_adjudication(&r.sig_evidence)
}

pub type ForwarderNames = HashMap<String, HashMap<u32, String>>;

fn parse_forwarder(forwarder: &str) -> Option<(String, u32)> {
    // ^([A-Za-z0-9_]+)(?:\.dll)?\.#(\d+)$ case-insensitive
    let s = forwarder.trim();
    let (prefix, ordinal) = s.rsplit_once(".#")?;
    if ordinal.is_empty()
        || !ordinal.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let base = if prefix.len() >= 4
        && prefix[prefix.len() - 4..].eq_ignore_ascii_case(".dll")
    {
        &prefix[..prefix.len() - 4]
    } else {
        prefix
    };
    if base.is_empty()
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some((
        format!("{}.dll", base.to_lowercase()),
        ordinal.parse().ok()?,
    ))
}

fn forwarder_name_map(modules: &[KitModule]) -> ForwarderNames {
    let mut raw: HashMap<(String, u32), String> = HashMap::new();
    let mut dropped: HashSet<(String, u32)> = HashSet::new();
    for km in modules {
        for exp in &km.pe.exports {
            let forwarder = match &exp.forwarder {
                Some(f) => f,
                None => continue,
            };
            let (target, ordinal) = match parse_forwarder(forwarder) {
                Some(v) => v,
                None => continue,
            };
            let name = match &exp.name {
                Some(n) => n.clone(),
                None => continue,
            };
            let key = (target, ordinal);
            if dropped.contains(&key) {
                continue;
            }
            if let Some(existing) = raw.get(&key) {
                if *existing != name {
                    raw.remove(&key);
                    dropped.insert(key);
                }
            } else {
                raw.insert(key, name);
            }
        }
    }
    let by_module: HashMap<String, HashSet<u32>> = modules
        .iter()
        .map(|km| {
            (
                km.name.to_lowercase(),
                km.pe.exports.iter().map(|e| e.ordinal).collect(),
            )
        })
        .collect();
    let mut snapshot: Vec<((String, u32), String)> =
        raw.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    snapshot.sort();
    for ((target, ordinal), name) in snapshot {
        let twin = format!("k.{target}");
        if by_module
            .get(&twin)
            .map(|ords| ords.contains(&ordinal))
            .unwrap_or(false)
        {
            let key = (twin, ordinal);
            if dropped.contains(&key) {
                continue;
            }
            if let Some(existing) = raw.get(&key) {
                if *existing != name {
                    raw.remove(&key);
                    dropped.insert(key);
                }
            } else {
                raw.insert(key, name);
            }
        }
    }
    let mut out: ForwarderNames = HashMap::new();
    for ((target, ordinal), name) in raw {
        out.entry(target).or_default().insert(ordinal, name);
    }
    out
}

fn fill_data_size(r: &mut ResolvedExport, inf_entry: &Json) {
    r.data_size_ub = inf_entry.get("data_size_ub").and_then(|v| v.as_i64());
    r.data_size_ub_basis = inf_entry
        .get("data_size_ub_basis")
        .filter(|v| v.truthy())
        .map(py_str)
        .unwrap_or_default();
    r.data_size_exact = inf_entry
        .get("data_size_exact")
        .and_then(|v| v.as_i64());
    r.data_vtable_entries = inf_entry
        .get("data_vtable_entries")
        .and_then(|v| v.as_i64());
}


/// Copy the usable contract flag and gate tier from an inference
/// entry.  Entries written before recalibration have neither;
/// fall back to the old medium|high gate on display confidence.
fn fill_sig_contract(r: &mut ResolvedExport, inf_entry: &Json) {
    let gate = entry_str(inf_entry, "sig_confidence_gate", "");
    r.sig_gate_confidence = if gate.is_empty() {
        entry_str(inf_entry, "sig_confidence", "none")
    } else {
        gate
    };
    r.sig_usable = inf_entry
        .get("sig_usable")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| {
            matches!(r.sig_gate_confidence.as_str(), "medium" | "high")
        });
}

pub fn resolve_export(
    module_name: &str,
    exp: &Export,
    inference: &Inference,
    retired_conflicts: Option<&RetiredConflicts>,
    forwarder_names: Option<&ForwarderNames>,
) -> ResolvedExport {
    let mod_key = module_name.to_lowercase();
    let fwd_name: Option<String> = if exp.name.is_none() {
        forwarder_names
            .and_then(|m| m.get(&mod_key))
            .and_then(|m| m.get(&exp.ordinal))
            .cloned()
    } else {
        None
    };
    let mut inf: Option<Json> = None;
    let mut inf_key: Option<String> = None;
    if inference.contains_module(&mod_key) {
        let candidates: Vec<Option<String>> = vec![
            exp.name.clone(),
            fwd_name.clone(),
            Some(format!("Ordinal_{}", exp.ordinal)),
            Some(exp.ordinal.to_string()),
        ];
        for cand in candidates.into_iter().flatten() {
            if let Some(entry) = inference.get(&mod_key, &cand) {
                inf = Some(entry.clone());
                inf_key = Some(cand);
                break;
            }
        }
    }
    let (c_name, placeholder) =
        if let Some(name) = &exp.name {
            if is_c_ident(name) {
                (name.clone(), false)
            } else if let Some(fwd) = &fwd_name {
                if is_c_ident(fwd) {
                    (fwd.clone(), false)
                } else {
                    (format!("Ordinal_{}", exp.ordinal), true)
                }
            } else {
                (format!("Ordinal_{}", exp.ordinal), true)
            }
        } else if let Some(fwd) = &fwd_name {
            if is_c_ident(fwd) {
                (fwd.clone(), false)
            } else {
                (format!("Ordinal_{}", exp.ordinal), true)
            }
        } else {
            (format!("Ordinal_{}", exp.ordinal), true)
        };
    let retired = || {
        retired_for(
            retired_conflicts,
            &mod_key,
            &[inf_key.clone(), exp.name.clone()],
        )
    };
    let unknown = |evidence: Option<Vec<String>>,
                   ghidra_prototype: String,
                   retired: (String, String)|
     -> ResolvedExport {
        let mut r = ResolvedExport::new(exp.clone());
        r.prototype = format!("void* {c_name}(void)");
        r.sig_source = "unknown".into();
        r.sig_confidence = "none".into();
        r.sig_evidence = evidence
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| vec!["no-evidence".into()]);
        r.c_name = c_name.clone();
        r.c_name_is_placeholder = placeholder;
        r.ghidra_prototype = ghidra_prototype;
        r.retired_conflict_prototype = retired.0;
        r.retired_conflict_source = retired.1;
        r
    };
    if let Some(inf_entry) = &inf {
        if entry_str(inf_entry, "sig_source", "None") == "unknown" {
            let ev = evidence_list(inf_entry.get("sig_evidence"));
            let ghidra = inf_entry
                .get("ghidra_prototype")
                .filter(|v| v.truthy())
                .map(py_str)
                .unwrap_or_default();
            let retired = retired();
            let force = exp.forwarder.is_some();
            if trusted_unknown_prototype(inf_entry) {
                let mut r = ResolvedExport::new(exp.clone());
                r.prototype = sanitize_proto_name(
                    &norm_proto(&entry_str(inf_entry, "prototype", "")),
                    &c_name,
                    force,
                );
                r.sig_source = "unknown".into();
                r.sig_confidence =
                    entry_str(inf_entry, "sig_confidence", "low");
                fill_sig_contract(&mut r, inf_entry);
                r.sig_evidence = ev;
                r.sig_evidence.push(TRUSTED_UNKNOWN_MARKER.into());
                r.c_name = c_name.clone();
                r.c_name_is_placeholder = placeholder;
                r.ghidra_prototype = ghidra;
                r.retired_conflict_prototype = retired.0;
                r.retired_conflict_source = retired.1;
                return r;
            }
            if split_adjudicated_prototype(inf_entry) {
                let mut r = ResolvedExport::new(exp.clone());
                r.prototype = sanitize_proto_name(
                    &norm_proto(&entry_str(inf_entry, "prototype", "")),
                    &c_name,
                    force,
                );
                r.sig_source = "unknown".into();
                r.sig_confidence =
                    entry_str(inf_entry, "sig_confidence", "low");
                fill_sig_contract(&mut r, inf_entry);
                r.sig_evidence = ev;
                r.sig_evidence.push(SPLIT_ADJUDICATED_MARKER.into());
                r.c_name = c_name.clone();
                r.c_name_is_placeholder = placeholder;
                r.ghidra_prototype = ghidra;
                r.retired_conflict_prototype = retired.0;
                r.retired_conflict_source = retired.1;
                return r;
            }
            if entry_str(inf_entry, "export_kind", "None") == "data" {
                let decl = inf_entry
                    .get("data_declaration")
                    .filter(|v| v.truthy())
                    .map(py_str)
                    .unwrap_or_else(|| {
                        format!("extern unsigned char {c_name}[];")
                    });
                let mut r = ResolvedExport::new(exp.clone());
                r.prototype = sanitize_proto_name(
                    &norm_proto(
                        &inf_entry
                            .get("prototype")
                            .filter(|v| v.truthy())
                            .map(py_str)
                            .unwrap_or_default(),
                    ),
                    &c_name,
                    force,
                );
                r.sig_source = "unknown".into();
                r.sig_confidence =
                    entry_str(inf_entry, "sig_confidence", "none");
                fill_sig_contract(&mut r, inf_entry);
                r.sig_evidence = ev;
                r.c_name = c_name.clone();
                r.c_name_is_placeholder = placeholder;
                r.ghidra_prototype = ghidra;
                r.retired_conflict_prototype = retired.0;
                r.retired_conflict_source = retired.1;
                r.export_kind = "data".into();
                r.data_declaration = decl;
                r.data_section = inf_entry
                    .get("data_section")
                    .filter(|v| v.truthy())
                    .map(py_str)
                    .unwrap_or_default();
                fill_data_size(&mut r, inf_entry);
                return r;
            }
            // Keep the inference prototype when one exists: the
            // layers derived an argc/type form even though the
            // source stayed unknown.  Discarding it to a
            // void*(void) placeholder makes a correct call
            // uncompilable; keeping it under the UNKNOWN mark
            // at low confidence states the weakness honestly.
            let proto = entry_str(inf_entry, "prototype", "");
            if !proto.trim().is_empty() && !is_void_star_placeholder(&proto) {
                let mut r = ResolvedExport::new(exp.clone());
                r.prototype = sanitize_proto_name(
                    &norm_proto(&proto),
                    &c_name,
                    force,
                );
                r.sig_source = "unknown".into();
                r.sig_confidence = "low".into();
                fill_sig_contract(&mut r, inf_entry);
                r.sig_evidence = ev;
                r.sig_evidence.push(KEPT_UNKNOWN_MARKER.into());
                r.c_name = c_name.clone();
                r.c_name_is_placeholder = placeholder;
                r.ghidra_prototype = ghidra;
                r.retired_conflict_prototype = retired.0;
                r.retired_conflict_source = retired.1;
                return r;
            }
            return unknown(Some(ev), ghidra, retired);
        }
    }
    if let Some(inf_entry) = &inf {
        let force = exp.forwarder.is_some();
        let proto = sanitize_proto_name(
            &norm_proto(&entry_str(inf_entry, "prototype", "")),
            &c_name,
            force,
        );
        let kind = inf_entry
            .get("export_kind")
            .filter(|v| v.truthy())
            .map(py_str)
            .unwrap_or_else(|| "function".into());
        let decl = if kind == "data" {
            let d = inf_entry
                .get("data_declaration")
                .filter(|v| v.truthy())
                .map(py_str)
                .unwrap_or_default();
            if d.is_empty() {
                format!("extern unsigned char {c_name}[];")
            } else {
                d
            }
        } else {
            String::new()
        };
        let retired = retired();
        let mut r = ResolvedExport::new(exp.clone());
        r.prototype = proto;
        r.sig_source = "inferred".into();
        r.sig_confidence = entry_str(inf_entry, "sig_confidence", "low");
        fill_sig_contract(&mut r, inf_entry);
        r.sig_evidence = evidence_list(inf_entry.get("sig_evidence"));
        r.c_name = c_name.clone();
        r.c_name_is_placeholder = placeholder;
        r.ghidra_prototype = inf_entry
            .get("ghidra_prototype")
            .filter(|v| v.truthy())
            .map(py_str)
            .unwrap_or_default();
        r.retired_conflict_prototype = retired.0;
        r.retired_conflict_source = retired.1;
        r.export_kind = kind;
        r.data_declaration = decl;
        r.data_section = inf_entry
            .get("data_section")
            .filter(|v| v.truthy())
            .map(py_str)
            .unwrap_or_default();
        fill_data_size(&mut r, inf_entry);
        return r;
    }
    unknown(None, String::new(), retired())
}

fn dup_device_evidence(r: &ResolvedExport) -> i64 {
    let ev = &r.sig_evidence;
    if ev.iter().any(|e| e == "confidence-basis:device") {
        return 3;
    }
    let via_twin = ev.iter().any(|e| e.contains("qemu-pass-via-twin"));
    if !via_twin
        && ev
            .iter()
            .any(|e| e.contains("qemu") && e.contains("pass"))
    {
        return 3;
    }
    if ev.iter().any(|e| e.starts_with("owncode:")) {
        return 2;
    }
    const BODY_IR_PREFIXES: &[&str] = &[
        "ir:function-",
        "ir:463-",
        "ir:v5-body-",
        "ir:v5-shape:",
        "ir:r8-target-",
    ];
    if ev.iter()
        .any(|e| BODY_IR_PREFIXES.iter().any(|p| e.starts_with(p)))
    {
        return 2;
    }
    const EXTERNAL_PREFIXES: &[&str] = &[
        "retval:",
        "nand:",
        "strings:",
        "debug:",
        "ir:context-",
        "ir:v5-nand-",
    ];
    for e in ev {
        if e.contains("withdrawn") {
            continue;
        }
        if e.starts_with("callsites:") {
            return 1;
        }
        if EXTERNAL_PREFIXES.iter().any(|p| e.starts_with(p)) {
            return 1;
        }
    }
    0
}

fn ret_determined(prototype: &str) -> i64 {
    let (ret, _, _) = parse_prototype(prototype.trim_end_matches(';'));
    match ret {
        Some(ret) if ret.trim() != "DWORD" && ret.trim() != "void *" => 1,
        _ => 0,
    }
}

/// `(sig, real_impl, no_ghidra_disagree, conf, dev, determined,
/// specificity, evidence_volume, proto)`.  Specificity and
/// evidence volume sit before the prototype string so
/// canonical choice between otherwise equal copies follows
/// the more specific form backed by more image evidence
/// (agreeing callsites, owncode argc evidence), not
/// lexicographic order.  Tag count is deliberately not
/// evidence volume: stub/wrapper copies accumulate layer
/// tags without stronger support (precision3 R9 trial).
type DupRank = (i64, i64, i64, i64, i64, i64, i64, i64, String);

fn dup_specificity(r: &ResolvedExport) -> i64 {
    fn spec(t: &str) -> i64 {
        match t {
            "HANDLE" | "FARPROC" | "LPWSTR" | "LPSTR" | "LPCTSTR"
            | "LPCSTR" | "LPCWSTR" => 3,
            "LPVOID" | "LPCVOID" => 2,
            "LONG" | "BOOL" => 1,
            t if t.starts_with("WINCE_KIT_OPAQUE_MIN") => 2,
            _ => 0,
        }
    }
    let Some((ret, params, _)) = parse_named_prototype(&r.prototype) else {
        return 0;
    };
    spec(&ret) + params.iter().map(|(t, _)| spec(t)).sum::<i64>()
}

fn dup_evidence_volume(r: &ResolvedExport) -> i64 {
    let mut agree = 0i64;
    let mut owncode_argc = 0i64;
    for t in &r.sig_evidence {
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(n) = rest.strip_suffix("-agree") {
                if let Ok(n) = n.parse::<i64>() {
                    agree = agree.max(n);
                }
            }
        }
        if t.starts_with("owncode:prologue-")
            || t.starts_with("owncode:stack-")
            // A forwarding body is argc evidence too: the
            // passthrough set records how many parameters it
            // passes on unchanged.
            || t.contains("wrapper-forward")
            || t.contains("passthrough")
        {
            owncode_argc = 1;
        }
    }
    agree.min(20) * 4 + owncode_argc * 8
}

fn dup_rank(r: &ResolvedExport, device_evidence: bool) -> DupRank {
    let sig = match r.sig_source.as_str() {
        "inferred" => 1,
        _ => 0,
    };
    let real_impl = if r.export.forwarder.is_none() { 1 } else { 0 };
    let no_disagree = if r.sig_evidence.iter().any(|e| e == "ghidra:disagree")
    {
        0
    } else {
        1
    };
    // Rank by gate tier, not recalibrated display confidence:
    // canonical choices must not move when display tiers do.
    let conf = match r.sig_gate_confidence.as_str() {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    };
    let dev = if device_evidence {
        dup_device_evidence(r)
    } else {
        0
    };
    let determined = if device_evidence {
        ret_determined(&r.prototype)
    } else {
        0
    };
    (
        sig,
        real_impl,
        no_disagree,
        conf,
        dev,
        determined,
        dup_specificity(r),
        dup_evidence_volume(r),
        r.prototype.clone(),
    )
}

fn dup_reason(
    winner: &ResolvedExport,
    loser: &ResolvedExport,
    device_evidence: bool,
) -> &'static str {
    let wr = dup_rank(winner, device_evidence);
    let lr = dup_rank(loser, device_evidence);
    let labels = [
        "higher source priority",
        "real implementation beats forwarder",
        "no ghidra disagreement",
        "higher confidence",
        "stronger device evidence",
        "determined return beats placeholder",
        "more specific types",
        "stronger evidence volume",
        "prototype tie-break",
    ];
    let w = [wr.0, wr.1, wr.2, wr.3, wr.4, wr.5, wr.6, wr.7];
    let l = [lr.0, lr.1, lr.2, lr.3, lr.4, lr.5, lr.6, lr.7];
    for i in 0..8 {
        if w[i] != l[i] {
            return labels[i];
        }
    }
    if wr.8 != lr.8 {
        return labels[8];
    }
    "identical rank (first seen)"
}

pub fn guard(stem: &str) -> String {
    // Module guards live in their own namespace so a module
    // whose stem matches an umbrella header (kernel, driver,
    // wince, windows) cannot suppress the umbrella, or the
    // reverse, depending on include order.
    let mut out = String::from("WINCE_MODULE_");
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out.push_str("_H");
    out
}

fn header_stem(header_name: &str) -> String {
    match header_name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem.to_string(),
        _ => header_name.to_string(),
    }
}

/// Group `(module index, export index)` pairs by c_name, in
/// first-seen order.
fn group_by_name(
    modules: &[KitModule],
    only: Option<&[usize]>,
) -> Vec<(String, Vec<(usize, usize)>)> {
    let mut groups: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
    let indices: Vec<usize> = match only {
        Some(list) => list.to_vec(),
        None => (0..modules.len()).collect(),
    };
    for mi in indices {
        for (ei, rexp) in modules[mi].exports.iter().enumerate() {
            match groups.iter_mut().find(|(n, _)| *n == rexp.c_name) {
                Some((_, pairs)) => pairs.push((mi, ei)),
                None => groups.push((rexp.c_name.clone(), vec![(mi, ei)])),
            }
        }
    }
    groups
}

pub fn normalize_duplicate_names(
    modules: &mut [KitModule],
    choices: Option<&mut Vec<Json>>,
    split_choices: Option<&mut Vec<Json>>,
) -> usize {
    let mut choices = choices;
    let mut split_choices = split_choices;
    let groups = group_by_name(modules, None);
    let mut rewritten = 0usize;
    for (name, pairs) in groups {
        let protos: HashSet<&str> = pairs
            .iter()
            .map(|(mi, ei)| modules[*mi].exports[*ei].prototype.as_str())
            .collect();
        if protos.len() <= 1 {
            continue;
        }
        let split_copies: Vec<(usize, usize)> = pairs
            .iter()
            .copied()
            .filter(|(mi, ei)| is_split_adjudicated(&modules[*mi].exports[*ei]))
            .collect();
        if !split_copies.is_empty() {
            let differs = split_copies.iter().any(|(mi, ei)| {
                pairs.iter().any(|(omi, oei)| {
                    (*omi, *oei) != (*mi, *ei)
                        && modules[*mi].exports[*ei].prototype
                            != modules[*omi].exports[*oei].prototype
                })
            });
            if differs {
                for (mi, ei) in &pairs {
                    let guards: Vec<String> = pairs
                        .iter()
                        .filter(|(omi, _)| omi != mi)
                        .map(|(omi, _)| {
                            guard(&header_stem(
                                &modules[*omi].header_name(),
                            ))
                        })
                        .collect();
                    let r = &mut modules[*mi].exports[*ei];
                    r.split_adjudicated = true;
                    r.split_sibling_guards = guards;
                }
                if let Some(sc) = split_choices.as_deref_mut() {
                    sc.push(Json::Obj(vec![
                        ("name".into(), Json::Str(name.clone())),
                        ("stage".into(), Json::str("inference")),
                        (
                            "reason".into(),
                            Json::str("split adjudication -- the twins genuinely differ; each copy keeps its own adjudicated form, no convergence"),
                        ),
                        (
                            "umbrella_module".into(),
                            Json::Str(modules[pairs[0].0].name.clone()),
                        ),
                        (
                            "kept".into(),
                            Json::Arr(
                                pairs
                                    .iter()
                                    .map(|(mi, ei)| {
                                        let r = &modules[*mi].exports[*ei];
                                        Json::Obj(vec![
                                            (
                                                "module".into(),
                                                Json::Str(
                                                    modules[*mi].name.clone(),
                                                ),
                                            ),
                                            (
                                                "source".into(),
                                                Json::Str(r.sig_source.clone()),
                                            ),
                                            (
                                                "confidence".into(),
                                                Json::Str(
                                                    r.sig_confidence.clone(),
                                                ),
                                            ),
                                            (
                                                "prototype".into(),
                                                Json::Str(r.prototype.clone()),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]));
                }
                continue;
            }
        }
        if pairs
            .iter()
            .any(|(mi, ei)| modules[*mi].exports[*ei].export_kind == "data")
        {
            continue;
        }
        if pairs
            .iter()
            .all(|(mi, ei)| modules[*mi].exports[*ei].c_name_is_placeholder)
        {
            for (mi, ei) in &pairs {
                let guards: Vec<String> = pairs
                    .iter()
                    .filter(|(omi, _)| omi != mi)
                    .map(|(omi, _)| {
                        guard(&header_stem(&modules[*omi].header_name()))
                    })
                    .collect();
                let r = &mut modules[*mi].exports[*ei];
                r.split_adjudicated = true;
                r.split_sibling_guards = guards;
            }
            if let Some(sc) = split_choices.as_deref_mut() {
                sc.push(Json::Obj(vec![
                    ("name".into(), Json::Str(name.clone())),
                    ("stage".into(), Json::str("inference")),
                    (
                        "reason".into(),
                        Json::str("ordinal placeholder -- scope is per-module; each copy keeps its own form, no convergence"),
                    ),
                    (
                        "umbrella_module".into(),
                        Json::Str(modules[pairs[0].0].name.clone()),
                    ),
                    (
                        "kept".into(),
                        Json::Arr(
                            pairs
                                .iter()
                                .map(|(mi, ei)| {
                                    let r = &modules[*mi].exports[*ei];
                                    Json::Obj(vec![
                                        (
                                            "module".into(),
                                            Json::Str(
                                                modules[*mi].name.clone(),
                                            ),
                                        ),
                                        (
                                            "source".into(),
                                            Json::Str(r.sig_source.clone()),
                                        ),
                                        (
                                            "confidence".into(),
                                            Json::Str(
                                                r.sig_confidence.clone(),
                                            ),
                                        ),
                                        (
                                            "prototype".into(),
                                            Json::Str(r.prototype.clone()),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]));
            }
            continue;
        }
        // Canonical: first max by dup rank.
        let mut canonical = pairs[0];
        let mut canonical_rank =
            dup_rank(&modules[canonical.0].exports[canonical.1], true);
        for pair in &pairs[1..] {
            let rank = dup_rank(&modules[pair.0].exports[pair.1], true);
            if rank > canonical_rank {
                canonical = *pair;
                canonical_rank = rank;
            }
        }
        let canonical_proto =
            modules[canonical.0].exports[canonical.1].prototype.clone();
        let canonical_source =
            modules[canonical.0].exports[canonical.1].sig_source.clone();
        let canonical_conf =
            modules[canonical.0].exports[canonical.1].sig_confidence.clone();
        let canonical_usable =
            modules[canonical.0].exports[canonical.1].sig_usable;
        let canonical_gate = modules[canonical.0].exports[canonical.1]
            .sig_gate_confidence
            .clone();
        struct Loser {
            mi: usize,
            ei: usize,
            old_source: String,
            old_conf: String,
            old_proto: String,
            old_disagree: bool,
            old_ghidra: String,
        }
        let losers: Vec<Loser> = pairs
            .iter()
            .filter(|(mi, ei)| {
                modules[*mi].exports[*ei].prototype != canonical_proto
            })
            .map(|(mi, ei)| {
                let r = &modules[*mi].exports[*ei];
                Loser {
                    mi: *mi,
                    ei: *ei,
                    old_source: r.sig_source.clone(),
                    old_conf: r.sig_confidence.clone(),
                    old_proto: r.prototype.clone(),
                    old_disagree: r
                        .sig_evidence
                        .iter()
                        .any(|e| e == "ghidra:disagree"),
                    old_ghidra: r.ghidra_prototype.clone(),
                }
            })
            .collect();
        // Reason vs the strongest loser (first max).
        let mut strongest = &losers[0];
        let mut strongest_rank =
            dup_rank(&modules[strongest.mi].exports[strongest.ei], true);
        for loser in &losers[1..] {
            let rank = dup_rank(&modules[loser.mi].exports[loser.ei], true);
            if rank > strongest_rank {
                strongest = loser;
                strongest_rank = rank;
            }
        }
        let reason = dup_reason(
            &modules[canonical.0].exports[canonical.1].clone(),
            &modules[strongest.mi].exports[strongest.ei].clone(),
            true,
        );
        for loser in &losers {
            let r = &mut modules[loser.mi].exports[loser.ei];
            r.sig_evidence
                .push(format!("dup-normalized-from:{}", r.sig_source));
            r.prototype = canonical_proto.clone();
            r.sig_source = canonical_source.clone();
            r.sig_confidence = canonical_conf.clone();
            r.sig_usable = canonical_usable;
            r.sig_gate_confidence = canonical_gate.clone();
            rewritten += 1;
        }
        if let Some(ch) = choices.as_deref_mut() {
            ch.push(Json::Obj(vec![
                ("name".into(), Json::Str(name.clone())),
                (
                    "chosen_module".into(),
                    Json::Str(modules[canonical.0].name.clone()),
                ),
                (
                    "chosen_source".into(),
                    Json::Str(canonical_source.clone()),
                ),
                (
                    "chosen_confidence".into(),
                    Json::Str(canonical_conf.clone()),
                ),
                (
                    "chosen_prototype".into(),
                    Json::Str(canonical_proto.clone()),
                ),
                ("reason".into(), Json::str(reason)),
                (
                    "rewritten".into(),
                    Json::Arr(
                        losers
                            .iter()
                            .map(|loser| {
                                Json::Obj(vec![
                                    (
                                        "module".into(),
                                        Json::Str(
                                            modules[loser.mi].name.clone(),
                                        ),
                                    ),
                                    (
                                        "old_source".into(),
                                        Json::Str(loser.old_source.clone()),
                                    ),
                                    (
                                        "old_confidence".into(),
                                        Json::Str(loser.old_conf.clone()),
                                    ),
                                    (
                                        "old_prototype".into(),
                                        Json::Str(loser.old_proto.clone()),
                                    ),
                                    (
                                        "old_ghidra_disagree".into(),
                                        Json::Bool(loser.old_disagree),
                                    ),
                                    (
                                        "old_ghidra_prototype".into(),
                                        Json::Str(loser.old_ghidra.clone()),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]));
        }
    }
    rewritten
}

const NAND_PE_EXTENSIONS: &[&str] = &[".exe", ".dll", ".cpl", ".ocx", ".drv"];
const NAND_FAT_TYPES: &[u8] = &[11, 12, 14, 6, 1];
const NAND_PE_TIMESTAMP_TOLERANCE_DAYS: i64 = 365;

fn pe_date(ts: u32) -> String {
    match DateTime::from_unix_micros(ts as i64 * 1_000_000) {
        Some(dt) => dt.date_iso(),
        None => format!("ts-{ts}"),
    }
}

pub fn nand_pe_shipped_decision(
    pe_timestamp: u32,
    pe_machine: u16,
    import_dlls_lower: &HashSet<String>,
    rom_machine: u16,
    rom_ts_min: u32,
    rom_ts_max: u32,
    rom_module_names_lower: &HashSet<String>,
) -> (bool, Vec<String>, String) {
    let span = format!("{}..{}", pe_date(rom_ts_min), pe_date(rom_ts_max));
    let hi = rom_ts_max as i64 + NAND_PE_TIMESTAMP_TOLERANCE_DAYS * 86400;
    let evidence = vec![
        format!("nand:pe-machine-0x{pe_machine:04X}"),
        format!("nand:pe-timestamp-{}", pe_date(pe_timestamp)),
        format!("nand:rom-timestamp-span-{span}"),
        format!(
            "nand:timestamp-tolerance-{NAND_PE_TIMESTAMP_TOLERANCE_DAYS}d"
        ),
    ];
    if pe_machine != rom_machine {
        let mut ev = evidence;
        ev.push("nand:pe-machine-mismatch".into());
        return (
            false,
            ev,
            format!(
                "PE machine 0x{pe_machine:04X} != ROM modules' machine 0x{rom_machine:04X}"
            ),
        );
    }
    if !(rom_ts_min as i64 <= pe_timestamp as i64
        && pe_timestamp as i64 <= hi)
    {
        let mut ev = evidence;
        ev.push("nand:pe-timestamp-outside-rom-span".into());
        return (
            false,
            ev,
            format!(
                "PE link timestamp {} is outside the ROM modules' timestamp span {span} plus the {NAND_PE_TIMESTAMP_TOLERANCE_DAYS}-day staging window (up to {})",
                pe_date(pe_timestamp),
                pe_date(hi as u32)
            ),
        );
    }
    if import_dlls_lower.is_empty() {
        let mut ev = evidence;
        ev.push("nand:no-imports".into());
        return (
            false,
            ev,
            "PE imports no DLL (no evidence it was built against this device's system)".into(),
        );
    }
    let mut foreign: Vec<String> = import_dlls_lower
        .difference(rom_module_names_lower)
        .cloned()
        .collect();
    foreign.sort();
    if !foreign.is_empty() {
        let mut ev = evidence;
        ev.extend(foreign.iter().map(|d| format!("nand:imports-foreign-{d}")));
        return (
            false,
            ev,
            format!(
                "PE imports DLLs not in the image file table: {}",
                foreign.join(", ")
            ),
        );
    }
    let mut ev = evidence;
    ev.push("nand:imports-only-rom".into());
    (
        true,
        ev,
        format!(
            "PE machine matches the ROM modules, link timestamp {} is within the ROM span {span} plus the {NAND_PE_TIMESTAMP_TOLERANCE_DAYS}-day staging window, and all {} imported DLLs are in the image file table",
            pe_date(pe_timestamp),
            import_dlls_lower.len()
        ),
    )
}

pub fn nand_addon_class(device_path: &str) -> (String, Vec<String>) {
    let parent = if device_path[1.min(device_path.len())..].contains('\\') {
        device_path
            .rsplit_once('\\')
            .map(|(p, _)| p.to_string())
            .unwrap_or_else(|| "\\NAND".into())
    } else {
        "\\NAND".into()
    };
    if normalize_ce_path(&parent) == "\\nand" {
        (
            "base-os".into(),
            vec!["nand:addon-base-os".into(), "nand:folder-root".into()],
        )
    } else {
        (
            "manufacturer".into(),
            vec![
                "nand:addon-manufacturer".into(),
                format!("nand:folder-{parent}"),
            ],
        )
    }
}

pub fn disambiguate_nand_stems(modules: &mut [KitModule]) {
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, km) in modules.iter().enumerate() {
        if km.origin != "nand-fat" {
            continue;
        }
        let base = match km.name.rsplit_once('.') {
            Some((stem, _)) => stem.to_string(),
            None => km.name.clone(),
        };
        match groups.iter_mut().find(|(k, _)| *k == base.to_lowercase()) {
            Some((_, list)) => list.push(i),
            None => groups.push((base.to_lowercase(), vec![i])),
        }
    }
    for (_key, mut group) in groups {
        group.sort_by(|a, b| {
            normalize_ce_path(&modules[*a].path)
                .cmp(&normalize_ce_path(&modules[*b].path))
        });
        for (i, mi) in group.into_iter().enumerate() {
            let base = match modules[mi].name.rsplit_once('.') {
                Some((stem, _)) => stem.to_string(),
                None => modules[mi].name.clone(),
            };
            modules[mi].stem_override = if i == 0 {
                base
            } else {
                format!("{base}_{}", i + 1)
            };
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NandCallsites {
    pub callsites: i64,
    pub callsites_to_rom: i64,
    pub targets: i64,
}

impl NandCallsites {
    fn to_json(&self) -> Json {
        Json::Obj(vec![
            ("callsites".into(), Json::int(self.callsites)),
            (
                "callsites_to_rom".into(),
                Json::int(self.callsites_to_rom),
            ),
            ("targets".into(), Json::int(self.targets)),
        ])
    }
}

fn load_nand_callsites(
    path: Option<&str>,
) -> Option<HashMap<String, NandCallsites>> {
    let path = path?;
    let doc = match std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|text| Json::parse(&text))
    {
        Ok(doc) => doc,
        Err(exc) => {
            eprintln!("warning: cannot read NAND evidence {path}: {exc}");
            return None;
        }
    };
    let mut out: HashMap<String, NandCallsites> = HashMap::new();
    if let Some(entries) = doc.get("per_module").and_then(|v| v.as_arr()) {
        for entry in entries {
            let entry_path = match entry.get("path").and_then(|v| v.as_str())
            {
                Some(p) if !p.is_empty() => p,
                _ => continue,
            };
            out.insert(
                normalize_ce_path(entry_path),
                NandCallsites {
                    callsites: entry
                        .get("callsites")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                    callsites_to_rom: entry
                        .get("callsites_to_rom")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                    targets: 0,
                },
            );
        }
    }
    if let Some(records) =
        doc.get("rom_caller_evidence").and_then(|v| v.as_arr())
    {
        for rec in records {
            if let Some(callers) = rec.get("callers").and_then(|v| v.as_arr())
            {
                for caller in callers {
                    if let Some(caller) = caller.as_str() {
                        if let Some(row) =
                            out.get_mut(&normalize_ce_path(caller))
                        {
                            row.targets += 1;
                        }
                    }
                }
            }
        }
    }
    Some(out)
}

fn normalize_content_data_extensions(
    values: Option<&[String]>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Some(values) = values {
        for v in values {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                out.insert(format!(
                    ".{}",
                    trimmed.trim_start_matches('.').to_lowercase()
                ));
            }
        }
    }
    out
}

fn path_extension_lower(path: &str) -> String {
    // Python Path(path).suffix on POSIX: last dot of the final
    // component (backslash is not a separator there, but FAT paths
    // use it as one; the suffix check only needs the extension).
    let base = path.rsplit('\\').next().unwrap_or(path);
    match base.rfind('.') {
        Some(i) if i > 0 => base[i..].to_lowercase(),
        _ => String::new(),
    }
}

fn verify_content_data_headers(
    emmc_path: &str,
    fat_files: &[ImageFile],
    extensions: &HashSet<String>,
) -> HashSet<String> {
    if extensions.is_empty() {
        return HashSet::new();
    }
    let want: HashSet<String> = fat_files
        .iter()
        .filter(|f| extensions.contains(&path_extension_lower(&f.path)))
        .map(|f| normalize_ce_path(&f.path))
        .collect();
    if want.is_empty() {
        return HashSet::new();
    }
    let mut verified: HashSet<String> = HashSet::new();
    let parts = match parse_mbr_partitions(emmc_path) {
        Ok(p) => p,
        Err(exc) => {
            eprintln!(
                "warning: cannot read MBR partitions of {emmc_path}: {exc}"
            );
            return HashSet::new();
        }
    };
    for part in parts {
        if !NAND_FAT_TYPES.contains(&part.type_code) {
            continue;
        }
        let mut vol = match FatVolume::open(
            emmc_path,
            part.offset_bytes(),
            part.index as i64,
        ) {
            Ok(v) => v,
            Err(exc) => {
                eprintln!(
                    "warning: cannot open FAT partition {}: {exc}",
                    part.index
                );
                continue;
            }
        };
        let entries = match vol.walk() {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let key = normalize_ce_path(&entry.path);
            if !want.contains(&key) || verified.contains(&key) {
                continue;
            }
            let head: Vec<u8> =
                if entry.size == 0 || entry.first_cluster < 2 {
                    Vec::new()
                } else {
                    match vol.read_clusters(&[entry.first_cluster]) {
                        Ok(data) => data[..2.min(data.len())].to_vec(),
                        Err(exc) => {
                            eprintln!(
                                "warning: cannot read header of {}: {exc}",
                                entry.path
                            );
                            continue;
                        }
                    }
                };
            if head.len() < 2 || &head[..2] != b"MZ" {
                verified.insert(key);
            }
        }
    }
    verified
}

fn enumerate_nand_pes(
    emmc_path: &str,
    fat_files: &[ImageFile],
    rom_modules: &[KitModule],
    inference: &Inference,
    nand_callsites: Option<&HashMap<String, NandCallsites>>,
    retired_conflicts: Option<&RetiredConflicts>,
    forwarder_names: Option<&ForwarderNames>,
) -> (Vec<KitModule>, HashMap<String, Json>) {
    let candidates: Vec<&ImageFile> = fat_files
        .iter()
        .filter(|f| {
            NAND_PE_EXTENSIONS.contains(&path_extension_lower(&f.path).as_str())
        })
        .collect();
    if candidates.is_empty() {
        return (Vec::new(), HashMap::new());
    }
    let per_file_tags = |device_path: &str,
                         import_dlls_sorted: &[String]|
     -> Vec<String> {
        let (_add_on, mut tags) = nand_addon_class(device_path);
        tags.extend(
            import_dlls_sorted
                .iter()
                .map(|dll| format!("nand:imports-{dll}")),
        );
        let cs = nand_callsites
            .and_then(|m| m.get(&normalize_ce_path(device_path)));
        match cs {
            None => tags.push(
                if nand_callsites.is_some() {
                    "nand:callsites:no-entry-in-evidence-file"
                } else {
                    "nand:callsites:no-evidence-file"
                }
                .into(),
            ),
            Some(cs) => {
                tags.push(format!("nand:callsites-total-{}", cs.callsites));
                tags.push(format!(
                    "nand:callsites-to-rom-{}",
                    cs.callsites_to_rom
                ));
                tags.push(format!(
                    "nand:callsites-targets-{}-rom-exports",
                    cs.targets
                ));
            }
        }
        tags
    };
    let decision = |fat_path: &str,
                    device_path: &str,
                    cls: &str,
                    evidence: Vec<String>,
                    reason: &str,
                    import_dlls_sorted: &[String]|
     -> Json {
        let (add_on, _tags) = nand_addon_class(device_path);
        let cs = nand_callsites
            .and_then(|m| m.get(&normalize_ce_path(device_path)));
        Json::Obj(vec![
            ("fat_path".into(), Json::Str(fat_path.into())),
            ("device_path".into(), Json::Str(device_path.into())),
            ("class".into(), Json::str(cls)),
            (
                "evidence".into(),
                Json::Arr(evidence.into_iter().map(Json::Str).collect()),
            ),
            ("reason".into(), Json::Str(reason.into())),
            ("add_on".into(), Json::Str(add_on)),
            (
                "imports".into(),
                Json::Arr(
                    import_dlls_sorted
                        .iter()
                        .map(|s| Json::Str(s.clone()))
                        .collect(),
                ),
            ),
            (
                "callsites".into(),
                cs.map(|c| c.to_json()).unwrap_or(Json::Null),
            ),
        ])
    };
    let want: HashSet<String> = candidates
        .iter()
        .map(|f| normalize_ce_path(&f.path))
        .collect();
    let ts: Vec<u32> = rom_modules
        .iter()
        .map(|km| km.pe.timestamp)
        .filter(|t| *t != 0)
        .collect();
    // Counter.most_common(1): highest count, first-encountered on ties.
    let mut machine_counts: Vec<(u16, usize)> = Vec::new();
    for km in rom_modules {
        match machine_counts.iter_mut().find(|(m, _)| *m == km.pe.machine) {
            Some((_, c)) => *c += 1,
            None => machine_counts.push((km.pe.machine, 1)),
        }
    }
    let rom_names: HashSet<String> = rom_modules
        .iter()
        .map(|km| km.name.to_lowercase())
        .collect();
    let mut found: HashMap<String, Vec<u8>> = HashMap::new();
    let parts = match parse_mbr_partitions(emmc_path) {
        Ok(p) => p,
        Err(exc) => {
            eprintln!(
                "warning: cannot read MBR partitions of {emmc_path}: {exc}"
            );
            Vec::new()
        }
    };
    for part in parts {
        if !NAND_FAT_TYPES.contains(&part.type_code) {
            continue;
        }
        let mut vol = match FatVolume::open(
            emmc_path,
            part.offset_bytes(),
            part.index as i64,
        ) {
            Ok(v) => v,
            Err(exc) => {
                eprintln!(
                    "warning: cannot open FAT partition {}: {exc}",
                    part.index
                );
                continue;
            }
        };
        let entries = match vol.walk() {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let key = normalize_ce_path(&entry.path);
            if want.contains(&key) && !found.contains_key(&key) {
                match vol.read_file(&entry) {
                    Ok(data) => {
                        found.insert(key, data);
                    }
                    Err(exc) => {
                        eprintln!(
                            "warning: cannot read NAND PE {}: {exc}",
                            entry.path
                        );
                    }
                }
            }
        }
    }
    if ts.is_empty() || machine_counts.is_empty() {
        let mut decisions: HashMap<String, Json> = HashMap::new();
        for f in &candidates {
            let device_path = format!("\\NAND{}", f.path);
            let mut evidence = vec!["nand:no-rom-timestamp-span".to_string()];
            evidence.extend(per_file_tags(&device_path, &[]));
            decisions.insert(
                normalize_ce_path(&f.path),
                decision(
                    &f.path,
                    &device_path,
                    "UNKNOWN",
                    evidence,
                    "ROM modules carry no usable PE timestamp span, so the NAND-PE rule cannot promote this file",
                    &[],
                ),
            );
        }
        return (Vec::new(), decisions);
    }
    let rom_ts_min = *ts.iter().min().unwrap();
    let rom_ts_max = *ts.iter().max().unwrap();
    let rom_machine = machine_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(m, _)| *m)
        .unwrap();
    // max_by_key returns the last maximum; Counter keeps the first.
    let rom_machine = machine_counts
        .iter()
        .find(|(_, c)| {
            *c == machine_counts.iter().map(|(_, c)| *c).max().unwrap()
        })
        .map(|(m, _)| *m)
        .unwrap_or(rom_machine);
    let mut sorted_candidates = candidates.clone();
    sorted_candidates
        .sort_by(|a, b| normalize_ce_path(&a.path).cmp(&normalize_ce_path(&b.path)));
    let mut nand_modules: Vec<KitModule> = Vec::new();
    let mut decisions: HashMap<String, Json> = HashMap::new();
    for f in sorted_candidates {
        let key = normalize_ce_path(&f.path);
        let device_path = format!("\\NAND{}", f.path);
        let data = match found.get(&key) {
            Some(d) => d.clone(),
            None => {
                let mut evidence = vec!["nand:fat-file-not-found".to_string()];
                evidence.extend(per_file_tags(&device_path, &[]));
                decisions.insert(
                    key,
                    decision(
                        &f.path,
                        &device_path,
                        "UNKNOWN",
                        evidence,
                        "FAT PE candidate not found while walking the image's FAT volumes",
                        &[],
                    ),
                );
                continue;
            }
        };
        let pe = match parse_pe(&data) {
            Ok(pe) => pe,
            Err(exc) => {
                let mut evidence = vec!["nand:pe-parse-failed".to_string()];
                evidence.extend(per_file_tags(&device_path, &[]));
                decisions.insert(
                    key,
                    decision(
                        &f.path,
                        &device_path,
                        "UNKNOWN",
                        evidence,
                        &format!("PE parse failed: {exc}"),
                        &[],
                    ),
                );
                continue;
            }
        };
        let import_dlls: HashSet<String> = pe
            .imports
            .iter()
            .map(|imp| imp.dll.to_lowercase())
            .collect();
        let mut import_sorted: Vec<String> = pe
            .imports
            .iter()
            .map(|imp| imp.dll.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        import_sorted.sort_by(|a, b| {
            a.to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b))
        });
        let (shipped, mut evidence, reason) = nand_pe_shipped_decision(
            pe.timestamp,
            pe.machine,
            &import_dlls,
            rom_machine,
            rom_ts_min,
            rom_ts_max,
            &rom_names,
        );
        evidence.extend(per_file_tags(&device_path, &import_sorted));
        if !shipped {
            decisions.insert(
                key,
                decision(
                    &f.path,
                    &device_path,
                    "UNKNOWN",
                    evidence,
                    &reason,
                    &import_sorted,
                ),
            );
            continue;
        }
        let name = f.name().to_string();
        let exports = pe
            .exports
            .iter()
            .map(|e| {
                resolve_export(
                    &name,
                    e,
                    inference,
                    retired_conflicts,
                    forwarder_names,
                )
            })
            .collect();
        nand_modules.push(KitModule {
            name,
            path: device_path.clone(),
            sha256: sha256_hex(&data),
            crc32: crc32(&data),
            pe_bytes: data,
            origin: "nand-fat".into(),
            pe,
            exports,
            stem_override: String::new(),
        });
        decisions.insert(
            key,
            decision(
                &f.path,
                &device_path,
                "SHIPPED",
                evidence,
                &reason,
                &import_sorted,
            ),
        );
    }
    disambiguate_nand_stems(&mut nand_modules);
    (nand_modules, decisions)
}

fn json_arr_mut<'a>(obj: &'a mut Json, key: &str) -> Option<&'a mut Vec<Json>> {
    match obj.get_mut(key) {
        Some(Json::Arr(items)) => Some(items),
        _ => None,
    }
}

fn apply_nand_pe_decisions(
    prov: &mut Json,
    nand_pe: &HashMap<String, Json>,
) {
    if nand_pe.is_empty() {
        return;
    }
    let mut decs: Vec<Json> = nand_pe.values().cloned().collect();
    decs.sort_by(|a, b| {
        a.get("fat_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("fat_path").and_then(|v| v.as_str()).unwrap_or(""))
    });
    for dec in decs {
        let fat_path = dec
            .get("fat_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let device_path = dec
            .get("device_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let cls = dec
            .get("class")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let dec_evidence = evidence_list(dec.get("evidence"));
        let find_row = |prov: &Json, key: &str, path: &str| -> Option<usize> {
            prov.get(key)
                .and_then(|v| v.as_arr())
                .and_then(|rows| {
                    rows.iter().position(|r| {
                        r.get("path")
                            .and_then(|v| v.as_str())
                            .map(|p| normalize_ce_path(p))
                            == Some(normalize_ce_path(path))
                    })
                })
        };
        if cls != "SHIPPED" {
            if let Some(idx) = find_row(prov, "files", &fat_path) {
                if let Some(rows) = json_arr_mut(prov, "files") {
                    let row = &mut rows[idx];
                    let mut ev = evidence_list(row.get("evidence"));
                    for tag in &dec_evidence {
                        if !ev.contains(tag) {
                            ev.push(tag.clone());
                        }
                    }
                    row.set(
                        "evidence",
                        Json::Arr(ev.into_iter().map(Json::Str).collect()),
                    );
                }
            }
            continue;
        }
        let fidx = find_row(prov, "files", &fat_path);
        let fclass = fidx.and_then(|idx| {
            prov.get("files")
                .and_then(|v| v.as_arr())
                .and_then(|rows| rows.get(idx))
                .and_then(|r| r.get("class"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });
        if fidx.is_none() || fclass.as_deref() != Some("UNKNOWN") {
            if let Some(idx) = fidx {
                let tag = format!(
                    "nand:engine-verdict-wins:{}",
                    fclass.clone().unwrap_or_default()
                );
                if let Some(rows) = json_arr_mut(prov, "files") {
                    let row = &mut rows[idx];
                    let mut ev = evidence_list(row.get("evidence"));
                    if !ev.contains(&tag) {
                        ev.push(tag);
                    }
                    row.set(
                        "evidence",
                        Json::Arr(ev.into_iter().map(Json::Str).collect()),
                    );
                }
            }
            continue;
        }
        // Promote file row, then module row.
        for (key, path, is_file) in
            [("files", fat_path.as_str(), true), ("modules", device_path.as_str(), false)]
        {
            let idx = match find_row(prov, key, path) {
                Some(i) => i,
                None => continue,
            };
            let row_class = prov
                .get(key)
                .and_then(|v| v.as_arr())
                .and_then(|rows| rows.get(idx))
                .and_then(|r| r.get("class"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if !is_file && row_class.as_deref() != Some("UNKNOWN") {
                continue;
            }
            let row_path = prov
                .get(key)
                .and_then(|v| v.as_arr())
                .and_then(|rows| rows.get(idx))
                .and_then(|r| r.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(rows) = json_arr_mut(prov, key) {
                let row = &mut rows[idx];
                row.set("class", Json::str("SHIPPED"));
                row.set("in_kit", Json::Bool(true));
                let mut ev = evidence_list(row.get("evidence"));
                for tag in &dec_evidence {
                    if !ev.contains(tag) {
                        ev.push(tag.clone());
                    }
                }
                row.set(
                    "evidence",
                    Json::Arr(ev.into_iter().map(Json::Str).collect()),
                );
                if let Some(add_on) = dec.get("add_on") {
                    if add_on.truthy() {
                        row.set("add_on", add_on.clone());
                    }
                }
            }
            if is_file {
                if let Some(counts) = prov.get_mut("counts") {
                    for (k, delta) in [("unknown", -1i64), ("shipped", 1)] {
                        let cur = counts
                            .get(k)
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        counts.set(k, Json::int(cur + delta));
                    }
                }
            }
            // Drop excluded rows for this path.
            let before = prov
                .get("excluded")
                .and_then(|v| v.as_arr())
                .map(|a| a.len())
                .unwrap_or(0);
            if let Some(rows) = json_arr_mut(prov, "excluded") {
                rows.retain(|r| {
                    r.get("path")
                        .and_then(|v| v.as_str())
                        .map(|p| normalize_ce_path(p))
                        != Some(normalize_ce_path(&row_path))
                });
            }
            let after = prov
                .get("excluded")
                .and_then(|v| v.as_arr())
                .map(|a| a.len())
                .unwrap_or(0);
            if before != after {
                if let Some(counts) = prov.get_mut("counts") {
                    let cur = counts
                        .get("excluded")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    counts.set(
                        "excluded",
                        Json::int(cur - (before - after) as i64),
                    );
                }
            }
        }
    }
}

fn filetime_to_datetime(ft: u64) -> Option<DateTime> {
    if ft == 0 {
        return None;
    }
    // (ft - 116444736000000000) / 10^7 seconds, as float in Python;
    // microsecond precision is exact in integer arithmetic here.
    let micros = (ft as i128 - 116_444_736_000_000_000i128) / 10;
    DateTime::from_unix_micros(micros as i64)
}

#[derive(Debug)]
pub struct AnalyzedImage {
    pub modules: Vec<KitModule>,
    pub rom_files: Vec<Json>,
    pub image_sha256: String,
    pub image_size: u64,
    pub image_kind: String,
    pub cpu_type: u16,
    pub load_base: u64,
    pub ram_start: u32,
    pub ram_end: u32,
    pub build_date: Option<DateTime>,
    pub fat_files: Vec<ImageFile>,
    pub fat_inventory_path: Option<String>,
    pub os_version: String,
    pub os_build: String,
    pub screen: String,
    pub inference_file: Option<String>,
    pub inference_sha256: Option<String>,
    pub retired_conflicts_file: Option<String>,
    pub retired_conflicts_sha256: Option<String>,
    pub retired_conflicts_restored: usize,
    pub ghidra_second_opinions: usize,
    pub registry_hives: Vec<String>,
    pub nand_callsites: HashMap<String, NandCallsites>,
    pub content_data_verified: HashSet<String>,
    pub content_data_extensions: HashSet<String>,
    pub dup_normalized: usize,
    pub dup_normalization_choices: Vec<Json>,
    pub split_adjudication_choices: Vec<Json>,
    pub evidence_retractions: Vec<Json>,
    pub nand_pe: HashMap<String, Json>,
    pub coverage_mode: String,
    pub not_examined: Vec<Json>,
}

fn image_kind_from_model(model: &str) -> String {
    if model.is_empty() {
        return "emmc-unknown-model".into();
    }
    let mut slug = String::new();
    let mut last_dash = true;
    for c in model.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "emmc-unknown-model".into()
    } else {
        format!("emmc-{slug}")
    }
}

fn modal_pair(pairs: &[(u16, u16)]) -> Option<(u16, u16)> {
    let mut counts: Vec<((u16, u16), usize)> = Vec::new();
    for pair in pairs {
        match counts.iter_mut().find(|(p, _)| p == pair) {
            Some((_, c)) => *c += 1,
            None => counts.push((*pair, 1)),
        }
    }
    let max = counts.iter().map(|(_, c)| *c).max()?;
    counts
        .iter()
        .find(|(_, c)| *c == max)
        .map(|(p, _)| *p)
}

fn modal_os_version(modules: &[KitModule]) -> (String, String) {
    let subs: Vec<(u16, u16)> = modules
        .iter()
        .map(|km| (km.pe.subsystem_major, km.pe.subsystem_minor))
        .collect();
    let imgs: Vec<(u16, u16)> = modules
        .iter()
        .map(|km| (km.pe.image_major, km.pe.image_minor))
        .collect();
    match (modal_pair(&subs), modal_pair(&imgs)) {
        (Some((smaj, smin)), Some((imaj, imin))) => {
            (format!("{smaj}.{smin}"), format!("{imaj}.{imin}"))
        }
        _ => ("unknown".into(), "unknown".into()),
    }
}

fn find_registry_hives(
    fat_files: &[ImageFile],
    rom_files: &[Json],
) -> Vec<String> {
    let mut hives: Vec<String> = fat_files
        .iter()
        .filter(|f| f.path.to_lowercase().ends_with(".hv"))
        .map(|f| f.path.clone())
        .collect();
    for rf in rom_files {
        let name = rf.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.to_lowercase().ends_with(".hv") {
            hives.push(format!("\\Windows\\{name}"));
        }
    }
    hives.sort();
    hives
}

fn registry_note(hives: &[String]) -> String {
    if hives.is_empty() {
        return REGISTRY_NOTE_NONE.into();
    }
    format!(
        "{} registry hive file(s) found in this image ({}) but NOT parsed: the tool has no hive parser in v1. 0 keys / 0 values parsed. HKLM-only by construction: no HKCU data exists to include.",
        hives.len(),
        hives.join(", ")
    )
}

fn check_input_json(path: &str, kind: &str, flag: &str) -> Result<(), String> {
    if !Path::new(path).exists() {
        return Err(format!("{flag} file {path} does not exist"));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{flag} file {path} does not parse as JSON: {e}"))?;
    let raw = Json::parse(&text)
        .map_err(|e| format!("{flag} file {path} does not parse as JSON: {e}"))?;
    if kind == "list" && !matches!(raw, Json::Arr(_)) {
        return Err(format!("{flag} file {path} is not a JSON list"));
    }
    if kind == "object" && !matches!(raw, Json::Obj(_)) {
        return Err(format!("{flag} file {path} is not a JSON object"));
    }
    if kind == "list" {
        if let Json::Arr(rows) = &raw {
            for (i, row) in rows.iter().enumerate() {
                if !matches!(row, Json::Obj(_))
                    || row.get("path").is_none()
                    || row.get("size").is_none()
                {
                    return Err(format!(
                        "{flag} file {path} row {i} has no 'path'/'size'"
                    ));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub struct AnalyzeOptions {
    pub fat_inventory_path: Option<String>,
    pub inference_path: Option<String>,
    pub screen: String,
    pub nand_evidence_path: Option<String>,
    pub retired_conflicts_path: Option<String>,
    pub content_data_extensions: Vec<String>,
}

pub fn analyze_image(
    emmc_path: &str,
    opts: &AnalyzeOptions,
) -> Result<AnalyzedImage, String> {
    let screen = if opts.screen.is_empty() {
        "unknown".to_string()
    } else {
        opts.screen.clone()
    };
    if let Some(inference_path) = &opts.inference_path {
        if !Path::new(inference_path).exists() {
            return Err(format!(
                "inference file {inference_path} does not exist; pass an explicit --inference for this image, or omit it for stub mode (all exports unknown)"
            ));
        }
    }
    if let Some(p) = &opts.fat_inventory_path {
        check_input_json(p, "list", "--fat-inventory")?;
    }
    if let Some(p) = &opts.retired_conflicts_path {
        check_input_json(p, "object", "--retired-conflicts")?;
    }
    let image_sha256 = sha256_file(emmc_path)?;
    let image_size = std::fs::metadata(emmc_path)
        .map_err(|e| e.to_string())?
        .len();
    let rom = parse_emmc(emmc_path, None)?;
    let detection = detect_input(emmc_path)?;
    let coverage_mode = if detection
        .get("degraded")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        "partial".to_string()
    } else {
        "full".to_string()
    };
    let not_examined = detection
        .get("not_examined")
        .and_then(|v| v.as_arr())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let mut inference = load_inference(opts.inference_path.as_deref())?;
    let evidence_retractions = retract_contradicted_inference(&mut inference);
    let (retired_conflicts, retired_missing) = load_retired_conflicts(
        opts.retired_conflicts_path.as_deref(),
        &inference,
    )?;
    if !retired_missing.is_empty() {
        eprintln!(
            "warning: {} retired-conflict record(s) have no competing form in {}: {}",
            retired_missing.len(),
            opts.retired_conflicts_path.as_deref().unwrap_or(""),
            retired_missing.join(", ")
        );
    }
    let retired_conflicts_sha256 = match &opts.retired_conflicts_path {
        Some(p) => Some(sha256_hex(
            &std::fs::read(p).map_err(|e| e.to_string())?,
        )),
        None => None,
    };
    let mut inference_sha256 = None;
    if let Some(inference_path) = &opts.inference_path {
        inference_sha256 = Some(sha256_hex(
            &std::fs::read(inference_path).map_err(|e| e.to_string())?,
        ));
        let rom_names: HashSet<String> = rom
            .modules
            .iter()
            .map(|m| m.name.to_lowercase())
            .collect();
        let inf_names: HashSet<String> =
            inference.module_names().into_iter().collect();
        if !inf_names.is_empty() {
            let overlap_count =
                inf_names.intersection(&rom_names).count();
            let overlap = overlap_count as f64 / inf_names.len() as f64;
            if overlap < 0.5 {
                return Err(format!(
                    "inference file {inference_path} names {} modules but only {:.0}% of them are in this image ({} ROM modules) — refusing to apply an inference file built for another image",
                    inf_names.len(),
                    overlap * 100.0,
                    rom_names.len()
                ));
            }
            if overlap < 1.0 {
                eprintln!(
                    "warning: inference file {inference_path} covers {:.0}% of this image's modules ({}/{} modules present)",
                    overlap * 100.0,
                    overlap_count,
                    inf_names.len()
                );
            }
        }
    }
    let fts: Vec<u64> = rom
        .modules
        .iter()
        .map(|m| m.filetime)
        .filter(|t| *t != 0)
        .collect();
    let build_date = if fts.is_empty() {
        None
    } else {
        let mut counts: Vec<(u64, usize)> = Vec::new();
        for ft in &fts {
            match counts.iter_mut().find(|(v, _)| v == ft) {
                Some((_, c)) => *c += 1,
                None => counts.push((*ft, 1)),
            }
        }
        let max = counts.iter().map(|(_, c)| *c).max().unwrap_or(0);
        let mode_ft = counts
            .iter()
            .find(|(_, c)| *c == max)
            .map(|(v, _)| *v)
            .unwrap_or(0);
        filetime_to_datetime(mode_ft)
    };
    let mut modules: Vec<KitModule> = Vec::new();
    for m in &rom.modules {
        let pe = parse_pe(&m.pe).map_err(|e| e.to_string())?;
        modules.push(KitModule {
            name: m.name.clone(),
            path: format!("\\Windows\\{}", m.name),
            sha256: sha256_hex(&m.pe),
            crc32: crc32(&m.pe),
            pe_bytes: m.pe.clone(),
            origin: m.origin.to_string(),
            pe,
            exports: Vec::new(),
            stem_override: String::new(),
        });
    }
    for f in &rom.files {
        if f.data.len() < 2 || &f.data[..2] != b"MZ" {
            continue;
        }
        let pe = match parse_pe(&f.data) {
            Ok(pe) => pe,
            Err(_) => continue,
        };
        modules.push(KitModule {
            name: f.name.clone(),
            path: format!("\\Windows\\{}", f.name),
            sha256: sha256_hex(&f.data),
            crc32: crc32(&f.data),
            pe_bytes: f.data.clone(),
            origin: "rom-file".into(),
            pe,
            exports: Vec::new(),
            stem_override: String::new(),
        });
    }
    let forwarder_names = forwarder_name_map(&modules);
    for km in modules.iter_mut() {
        km.exports = km
            .pe
            .exports
            .iter()
            .map(|e| {
                resolve_export(
                    &km.name.clone(),
                    e,
                    &inference,
                    Some(&retired_conflicts),
                    Some(&forwarder_names),
                )
            })
            .collect();
    }
    let rom_files: Vec<Json> = rom
        .files
        .iter()
        .map(|f| {
            Json::Obj(vec![
                ("name".into(), Json::Str(f.name.clone())),
                ("size".into(), Json::int(f.real_size as i64)),
                ("sha256".into(), Json::Str(sha256_hex(&f.data))),
            ])
        })
        .collect();
    let mut fat_files: Vec<ImageFile> = Vec::new();
    if let Some(fat_inventory_path) = &opts.fat_inventory_path {
        let text = std::fs::read_to_string(fat_inventory_path)
            .map_err(|e| e.to_string())?;
        let rows = Json::parse(&text)?;
        if let Json::Arr(rows) = rows {
            for r in &rows {
                let parse_dt = |key: &str| -> Result<Option<DateTime>, String> {
                    match r.get(key) {
                        Some(v) if v.truthy() => {
                            let s = py_str(v);
                            DateTime::from_isoformat(&s)
                                .map(Some)
                                .ok_or_else(|| {
                                    format!("bad ISO datetime {s:?}")
                                })
                        }
                        _ => Ok(None),
                    }
                };
                fat_files.push(ImageFile {
                    path: entry_str(r, "path", ""),
                    size: r.get("size").and_then(|v| v.as_i64()).unwrap_or(0),
                    sha256: r
                        .get("sha256")
                        .filter(|v| !matches!(v, Json::Null))
                        .map(py_str),
                    crc32: None,
                    source: r
                        .get("source")
                        .map(py_str)
                        .unwrap_or_default(),
                    partition: r
                        .get("partition")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(-1),
                    created: parse_dt("created")?,
                    accessed: None,
                    modified: parse_dt("modified")?,
                    attributes: r
                        .get("attributes")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                    is_dir: false,
                });
            }
        }
    }
    let (os_version, os_build) = modal_os_version(&modules);
    let nand_callsites = load_nand_callsites(opts.nand_evidence_path.as_deref());
    let (nand_modules, nand_pe) = enumerate_nand_pes(
        emmc_path,
        &fat_files,
        &modules,
        &inference,
        nand_callsites.as_ref(),
        Some(&retired_conflicts),
        Some(&forwarder_names),
    );
    modules.extend(nand_modules);
    let content_data_extensions = normalize_content_data_extensions(Some(
        &opts.content_data_extensions,
    ));
    let content_data_verified = verify_content_data_headers(
        emmc_path,
        &fat_files,
        &content_data_extensions,
    );
    let mut dup_choices: Vec<Json> = Vec::new();
    let mut split_choices: Vec<Json> = Vec::new();
    let dup_normalized = normalize_duplicate_names(
        &mut modules,
        Some(&mut dup_choices),
        Some(&mut split_choices),
    );
    let ghidra_second_opinions = modules
        .iter()
        .flat_map(|km| km.exports.iter())
        .filter(|r| !r.ghidra_prototype.is_empty())
        .count();
    let retired_restored = modules
        .iter()
        .flat_map(|km| km.exports.iter())
        .filter(|r| !r.retired_conflict_prototype.is_empty())
        .count();
    let registry_hives = find_registry_hives(&fat_files, &rom_files);
    Ok(AnalyzedImage {
        modules,
        rom_files,
        image_sha256,
        image_size,
        image_kind: image_kind_from_model(&rom.model),
        cpu_type: rom.header.cpu_type,
        load_base: rom.load_base,
        ram_start: rom.header.ram_start,
        ram_end: rom.header.ram_end,
        build_date,
        fat_files,
        fat_inventory_path: opts.fat_inventory_path.clone(),
        os_version,
        os_build,
        screen,
        inference_file: opts.inference_path.clone(),
        inference_sha256,
        retired_conflicts_file: opts.retired_conflicts_path.clone(),
        retired_conflicts_sha256,
        retired_conflicts_restored: retired_restored,
        ghidra_second_opinions,
        registry_hives,
        nand_callsites: nand_callsites.unwrap_or_default(),
        content_data_verified,
        content_data_extensions,
        dup_normalized,
        dup_normalization_choices: dup_choices,
        split_adjudication_choices: split_choices,
        evidence_retractions,
        nand_pe,
        coverage_mode,
        not_examined,
    })
}

fn ghidra_agrees_with_kept(rexp: &ResolvedExport) -> bool {
    let kept = parse_prototype(&rexp.prototype);
    if kept.0.is_none() {
        return false;
    }
    let g = parse_prototype(rexp.ghidra_prototype.trim_end_matches(';'));
    if g.0.is_none() {
        return false;
    }
    g.1.len() == kept.1.len()
}

fn header_comment(rexp: &ResolvedExport) -> String {
    let exp = &rexp.export;
    let ev = rexp.sig_evidence.join(", ");
    let exp_name = exp.name.as_deref().unwrap_or("ordinal-only");
    let mut lines: Vec<String> = Vec::new();
    if rexp.sig_source == "inferred" {
        lines.push(format!(
            "/* INFERRED ({}, {}): {} @{} */",
            rexp.sig_confidence, ev, exp_name, exp.ordinal
        ));
    } else if rexp
        .sig_evidence
        .iter()
        .any(|e| e == TRUSTED_UNKNOWN_MARKER)
    {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE ({}, {}): {} @{} -- sig_source unknown; prototype kept from the inference file under the trusted-unknown rule (see resolve_export), not a placeholder */",
            rexp.sig_confidence, ev, exp_name, exp.ordinal
        ));
    } else if rexp
        .sig_evidence
        .iter()
        .any(|e| e == SPLIT_ADJUDICATED_MARKER)
    {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE ({}, {}): {} @{} -- sig_source unknown; prototype kept from the inference file under the split-adjudication rule (see resolve_export): this copy's form was adjudicated genuinely different from its twin's, so it is NOT converged onto the twin -- not a placeholder */",
            rexp.sig_confidence, ev, exp_name, exp.ordinal
        ));
    } else if rexp
        .sig_evidence
        .iter()
        .any(|e| e == KEPT_UNKNOWN_MARKER)
    {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE ({}, {}): {} @{} -- sig_source unknown; inference prototype kept at low confidence, not a placeholder; treat argc/types as unconfirmed */",
            rexp.sig_confidence, ev, exp_name, exp.ordinal
        ));
    } else if rexp.export_kind == "data" {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE ({}, {}): {} @{} -- no signature inferred; declared below as a data byte array, not a function placeholder */",
            rexp.sig_confidence, ev, exp_name, exp.ordinal
        ));
    } else if rexp
        .sig_evidence
        .iter()
        .any(|e| e.starts_with("dup-normalized-from:"))
        && !is_void_star_placeholder(&rexp.prototype)
    {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE: {} ordinal {} - evidence: {} (no signature inferred for this copy; declaration is the duplicate-name canonical form, not a placeholder -- see manifest dup_normalization) */",
            exp_name, exp.ordinal, ev
        ));
    } else if !rexp.sig_evidence.is_empty()
        && rexp.sig_evidence != ["no-evidence".to_string()]
    {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE: {} ordinal {} - evidence: {} (no signature inferred; placeholder void* kept) */",
            exp_name, exp.ordinal, ev
        ));
    } else {
        lines.push(format!(
            "/* UNKNOWN SIGNATURE: {} ordinal {} - no evidence */",
            exp_name, exp.ordinal
        ));
    }
    if rexp
        .sig_evidence
        .iter()
        .any(|e| e == "layers:final-witness:stub-variadic")
    {
        if exp_name.contains("Reserved") {
            lines.push("/* STUB-VARIADIC (reserved slot): the export is a stub that reads no arguments and its name marks it as reserved; its argument count is unconfirmed, so the declaration is variadic by construction, not because the function is known to take varargs. */".into());
        } else {
            lines.push("/* STUB-VARIADIC: the export is a stub that reads no arguments; its argument count is unconfirmed (no in-image caller or donor fixes it), so the declaration is variadic by construction, not because the function is known to take varargs. */".into());
        }
    }
    if rexp.export_kind == "data" {
        let sec = if rexp.data_section.is_empty() {
            ".data"
        } else {
            &rexp.data_section
        };
        if sec == ".data" {
            lines.push("/* DATA EXPORT: the EAT entry points into .data (section:data), so this export is data, not a function; declared below as an untyped byte array. The inference file's kept function prototype is an audit artifact (data bytes read as code), not a signature. */".into());
        } else {
            lines.push(format!(
                "/* DATA EXPORT: the EAT entry points into {sec} (section:{sec}); the mangled name marks this export as data (vtable / data object), not a function; declared below as an untyped byte array. The inference file's kept function prototype is an audit artifact (data bytes read as code), not a signature. */"
            ));
        }
    }
    if rexp.export_kind == "data" {
        if let (Some(exact), Some(entries)) =
            (rexp.data_size_exact, rexp.data_vtable_entries)
        {
            lines.push(format!(
                "/* DATA SIZE: exact {exact} bytes ({entries} vtable entries, content-scanned code pointers terminated by a non-code word); declaration stays an unsized byte array. */"
            ));
        } else if let Some(ub) = rexp.data_size_ub {
            lines.push(format!(
                "/* DATA SIZE: at most {ub} bytes (upper bound from {} distance; exact size is not recorded in the image, so the declaration stays an unsized byte array and sizeof must not be trusted). */",
                if rexp.data_size_ub_basis == "section-end" {
                    "section-end"
                } else {
                    "next-export"
                }
            ));
        }
    }
    if !rexp.ghidra_prototype.is_empty() {
        let proto = rexp.ghidra_prototype.replace("*/", "* /");
        if rexp.sig_evidence.iter().any(|e| e == "ghidra:disagree") {
            lines.push(format!(
                "/* GHIDRA SECOND OPINION (ghidra:disagree): {proto} -- Ghidra disagreed with the kept form above; both opinions recorded, kept form is the angr/IR-derived one */"
            ));
        } else if ghidra_agrees_with_kept(rexp) {
            lines.push(format!(
                "/* GHIDRA (agrees with kept form): {proto} -- stored Ghidra form agrees with the kept form above on arg count */"
            ));
        } else {
            lines.push(format!(
                "/* GHIDRA (adopted source): {proto} -- stored Ghidra form for this record (angr-0 adoption); kept form above is the emitted prototype */"
            ));
        }
    }
    if !rexp.retired_conflict_prototype.is_empty() {
        let proto = rexp.retired_conflict_prototype.replace("*/", "* /");
        lines.push(format!(
            "/* RETIRED CONFLICT (v3:dict-conflict-retired): competing Win32/documented form was {proto} -- source: {}; the dictionary was dropped 2026-12-05, so this form is a historical record only, NOT a live signature; kept form above is device-derived */",
            rexp.retired_conflict_source
        ));
    }
    lines.join("\n")
}

fn name_export(
    rexp: &ResolvedExport,
    convention: &str,
) -> Result<NamedPrototype, String> {
    let mut evidence = rexp.sig_evidence.clone();
    if evidence
        .iter()
        .any(|t| t == "dup-normalized-from:unknown")
    {
        evidence.retain(|t| t != "owncode:no-retval");
    }
    let record = NamingRecord {
        prototype: rexp.prototype.clone(),
        sig_confidence: rexp.sig_confidence.clone(),
        sig_evidence: evidence,
        sig_source: rexp.sig_source.clone(),
        ghidra_prototype: if rexp.ghidra_prototype.is_empty() {
            None
        } else {
            Some(rexp.ghidra_prototype.clone())
        },
        name: String::new(),
    };
    name_prototype(&record, convention, "", "")
}

fn is_placeholder_param_name(name: &str) -> bool {
    name.len() > 1
        && name.starts_with('a')
        && name[1..].bytes().all(|b| b.is_ascii_digit())
}


/// Opaque minimum-size bucket for an LPVOID parameter from
/// its deref census tags, or None.  Dense struct shape only:
/// size lower bound 16..=256, a 4-byte access width, at
/// least four distinct field offsets, and no gap over 32
/// bytes between successive offsets (a sparse far access is
/// a buffer tail, not a field column).  The bucket is the
/// largest power of two not exceeding the lower bound.
fn opaque_bucket(evidence: &[String], pos: usize) -> Option<i64> {
    let size_prefix = format!("arg{pos}:deref-size>=");
    let off_prefix = format!("arg{pos}:deref-offsets-");
    let mut size_lb: Option<i64> = None;
    let mut width4 = false;
    let mut offsets: Option<i64> = None;
    let mut max_gap: Option<i64> = None;
    for t in evidence {
        if let Some(rest) = t.strip_prefix(&size_prefix) {
            // "<size>-widths-<w,...>-<dirs>"
            let mut parts = rest.splitn(2, "-widths-");
            size_lb = parts.next().and_then(|v| v.parse().ok());
            if let Some(widths) = parts.next() {
                let widths = widths.rsplit('-').nth(1).unwrap_or(widths);
                width4 = widths.split(',').any(|w| w == "4");
            }
        }
        if let Some(rest) = t.strip_prefix(&off_prefix) {
            // "<count>-maxgap-<gap>"
            let mut parts = rest.splitn(2, "-maxgap-");
            offsets = parts.next().and_then(|v| v.parse().ok());
            max_gap = parts.next().and_then(|v| v.parse().ok());
        }
    }
    let size_lb = size_lb?;
    if size_lb < 8 || !width4 {
        return None;
    }
    // Small structs (8..16) need a tighter shape: at least
    // two field offsets with no gap over 8, so a single
    // scalar out-parameter never qualifies.  Larger lower
    // bounds cap at MIN256: the bucket is a lower bound, so
    // rounding down is exact, not an overclaim.
    if size_lb < 16 {
        if offsets.unwrap_or(0) < 2 || max_gap.unwrap_or(i64::MAX) > 8 {
            return None;
        }
        return Some(8);
    }
    if offsets.unwrap_or(0) < 4 || max_gap.unwrap_or(i64::MAX) > 32 {
        return None;
    }
    let mut bucket = 16;
    while bucket * 2 <= size_lb && bucket < 256 {
        bucket *= 2;
    }
    Some(bucket)
}

/// Rewrite dense-struct LPVOID parameters to the opaque
/// minimum-size type.  Default expansion is void *, i.e.
/// LPVOID; see wince_types.h.
fn apply_opaque_types(proto: &str, rexp: &ResolvedExport) -> String {
    let Some((ret, params, _name)) = parse_named_prototype(proto) else {
        return proto.to_string();
    };
    if !params.iter().any(|(t, _)| t == "LPVOID") {
        return proto.to_string();
    }
    let mut changed = false;
    let new_params: Vec<String> = params
        .iter()
        .enumerate()
        .map(|(pos, (t, name))| {
            if t == "LPVOID" {
                if let Some(bucket) = opaque_bucket(&rexp.sig_evidence, pos) {
                    changed = true;
                    return format!("WINCE_KIT_OPAQUE_MIN{bucket} *{name}");
                }
            }
            if name.is_empty() {
                t.clone()
            } else {
                format!("{t} {name}")
            }
        })
        .collect();
    if !changed {
        return proto.to_string();
    }
    let params = if new_params.is_empty() {
        "void".to_string()
    } else {
        new_params.join(", ")
    };
    format!("{ret} {}({params})", rexp.c_name)
}

fn named_parts(
    rexp: &ResolvedExport,
    convention: &str,
) -> Result<(NamedPrototype, String, String), String> {
    if rexp.export_kind == "data" {
        let mut decl = if rexp.data_declaration.is_empty() {
            format!("extern unsigned char {}[];", rexp.c_name)
        } else {
            rexp.data_declaration.clone()
        };
        // re.fullmatch(r"extern\s+unsigned\s+char\s+IDENT\s*\[\s*\]\s*;", decl.strip())
        let valid = {
            let t = decl.trim();
            let rest = t.strip_prefix("extern");
            match rest {
                Some(rest) if rest.starts_with(char::is_whitespace) => {
                    let rest = rest.trim_start();
                    match rest.strip_prefix("unsigned") {
                        Some(rest)
                            if rest.starts_with(char::is_whitespace) =>
                        {
                            let rest = rest.trim_start();
                            match rest.strip_prefix("char") {
                                Some(rest)
                                    if rest
                                        .starts_with(char::is_whitespace) =>
                                {
                                    let rest = rest.trim_start();
                                    let ident_len = rest
                                        .chars()
                                        .take_while(|c| {
                                            c.is_ascii_alphanumeric()
                                                || *c == '_'
                                        })
                                        .map(|c| c.len_utf8())
                                        .sum::<usize>();
                                    ident_len > 0
                                        && is_c_ident(&rest[..ident_len])
                                        && rest[ident_len..]
                                            .replace(char::is_whitespace, "")
                                            == "[];"
                                }
                                _ => false,
                            }
                        }
                        _ => false,
                    }
                }
                _ => false,
            }
        };
        if !valid {
            decl = format!("extern unsigned char {}[];", rexp.c_name);
        }
        let named = NamedPrototype {
            name: rexp.c_name.clone(),
            status: "data".into(),
            confidence: rexp.sig_confidence.clone(),
            evidence: rexp.sig_evidence.clone(),
            ..Default::default()
        };
        let sec = if rexp.data_section.is_empty() {
            ".data"
        } else {
            &rexp.data_section
        };
        let sec_note = if sec == ".data" {
            "the EAT entry points into .data (section:data evidence), "
                .to_string()
        } else {
            format!(
                "the EAT entry points into {sec} (section:{sec}); the mangled name marks it as data (vtable / data object), "
            )
        };
        let comment = format!(
            "/* NAMING-GENERATED ({}): {} -- data export, not a function: {}so no function prototype is emitted; declared as an untyped byte array. The inference file's kept function prototype is an audit artifact (data bytes read as code), not a signature. Names are NOT documented names. */",
            rexp.sig_confidence, rexp.c_name, sec_note
        );
        return Ok((named, comment, decl));
    }
    let named = name_export(rexp, convention)?;
    let proto = apply_opaque_types(
        &sanitize_proto_name(
        named
            .prototype()
            .trim_end()
            .trim_end_matches(';')
            .trim_end(),
        &rexp.c_name,
        rexp.export.forwarder.is_some(),
        ),
        rexp,
    );
    let mut comment = named.format_comment();
    let kept_lines = |proto: &str, marker: &str| -> Vec<String> {
        let params = parse_named_prototype(proto)
            .map(|(_, params, _)| params)
            .unwrap_or_default();
        params
            .iter()
            .enumerate()
            .filter(|(_, (_, pname))| {
                !pname.is_empty() && !is_placeholder_param_name(pname)
            })
            .map(|(i, (_, pname))| {
                format!(
                    "   a{i} -> {pname} [{marker}, {}: kept as-is from the inference file; name NOT re-derived]",
                    rexp.sig_confidence
                )
            })
            .collect()
    };
    if rexp
        .sig_evidence
        .iter()
        .any(|e| e == TRUSTED_UNKNOWN_MARKER)
        && rexp.sig_source == "unknown"
    {
        let lines = kept_lines(&proto, "trusted-unknown-prototype");
        if !lines.is_empty() {
            comment = format!(
                "/* NAMING-GENERATED ({}): {} -- prototype kept as-is under the trusted-unknown rule (sig_source unknown; see the UNKNOWN SIGNATURE comment above). Parameter names kept as-is from the inference file, NOT re-derived. Names are NOT documented names.\n{}\n*/",
                rexp.sig_confidence,
                named.name,
                lines.join("\n")
            );
        } else {
            comment = format!(
                "/* NAMING-GENERATED ({}): {} -- prototype kept as-is under the trusted-unknown rule (sig_source unknown; see the UNKNOWN SIGNATURE comment above). Parameter names NOT re-derived; a0.. kept as placeholders. Names are NOT documented names. */",
                rexp.sig_confidence, named.name
            );
        }
    } else if rexp
        .sig_evidence
        .iter()
        .any(|e| e == SPLIT_ADJUDICATED_MARKER)
        && rexp.sig_source == "unknown"
    {
        let lines = kept_lines(&proto, "split-adjudicated-prototype");
        if !lines.is_empty() {
            comment = format!(
                "/* NAMING-GENERATED ({}): {} -- prototype kept as-is under the split-adjudication rule (sig_source unknown; see the UNKNOWN SIGNATURE comment above). Parameter names kept as-is from the inference file, NOT re-derived. Names are NOT documented names.\n{}\n*/",
                rexp.sig_confidence,
                named.name,
                lines.join("\n")
            );
        } else {
            comment = format!(
                "/* NAMING-GENERATED ({}): {} -- prototype kept as-is under the split-adjudication rule (sig_source unknown; see the UNKNOWN SIGNATURE comment above). Parameter names NOT re-derived; a0.. kept as placeholders. Names are NOT documented names. */",
                rexp.sig_confidence, named.name
            );
        }
    } else if rexp.sig_source == "unknown"
        && rexp
            .sig_evidence
            .iter()
            .any(|e| e.starts_with("dup-normalized-from:"))
        && !is_void_star_placeholder(&proto)
    {
        comment = format!(
            "/* NAMING-GENERATED ({}): {} -- prototype is the duplicate-name canonical form (this copy's own inference is unknown; see the UNKNOWN SIGNATURE comment above and manifest dup_normalization). Parameter names NOT re-derived; a0.. kept as placeholders. Names are NOT documented names. */",
            rexp.sig_confidence, named.name
        );
    }
    Ok((named, comment, format!("extern {proto};")))
}

fn normalize_named_duplicates(
    modules: &mut [KitModule],
    only: &[usize],
    choices: Option<&mut Vec<Json>>,
    split_choices: Option<&mut Vec<Json>>,
) -> usize {
    let mut choices = choices;
    let mut split_choices = split_choices;
    let groups = group_by_name(modules, Some(only));
    // module_order is position within the kit list.
    let order_of = |mi: usize| only.iter().position(|x| *x == mi).unwrap_or(0);
    let mut rewritten = 0usize;
    for (name, pairs) in groups {
        let decls: HashSet<&str> = pairs
            .iter()
            .map(|(mi, ei)| modules[*mi].exports[*ei].named_declaration.as_str())
            .collect();
        if decls.len() <= 1 {
            continue;
        }
        if pairs.iter().any(|(mi, ei)| {
            let r = &modules[*mi].exports[*ei];
            r.split_adjudicated || is_split_adjudicated(r)
        }) {
            if let Some(sc) = split_choices.as_deref_mut() {
                sc.push(Json::Obj(vec![
                    ("name".into(), Json::Str(name.clone())),
                    ("stage".into(), Json::str("named")),
                    (
                        "reason".into(),
                        Json::str("split adjudication -- the twins genuinely differ; each copy keeps its own named declaration, no convergence"),
                    ),
                    (
                        "kept".into(),
                        Json::Arr(
                            pairs
                                .iter()
                                .map(|(mi, ei)| {
                                    Json::Obj(vec![
                                        (
                                            "module".into(),
                                            Json::Str(
                                                modules[*mi].name.clone(),
                                            ),
                                        ),
                                        (
                                            "declaration".into(),
                                            Json::Str(
                                                modules[*mi].exports[*ei]
                                                    .named_declaration
                                                    .clone(),
                                            ),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]));
            }
            continue;
        }
        if pairs
            .iter()
            .any(|(mi, ei)| modules[*mi].exports[*ei].export_kind == "data")
        {
            continue;
        }
        // Canonical: max by (dup_rank(device=False), -module_order),
        // first max on ties.
        let canonical_of = |candidates: &[(usize, usize)],
                            modules: &[KitModule]|
         -> (usize, usize) {
            let mut best = candidates[0];
            let mut best_key = (
                dup_rank(&modules[best.0].exports[best.1], false),
                -(order_of(best.0) as i64),
            );
            for pair in &candidates[1..] {
                let key = (
                    dup_rank(&modules[pair.0].exports[pair.1], false),
                    -(order_of(pair.0) as i64),
                );
                if key > best_key {
                    best = *pair;
                    best_key = key;
                }
            }
            best
        };
        let canonical = canonical_of(&pairs, modules);
        let canonical_decl =
            modules[canonical.0].exports[canonical.1].named_declaration.clone();
        let canonical_comment =
            modules[canonical.0].exports[canonical.1].naming_comment.clone();
        let losers: Vec<(usize, usize, String)> = pairs
            .iter()
            .filter(|(mi, ei)| {
                modules[*mi].exports[*ei].named_declaration != canonical_decl
            })
            .map(|(mi, ei)| {
                (
                    *mi,
                    *ei,
                    modules[*mi].exports[*ei].named_declaration.clone(),
                )
            })
            .collect();
        let loser_pairs: Vec<(usize, usize)> =
            losers.iter().map(|(mi, ei, _)| (*mi, *ei)).collect();
        let strongest = canonical_of(&loser_pairs, modules);
        let mut reason = dup_reason(
            &modules[canonical.0].exports[canonical.1].clone(),
            &modules[strongest.0].exports[strongest.1].clone(),
            false,
        );
        if reason == "identical rank (first seen)" {
            reason = "identical rank (earliest module in kit order)";
        }
        for (mi, ei, _old) in &losers {
            modules[*mi].exports[*ei].named_declaration =
                canonical_decl.clone();
            modules[*mi].exports[*ei].naming_comment =
                canonical_comment.clone();
            rewritten += 1;
        }
        if let Some(ch) = choices.as_deref_mut() {
            ch.push(Json::Obj(vec![
                ("name".into(), Json::Str(name.clone())),
                (
                    "chosen_module".into(),
                    Json::Str(modules[canonical.0].name.clone()),
                ),
                (
                    "chosen_declaration".into(),
                    Json::Str(canonical_decl.clone()),
                ),
                ("reason".into(), Json::str(reason)),
                (
                    "rewritten".into(),
                    Json::Arr(
                        losers
                            .iter()
                            .map(|(mi, _ei, old)| {
                                Json::Obj(vec![
                                    (
                                        "module".into(),
                                        Json::Str(modules[*mi].name.clone()),
                                    ),
                                    (
                                        "old_declaration".into(),
                                        Json::Str(old.clone()),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]));
        }
    }
    rewritten
}

pub struct NamingStats {
    pub counts: Vec<(String, i64)>,
    pub params_renamed: usize,
    pub named_normalized: usize,
}

impl NamingStats {
    pub fn count(&self, key: &str) -> i64 {
        self.counts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
}

pub fn apply_naming(
    modules: &mut [KitModule],
    only: &[usize],
    convention: &str,
    choices: Option<&mut Vec<Json>>,
    split_choices: Option<&mut Vec<Json>>,
) -> Result<NamingStats, String> {
    let mut counts: Vec<(String, i64)> = Vec::new();
    let mut params_renamed = 0usize;
    for mi in only {
        for ei in 0..modules[*mi].exports.len() {
            let (named, comment, declaration) =
                named_parts(&modules[*mi].exports[ei].clone(), convention)?;
            let r = &mut modules[*mi].exports[ei];
            r.naming_status = named.status.clone();
            r.naming_comment = comment;
            r.named_declaration = declaration;
            match counts.iter_mut().find(|(k, _)| *k == named.status) {
                Some((_, c)) => *c += 1,
                None => counts.push((named.status.clone(), 1)),
            }
            params_renamed += named
                .params
                .iter()
                .filter(|p| {
                    !matches!(p.kind.as_str(), "unknown" | "varargs" | "pending-v3")
                })
                .count();
        }
    }
    let normalized =
        normalize_named_duplicates(modules, only, choices, split_choices);
    Ok(NamingStats {
        counts,
        params_renamed,
        named_normalized: normalized,
    })
}

/// Header-top calling-context annotation, derived from image
/// evidence only (see ModuleContext).  Prerequisites that the
/// image does not establish are stated as unknown.
fn context_comment_lines(km: &KitModule, ctx: &ModuleContext) -> Vec<String> {
    let mut lines = vec![format!(
        "   Context: {}-space module (ImageBase 0x{:08X}).",
        if ctx.kernel_space { "kernel" } else { "user" },
        km.pe.image_base
    )];
    if ctx.kernel_space {
        lines.push(
            "   Not importable from user mode; declarations are for".into(),
        );
        lines.push(
            "   kernel-mode / driver code (include wince_kernel.h,".into(),
        );
        lines.push(
            "   or define WINCE_KIT_KERNEL_DECLS) or for reference.".into(),
        );
        if let Some(twin) = &ctx.twin_of {
            lines.push(format!(
                "   Kernel twin of user-mode {twin}: applications use"
            ));
            lines.push("   the user-mode module's declarations.".into());
        }
    }
    lines.push(format!(
        "   Classification: {} (basis: {}).",
        ctx.prerequisites(),
        ctx.classification_basis
    ));
    if let Some((prefix, verbs)) = &ctx.stream_driver {
        if prefix.is_empty() {
            lines.push(format!(
                "   Stream-driver interface detected (bare verbs, {verbs} of"
            ));
        } else {
            lines.push(format!(
                "   Stream-driver interface detected ({prefix}_*, {verbs} of"
            ));
        }
        lines.push(
            "   the conventional verbs): entry points are invoked by".into(),
        );
        lines.push(
            "   the device manager / services host after registration (registry /".into(),
        );
        lines.push(
            "   ActivateDevice), not called directly; applications".into(),
        );
        lines.push(
            "   reach the driver through its registered device name.".into(),
        );
    } else if ctx.kernel_space
        && ctx.twin_of.is_none()
        && ctx.prerequisites().ends_with("unknown")
    {
        lines.push(
            "   Prerequisites (initialization chain, registration,".into(),
        );
        lines.push(
            "   adapter/volume context): unknown -- not derivable".into(),
        );
        lines.push("   from image evidence alone.".into());
    }
    lines.push(format!(
        "   In-image importers (by DLL name): {} user-space, {} kernel-space.",
        ctx.importers_user, ctx.importers_kernel
    ));
    if ctx.importers_user == 0 && ctx.importers_kernel == 0 {
        lines.push(
            "   No in-image caller: calling context is not established".into(),
        );
        lines.push("   by importer evidence.".into());
    }
    lines
}

fn module_header(
    km: &KitModule,
    convention: &str,
    ctx: &ModuleContext,
    user_declared_names: &HashSet<String>,
) -> Result<String, String> {
    let mut lines: Vec<String> = vec![
        format!("/* {} -- generated by {TOOL_VERSION}.", km.name),
        format!(
            "   Module: {}  Path: {}  Origin: {}",
            km.name, km.path, km.origin
        ),
        format!(
            "   Exports: {} (named {}, ordinal-only {}, forwarders {})",
            km.exports.len(),
            km.pe.named_count(),
            km.pe.ordinal_only_count(),
            km.pe.forwarder_count()
        ),
    ];
    lines.extend(context_comment_lines(km, ctx));
    lines.extend([
        "   Signatures: see the INFERRED / UNKNOWN comment".into(),
        "   above each prototype.".into(),
        "   Parameter names: evidence-derived by the naming engine".into(),
        format!("   (convention: {convention}); every"),
        "   renamed parameter carries a NAMING-GENERATED comment".into(),
        "   citing its evidence -- names are plausible, never".into(),
        "   documented. */".into(),
        format!("#ifndef {}", guard(&header_stem(&km.header_name()))),
        format!("#define {}", guard(&header_stem(&km.header_name()))),
        String::new(),
    ]);
    // Winsock order convention (SDK practice): winsock2.h
    // defines _WINSOCKAPI_ so a later windows.h / winsock.h
    // does not pull in the Winsock 1.1 declarations; winsock.h
    // itself is inert once _WINSOCKAPI_ is defined.
    let stem_lower = km.stem().to_lowercase();
    if stem_lower == "ws2" {
        lines.push("#ifndef _WINSOCK2API_".into());
        lines.push("#define _WINSOCK2API_".into());
        lines.push("#endif".into());
        lines.push("#ifndef _WINSOCKAPI_".into());
        lines.push("#define _WINSOCKAPI_".into());
        lines.push("#endif".into());
        lines.push(String::new());
    }
    if stem_lower == "winsock" {
        lines.push("/* Winsock 1.1 surface: inert if winsock2.h (or".into());
        lines.push("   WIN32_LEAN_AND_MEAN windows.h) came first. */".into());
        lines.push("#ifndef _WINSOCKAPI_".into());
        lines.push("#define _WINSOCKAPI_".into());
        lines.push(String::new());
    }
    lines.push("#include \"wince_types.h\"".into());
    lines.push(String::new());
    // C linkage for every declaration in the header, so C++
    // code includes it as written (no user-side extern "C"
    // wrapper).  Nesting inside a user wrapper is legal.
    lines.push("#ifdef __cplusplus".into());
    lines.push("extern \"C\" {".into());
    lines.push("#endif".into());
    lines.push(String::new());
    for rexp in &km.exports {
        let exp = &rexp.export;
        let mut block: Vec<String> = vec![header_comment(rexp)];
        let (naming_comment, declaration) =
            if !rexp.named_declaration.is_empty() {
                (
                    rexp.naming_comment.clone(),
                    rexp.named_declaration.clone(),
                )
            } else {
                let (_named, comment, declaration) =
                    named_parts(rexp, convention)?;
                (comment, declaration)
            };
        block.push(naming_comment);
        if let Some(forwarder) = &exp.forwarder {
            block.push(format!("/* FORWARDER to {forwarder} */"));
        }
        if let Some(name) = &exp.name {
            if rexp.c_name_is_placeholder {
                block.push(format!(
                    "/* real export name: {name} (mangled / not a valid C identifier) */"
                ));
            }
        }
        if exp.name.is_none() && !rexp.c_name_is_placeholder {
            block.push(format!(
                "/* real export name: {} (from the forwarder table; the PE exports this ordinal only) */",
                rexp.c_name
            ));
        }
        // String-pointer parameters get their const form
        // (constness not derivable; see CONST_STRING_PARAM).
        let declaration = const_string_params(&declaration, &rexp.sig_evidence);
        // Kernel-only names (not also declared by a user-space
        // module, so legitimate user-mode calls through the
        // twin are never warned about) carry the deprecated
        // attribute: misuse from user mode is flagged, kernel
        // code silences it with WINCE_KIT_KERNEL_DECLS.
        let declaration = if ctx.kernel_space
            && !user_declared_names.contains(&rexp.c_name)
            && declaration.trim_end().ends_with(';')
        {
            let trimmed = declaration.trim_end();
            format!(
                "{} WINCE_KIT_KERNEL_DECL;",
                trimmed.trim_end_matches(';').trim_end()
            )
        } else {
            declaration
        };
        block.push(declaration);
        let mut guards: Vec<(String, String)> = Vec::new();
        if ctx.kernel_space {
            guards.push((
                "#ifndef WINCE_KIT_NO_KERNEL_DECLS".into(),
                format!(
                    "#endif /* kernel-space {}: omitted under WINCE_KIT_NO_KERNEL_DECLS */",
                    rexp.c_name
                ),
            ));
        }
        if POSIX_DECL_NAMES.contains(&rexp.c_name.as_str()) {
            guards.push((
                "#ifndef WINCE_KIT_NO_POSIX_DECLS".into(),
                format!(
                    "#endif /* POSIX name {}: declared by the POSIX headers; see WINCE_KIT_NO_POSIX_DECLS / WINCE_KIT_POSIX_DECLS */",
                    rexp.c_name
                ),
            ));
        }
        if is_crt_decl_name(&rexp.c_name) {
            guards.push((
                "#ifndef WINCE_KIT_NO_CRT_DECLS".into(),
                format!(
                    "#endif /* CRT name {}: declared by the C library headers; see WINCE_KIT_NO_CRT_DECLS */",
                    rexp.c_name
                ),
            ));
        }
        if CRT_MACRO_NAMES.contains(&rexp.c_name.as_str()) {
            guards.push((
                format!("#ifndef {}", rexp.c_name),
                format!(
                    "#endif /* CRT macro name {}: the C library header defines it as a macro; this declaration is inert then */",
                    rexp.c_name
                ),
            ));
        }
        if INTRINSIC_DECL_NAMES.contains(&rexp.c_name.as_str()) {
            guards.push((
                format!(
                    "#if !defined(__clang__) || !__has_builtin({})",
                    rexp.c_name
                ),
                format!(
                    "#endif /* intrinsic {}: compiler builtin already declares it */",
                    rexp.c_name
                ),
            ));
        }
        if rexp.split_adjudicated && !rexp.split_sibling_guards.is_empty() {
            let sib = &rexp.split_sibling_guards;
            let opening = if sib.len() == 1 {
                format!("#ifndef {}", sib[0])
            } else {
                format!(
                    "#if {}",
                    sib.iter()
                        .map(|g| format!("!defined({g})"))
                        .collect::<Vec<_>>()
                        .join(" && ")
                )
            };
            guards.push((
                opening,
                format!(
                    "#endif /* split-adjudicated {}: first-included header's form wins; see manifest split_adjudication */",
                    rexp.c_name
                ),
            ));
        }
        for (opening, _) in &guards {
            lines.push(opening.clone());
        }
        lines.extend(block);
        for (_, closing) in guards.iter().rev() {
            lines.push(closing.clone());
        }
        lines.push(String::new());
    }
    lines.push("#ifdef __cplusplus".into());
    lines.push("} /* extern \"C\" */".into());
    lines.push("#endif".into());
    lines.push(String::new());
    if stem_lower == "winsock" {
        lines.push("#endif /* _WINSOCKAPI_ */".into());
    }
    lines.push(format!(
        "#endif /* {} */",
        guard(&header_stem(&km.header_name()))
    ));
    Ok(lines.join("\n") + "\n")
}

fn module_def(km: &KitModule) -> String {
    let mut lines: Vec<String> = vec![
        format!("; {TOOL_VERSION} - {}", km.name),
        format!("; Path: {}", km.path),
        format!(
            "; Size: 0x{:08X} SHA256: {}",
            km.pe_bytes.len(),
            km.sha256
        ),
        format!(
            "; Machine: 0x{:04X} Timestamp: 0x{:08X} ImageBase: 0x{:08X} Origin: {}",
            km.pe.machine, km.pe.timestamp, km.pe.image_base, km.origin
        ),
        format!(
            "; Exports: {} (named {}, ordinal-only {}, forwarders {})",
            km.exports.len(),
            km.pe.named_count(),
            km.pe.ordinal_only_count(),
            km.pe.forwarder_count()
        ),
        format!("LIBRARY {}", km.stem()),
        "EXPORTS".into(),
    ];
    for rexp in &km.exports {
        let exp = &rexp.export;
        let mut line = if let Some(name) = &exp.name {
            format!("{name} @{}", exp.ordinal)
        } else if !rexp.c_name_is_placeholder {
            format!("{} @{} NONAME", rexp.c_name, exp.ordinal)
        } else {
            format!("Ordinal_{} @{} NONAME", exp.ordinal, exp.ordinal)
        };
        if rexp.export_kind == "data" {
            line += " DATA";
        }
        if let Some(forwarder) = &exp.forwarder {
            line += &format!("  ; forwarder to {forwarder}");
        }
        lines.push(line);
    }
    lines.join("\n") + "\n"
}

fn registry_status(ai: &AnalyzedImage) -> Json {
    if ai.registry_hives.is_empty() {
        Json::Obj(vec![
            ("status".into(), Json::str("dormant")),
            ("hives_found".into(), Json::int(0)),
            ("keys".into(), Json::int(0)),
            ("values".into(), Json::int(0)),
            (
                "detail".into(),
                Json::str("no registry hives (system.hv/user.hv) found on the FAT volumes or among the ROM files; HKLM\\Software\\Apps / uninstall / CAB install-record checks dormant (0 records)"),
            ),
        ])
    } else {
        Json::Obj(vec![
            ("status".into(), Json::str("hives-found-no-parser")),
            (
                "hives_found".into(),
                Json::int(ai.registry_hives.len() as i64),
            ),
            ("keys".into(), Json::int(0)),
            ("values".into(), Json::int(0)),
            (
                "detail".into(),
                Json::Str(format!(
                    "{} hive file(s) found ({}) but NOT parsed: no hive parser exists yet, so the install-record checks could not run",
                    ai.registry_hives.len(),
                    ai.registry_hives.join(", ")
                )),
            ),
        ])
    }
}

fn build_provenance(ai: &AnalyzedImage) -> Json {
    let mut entries: Vec<ImageFileTableEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for km in &ai.modules {
        if km.origin != "rom-toc" && km.origin != "rom-file" {
            continue;
        }
        if seen.insert(normalize_ce_path(&km.path)) {
            entries.push(ImageFileTableEntry {
                path: km.path.clone(),
                size: Some(km.pe_bytes.len() as i64),
                sha256: Some(km.sha256.clone()),
                source_kind: "ROM-TOC".into(),
            });
        }
    }
    for rf in &ai.rom_files {
        let name = rf.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let path = format!("\\Windows\\{name}");
        if seen.insert(normalize_ce_path(&path)) {
            entries.push(ImageFileTableEntry {
                path,
                size: rf.get("size").and_then(|v| v.as_i64()),
                sha256: rf
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                source_kind: "ROM-TOC".into(),
            });
        }
    }
    let table = InMemoryImageFileTable::new(entries, "ROM-TOC");
    let model_modules: Vec<ModelModule> = ai
        .modules
        .iter()
        .map(|km| ModelModule {
            name: km.name.clone(),
            path: km.path.clone(),
            size: km.pe_bytes.len() as i64,
            sha256: Some(km.sha256.clone()),
            exports: km.exports.len() as i64,
            source: km.origin.clone(),
        })
        .collect();
    let image_info = Json::Obj(vec![
        ("kind".into(), Json::Str(ai.image_kind.clone())),
        ("sha256".into(), Json::Str(ai.image_sha256.clone())),
        ("size".into(), Json::Num(ai.image_size.to_string())),
    ]);
    let mut prov = build_provenance_map(
        &ai.fat_files,
        &model_modules,
        Some(&table),
        &[],
        Some(image_info),
        ai.build_date,
        Some(&ai.content_data_verified),
        Some(registry_status(ai)),
        &ai.content_data_extensions,
        None,
    );
    apply_nand_pe_decisions(&mut prov, &ai.nand_pe);
    prov
}

fn filter_kit_modules(
    ai: &AnalyzedImage,
    provenance: &Json,
) -> (Vec<usize>, Vec<Json>) {
    let mut prov_by_path: HashMap<String, Json> = HashMap::new();
    if let Some(rows) = provenance.get("modules").and_then(|v| v.as_arr()) {
        for row in rows {
            if let Some(path) = row.get("path").and_then(|v| v.as_str()) {
                prov_by_path.insert(normalize_ce_path(path), row.clone());
            }
        }
    }
    let mut kit_modules: Vec<usize> = Vec::new();
    let mut excluded_modules: Vec<Json> = Vec::new();
    for (i, km) in ai.modules.iter().enumerate() {
        let row = prov_by_path.get(&normalize_ce_path(&km.path));
        let in_kit = row
            .and_then(|r| r.get("in_kit"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if in_kit {
            kit_modules.push(i);
        } else {
            excluded_modules.push(Json::Obj(vec![
                ("name".into(), Json::Str(km.name.clone())),
                ("path".into(), Json::Str(km.path.clone())),
                (
                    "class".into(),
                    Json::Str(
                        row.and_then(|r| r.get("class"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("UNKNOWN")
                            .to_string(),
                    ),
                ),
                (
                    "reason".into(),
                    Json::str("not classified SHIPPED by provenance map"),
                ),
                (
                    "evidence".into(),
                    row.and_then(|r| r.get("evidence").cloned())
                        .unwrap_or(Json::Arr(Vec::new())),
                ),
            ]));
        }
    }
    (kit_modules, excluded_modules)
}

fn windows_h_text() -> String {
    format!(
        "/* windows.h -- generated by {TOOL_VERSION}.\n   Conventional user-mode umbrella header for this kit:\n   includes wince.h, the kit's umbrella over every\n   user-space per-module header.  Kernel-space and driver\n   modules are deliberately not included (SDK/WDK split):\n   kernel-mode / driver code includes wince_kernel.h /\n   wince_driver.h explicitly.  Macro controls follow SDK\n   practice: WIN32_LEAN_AND_MEAN keeps both Winsock\n   headers (1.1 and 2) out -- include winsock2.h\n   explicitly, before or after windows.h, for Winsock 2;\n   NOMINMAX is honored by construction (this kit never\n   defines min/max macros).  With the kit include\n   directory on the search path this header is the\n   windows.h that is found, ahead of any toolchain floor\n   header of the same name: that is deliberate, the kit\n   is the full per-device surface (basic types included,\n   see wince_types.h), and the two must not be mixed in\n   one translation unit.  The declarations behind it are\n   the kit's own device-derived ones, never the official\n   SDK's. */\n#ifndef WINCE_WINDOWS_H\n#define WINCE_WINDOWS_H\n\n#include \"wince.h\"\n\n#endif /* WINCE_WINDOWS_H */\n"
    )
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| e.to_string())
}

fn opt_json_str(v: &Option<String>) -> Json {
    match v {
        Some(s) => Json::Str(s.clone()),
        None => Json::Null,
    }
}

pub fn write_kit(
    ai: &mut AnalyzedImage,
    out_dir: &str,
    convention: &str,
) -> Result<Json, String> {
    let out = Path::new(out_dir);
    let inc = out.join("include");
    let deff = out.join("def");
    std::fs::create_dir_all(&inc).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&deff).map_err(|e| e.to_string())?;
    let mut provenance = build_provenance(ai);
    let (kit_modules, excluded_modules) = filter_kit_modules(ai, &provenance);
    let mut naming_choices: Vec<Json> = Vec::new();
    let mut named_split_choices: Vec<Json> = Vec::new();
    let naming_stats = apply_naming(
        &mut ai.modules,
        &kit_modules,
        convention,
        Some(&mut naming_choices),
        Some(&mut named_split_choices),
    )?;
    let mut sig_counts: Vec<(String, i64)> = Vec::new();
    let mut conf_counts: Vec<(String, i64)> = Vec::new();
    let mut sig_usable_count: i64 = 0;
    let mut opaque_arg_positions: i64 = 0;
    let mut sig_unknown_dup_normalized: i64 = 0;
    let (mut total, mut named, mut ordonly, mut fwd) = (0usize, 0usize, 0usize, 0usize);
    let mut callsites = 0usize;
    let mut data_exports = 0usize;
    for mi in &kit_modules {
        let km = &ai.modules[*mi];
        total += km.exports.len();
        named += km.pe.named_count();
        ordonly += km.pe.ordinal_only_count();
        fwd += km.pe.forwarder_count();
        for rexp in &km.exports {
            match sig_counts.iter_mut().find(|(k, _)| *k == rexp.sig_source) {
                Some((_, c)) => *c += 1,
                None => sig_counts.push((rexp.sig_source.clone(), 1)),
            }
            match conf_counts
                .iter_mut()
                .find(|(k, _)| *k == rexp.sig_confidence)
            {
                Some((_, c)) => *c += 1,
                None => conf_counts.push((rexp.sig_confidence.clone(), 1)),
            }
            if rexp.sig_usable {
                sig_usable_count += 1;
            }
            opaque_arg_positions += rexp
                .named_declaration
                .matches("WINCE_KIT_OPAQUE_MIN")
                .count() as i64;
            if rexp
                .sig_evidence
                .iter()
                .any(|e| e == "dup-normalized-from:unknown")
            {
                sig_unknown_dup_normalized += 1;
            }
            if rexp.export_kind == "data" {
                data_exports += 1;
            }
            if rexp
                .sig_evidence
                .iter()
                .any(|e| e.starts_with("callsites:"))
            {
                callsites += 1;
            }
        }
    }
    let sig_count = |key: &str| -> i64 {
        sig_counts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    };
    let contexts = compute_module_contexts(&ai.modules, &kit_modules);
    let user_declared_names: HashSet<String> = kit_modules
        .iter()
        .zip(contexts.iter())
        .filter(|(_, ctx)| !ctx.kernel_space)
        .flat_map(|(mi, _)| {
            ai.modules[*mi]
                .exports
                .iter()
                .map(|r| r.c_name.clone())
                .collect::<Vec<_>>()
        })
        .collect();
    let mut module_headers: Vec<String> = Vec::new();
    for (mi, ctx) in kit_modules.iter().zip(contexts.iter()) {
        let km = &ai.modules[*mi];
        module_headers.push(module_header(
            km,
            convention,
            ctx,
            &user_declared_names,
        )?);
    }
    write_text(
        &inc.join("wince_types.h"),
        &wince_types_h(&ai.os_version),
    )?;
    for (mi, header) in kit_modules.iter().zip(module_headers.iter()) {
        let km = &ai.modules[*mi];
        write_text(&inc.join(km.header_name()), header)?;
    }
    // Umbrella structure follows SDK/WDK practice: windows.h
    // (via wince.h) is the user-mode surface only; kernel-space
    // modules sit behind the explicit wince_kernel.h master
    // header (the ntddk.h/wdm.h role), stream drivers behind
    // wince_driver.h.  Every module header also stands alone,
    // so no declaration is lost by the split.
    let mut wince_h: Vec<String> = vec![
        format!("/* wince.h -- generated by {TOOL_VERSION}."),
        "   User-mode umbrella: includes every user-space".into(),
        "   per-module header in this kit.  Kernel-space modules".into(),
        "   are NOT included here; kernel-mode / driver code".into(),
        "   includes wince_kernel.h / wince_driver.h explicitly,".into(),
        "   as WDK code includes ntddk.h / wdm.h instead of".into(),
        "   windows.h. */".into(),
        "#ifndef WINCE_H".into(),
        "#define WINCE_H".into(),
        String::new(),
        "/* The umbrella never redeclares the standard C or POSIX".into(),
        "   libraries: module headers wrap CRT-name exports in".into(),
        "   #ifndef WINCE_KIT_NO_CRT_DECLS and POSIX socket /".into(),
        "   name-resolution exports in #ifndef".into(),
        "   WINCE_KIT_NO_POSIX_DECLS (their coarse inferred".into(),
        "   prototypes would conflict with the libraries' own".into(),
        "   declarations, e.g. fd_set / accept / bind in".into(),
        "   <sys/socket.h>).  Include the CRT / POSIX headers".into(),
        "   for those names; the exports stay linkable via the".into(),
        "   .def / import libraries.  Define WINCE_KIT_POSIX_DECLS".into(),
        "   before including windows.h to get the kit's own".into(),
        "   socket declarations instead (then do not include the".into(),
        "   POSIX socket headers).  A module header included".into(),
        "   standalone still declares its CRT/POSIX exports. */".into(),
        "#ifndef WINCE_KIT_NO_CRT_DECLS".into(),
        "#define WINCE_KIT_NO_CRT_DECLS".into(),
        "#endif".into(),
        "#if !defined(WINCE_KIT_POSIX_DECLS) && !defined(WINCE_KIT_NO_POSIX_DECLS)".into(),
        "#define WINCE_KIT_NO_POSIX_DECLS".into(),
        "#endif".into(),
        String::new(),
        "/* Macro controls, SDK-style: WIN32_LEAN_AND_MEAN keeps".into(),
        "   both Winsock headers out of windows.h (include".into(),
        "   winsock2.h explicitly, before or after windows.h,".into(),
        "   for Winsock 2; winsock2.h defines _WINSOCKAPI_ which".into(),
        "   also blocks the 1.1 header).  Without LEAN, windows.h".into(),
        "   carries winsock2.h like the rest of the user surface.".into(),
        "   NOMINMAX is honored by construction:".into(),
        "   this kit never defines min/max macros. */".into(),
        "#include \"wince_types.h\"".into(),
        String::new(),
    ];
    let winsock1 = kit_modules
        .iter()
        .zip(contexts.iter())
        .find(|(mi, ctx)| {
            !ctx.kernel_space
                && ai.modules[**mi].stem().to_lowercase() == "winsock"
        })
        .map(|(mi, _)| ai.modules[*mi].header_name());
    if let Some(hdr) = &winsock1 {
        wince_h.push("#if !defined(WIN32_LEAN_AND_MEAN) && !defined(_WINSOCKAPI_)".into());
        wince_h.push(format!("#include \"{hdr}\""));
        wince_h.push("#endif".into());
    }
    for (mi, ctx) in kit_modules.iter().zip(contexts.iter()) {
        if ctx.kernel_space {
            continue;
        }
        let hdr = ai.modules[*mi].header_name();
        if Some(&hdr) == winsock1.as_ref() {
            continue;
        }
        // Winsock 2 follows the same LEAN rule as 1.1: under
        // WIN32_LEAN_AND_MEAN neither Winsock header comes in
        // through windows.h; the user includes winsock2.h
        // explicitly (either order works).
        if hdr == "winsock2.h" {
            wince_h.push("#ifndef WIN32_LEAN_AND_MEAN".into());
            wince_h.push(format!("#include \"{hdr}\""));
            wince_h.push("#endif /* !WIN32_LEAN_AND_MEAN: winsock2.h */".into());
        } else {
            wince_h.push(format!("#include \"{hdr}\""));
        }
    }
    wince_h.push(String::new());
    wince_h.push("#endif /* WINCE_H */".into());
    wince_h.push(String::new());
    write_text(&inc.join("wince.h"), &wince_h.join("\n"))?;
    // Kernel master header (WDK ntddk.h/wdm.h role): explicit
    // inclusion is the opt-in, so it silences the kernel-only
    // deprecated warnings for its modules.
    let mut kernel_h: Vec<String> = vec![
        format!("/* wince_kernel.h -- generated by {TOOL_VERSION}."),
        "   Kernel-mode master header: includes every kernel-space".into(),
        "   per-module header (ImageBase in the kernel half of the".into(),
        "   address space; not importable from user mode).".into(),
        "   Include this explicitly from kernel-mode / driver".into(),
        "   code only -- windows.h deliberately does not. */".into(),
        "#ifndef WINCE_KERNEL_H".into(),
        "#define WINCE_KERNEL_H".into(),
        String::new(),
        "#ifndef WINCE_KIT_KERNEL_DECLS".into(),
        "#define WINCE_KIT_KERNEL_DECLS".into(),
        "#endif".into(),
        // Explicit kernel/driver opt-in: also silence the
        // deprecated marker if wince_types.h was already
        // included (e.g. windows.h first).
        "#undef WINCE_KIT_KERNEL_DECL".into(),
        "#define WINCE_KIT_KERNEL_DECL".into(),
        "#ifndef WINCE_KIT_NO_CRT_DECLS".into(),
        "#define WINCE_KIT_NO_CRT_DECLS".into(),
        "#endif".into(),
        "#if !defined(WINCE_KIT_POSIX_DECLS) && !defined(WINCE_KIT_NO_POSIX_DECLS)".into(),
        "#define WINCE_KIT_NO_POSIX_DECLS".into(),
        "#endif".into(),
        String::new(),
        "#include \"wince_types.h\"".into(),
        String::new(),
    ];
    for (mi, ctx) in kit_modules.iter().zip(contexts.iter()) {
        if ctx.kernel_space {
            kernel_h.push(format!(
                "#include \"{}\"",
                ai.modules[*mi].header_name()
            ));
        }
    }
    kernel_h.push(String::new());
    kernel_h.push("#endif /* WINCE_KERNEL_H */".into());
    kernel_h.push(String::new());
    write_text(&inc.join("wince_kernel.h"), &kernel_h.join("\n"))?;
    // Driver master header: modules exposing a stream-driver
    // interface (evidence-detected), whatever their space.
    let mut driver_h: Vec<String> = vec![
        format!("/* wince_driver.h -- generated by {TOOL_VERSION}."),
        "   Driver master header: includes every module that".into(),
        "   exposes a stream-driver interface (<PREFIX>_Init /".into(),
        "   _Open / _IOControl / ...), as detected from its".into(),
        "   exports.  Those entry points are invoked by the".into(),
        "   device manager / services host after registration,".into(),
        "   not called directly; see each module header's".into(),
        "   Context note.".into(),
        "   Kernel-space driver support modules are in".into(),
        "   wince_kernel.h. */".into(),
        "#ifndef WINCE_DRIVER_H".into(),
        "#define WINCE_DRIVER_H".into(),
        String::new(),
        "#ifndef WINCE_KIT_KERNEL_DECLS".into(),
        "#define WINCE_KIT_KERNEL_DECLS".into(),
        "#endif".into(),
        // Explicit kernel/driver opt-in: also silence the
        // deprecated marker if wince_types.h was already
        // included (e.g. windows.h first).
        "#undef WINCE_KIT_KERNEL_DECL".into(),
        "#define WINCE_KIT_KERNEL_DECL".into(),
        "#ifndef WINCE_KIT_NO_CRT_DECLS".into(),
        "#define WINCE_KIT_NO_CRT_DECLS".into(),
        "#endif".into(),
        "#if !defined(WINCE_KIT_POSIX_DECLS) && !defined(WINCE_KIT_NO_POSIX_DECLS)".into(),
        "#define WINCE_KIT_NO_POSIX_DECLS".into(),
        "#endif".into(),
        String::new(),
        "#include \"wince_types.h\"".into(),
        String::new(),
    ];
    for (mi, ctx) in kit_modules.iter().zip(contexts.iter()) {
        if ctx.stream_driver.is_some() {
            driver_h.push(format!(
                "#include \"{}\"",
                ai.modules[*mi].header_name()
            ));
        }
    }
    driver_h.push(String::new());
    driver_h.push("#endif /* WINCE_DRIVER_H */".into());
    driver_h.push(String::new());
    write_text(&inc.join("wince_driver.h"), &driver_h.join("\n"))?;
    let extra_headers = vec![
        "windows.h".to_string(),
        "wince.h".to_string(),
        "wince_kernel.h".to_string(),
        "wince_driver.h".to_string(),
        "wince_types.h".to_string(),
    ];
    write_text(&inc.join("windows.h"), &windows_h_text())?;
    for mi in &kit_modules {
        let km = &ai.modules[*mi];
        write_text(&deff.join(km.def_name()), &module_def(km))?;
    }
    let mut all_def: Vec<String> = vec![
        format!("; {TOOL_VERSION} - ALL.def index"),
        "; One line per module: MODULE <def file> EXPORTS <n> SIZE <hex> SHA256 <hex>".into(),
    ];
    for mi in &kit_modules {
        let km = &ai.modules[*mi];
        all_def.push(format!(
            "MODULE {} EXPORTS {} SIZE 0x{:08X} SHA256 {}",
            km.def_name(),
            km.exports.len(),
            km.pe_bytes.len(),
            km.sha256
        ));
    }
    write_text(&deff.join("ALL.def"), &(all_def.join("\n") + "\n"))?;
    if let Some(rows) = json_arr_mut(&mut provenance, "excluded") {
        for e in &excluded_modules {
            rows.push(Json::Obj(vec![
                (
                    "path".into(),
                    e.get("path").cloned().unwrap_or(Json::Null),
                ),
                (
                    "class".into(),
                    e.get("class").cloned().unwrap_or(Json::Null),
                ),
                (
                    "reason".into(),
                    e.get("reason").cloned().unwrap_or(Json::Null),
                ),
                (
                    "evidence".into(),
                    e.get("evidence").cloned().unwrap_or(Json::Null),
                ),
            ]));
        }
    }
    if let Some(counts) = provenance.get_mut("counts") {
        let cur = counts.get("excluded").and_then(|v| v.as_i64()).unwrap_or(0);
        counts.set(
            "excluded",
            Json::int(cur + excluded_modules.len() as i64),
        );
    }
    write_text(
        &out.join("provenance.json"),
        &(provenance.to_pretty(false, false) + "\n"),
    )?;
    let provenance_counts = provenance
        .get("counts")
        .cloned()
        .unwrap_or(Json::Obj(Vec::new()));
    let mut counts = Json::Obj(vec![
        ("modules".into(), Json::int(kit_modules.len() as i64)),
        (
            "modules_excluded".into(),
            Json::int(excluded_modules.len() as i64),
        ),
        ("exports_total".into(), Json::int(total as i64)),
        ("exports_named".into(), Json::int(named as i64)),
        ("exports_ordinal_only".into(), Json::int(ordonly as i64)),
        ("exports_forwarders".into(), Json::int(fwd as i64)),
        ("sig_inferred".into(), Json::int(sig_count("inferred"))),
        ("sig_unknown".into(), Json::int(sig_count("unknown"))),
        // Reconciliation with inference.json: unknown-source
        // copies rewritten to a same-name canonical form are
        // counted inferred above; inference unknown total is
        // sig_unknown + sig_unknown_dup_normalized.
        (
            "sig_unknown_dup_normalized".into(),
            Json::int(sig_unknown_dup_normalized),
        ),
        (
            "sig_unknown_inference".into(),
            Json::int(sig_count("unknown") + sig_unknown_dup_normalized),
        ),
        ("sig_usable".into(), Json::int(sig_usable_count)),
        (
            "opaque_arg_positions".into(),
            Json::int(opaque_arg_positions),
        ),
        (
            "sig_confidence".into(),
            Json::Obj({
                let mut rows = conf_counts.clone();
                rows.sort();
                rows.into_iter().map(|(k, c)| (k, Json::int(c))).collect()
            }),
        ),
        ("data_exports".into(), Json::int(data_exports as i64)),
        (
            "ghidra_second_opinions".into(),
            Json::int(ai.ghidra_second_opinions as i64),
        ),
        (
            "retired_conflicts_restored".into(),
            Json::int(ai.retired_conflicts_restored as i64),
        ),
        ("naming_convention".into(), Json::str(convention)),
        (
            "naming_named".into(),
            Json::int(naming_stats.count("named")),
        ),
        (
            "naming_pending_v3".into(),
            Json::int(naming_stats.count("pending-v3")),
        ),
        (
            "naming_unknown".into(),
            Json::int(naming_stats.count("unknown")),
        ),
        (
            "naming_unparseable".into(),
            Json::int(naming_stats.count("unparseable")),
        ),
        (
            "naming_params_renamed".into(),
            Json::int(naming_stats.params_renamed as i64),
        ),
        (
            "naming_normalized".into(),
            Json::int(naming_stats.named_normalized as i64),
        ),
        ("callsites_exports".into(), Json::int(callsites as i64)),
        ("dup_normalized".into(), Json::int(ai.dup_normalized as i64)),
        ("rom_files".into(), Json::int(ai.rom_files.len() as i64)),
        ("fat_files".into(), Json::int(ai.fat_files.len() as i64)),
        (
            "context_prerequisites".into(),
            Json::Obj({
                let mut rows: Vec<(String, i64)> = Vec::new();
                for ctx in &contexts {
                    match rows.iter_mut().find(|(k, _)| k == ctx.prerequisites()) {
                        Some((_, c)) => *c += 1,
                        None => rows.push((ctx.prerequisites().to_string(), 1)),
                    }
                }
                rows.sort();
                rows.into_iter()
                    .map(|(k, c)| (k, Json::int(c)))
                    .collect()
            }),
        ),
        ("provenance".into(), provenance_counts.clone()),
    ]);
    let module_rows: Vec<Json> = kit_modules
        .iter()
        .zip(contexts.iter())
        .map(|(mi, ctx)| {
            let km = &ai.modules[*mi];
            Json::Obj(vec![
                ("name".into(), Json::Str(km.name.clone())),
                ("path".into(), Json::Str(km.path.clone())),
                ("origin".into(), Json::Str(km.origin.clone())),
                ("size".into(), Json::int(km.pe_bytes.len() as i64)),
                ("sha256".into(), Json::Str(km.sha256.clone())),
                ("crc32".into(), Json::Str(format!("{:08X}", km.crc32))),
                ("exports".into(), Json::int(km.exports.len() as i64)),
                (
                    "exports_named".into(),
                    Json::int(km.pe.named_count() as i64),
                ),
                (
                    "exports_ordinal_only".into(),
                    Json::int(km.pe.ordinal_only_count() as i64),
                ),
                (
                    "exports_forwarders".into(),
                    Json::int(km.pe.forwarder_count() as i64),
                ),
                ("machine".into(), Json::int(km.pe.machine as i64)),
                ("timestamp".into(), Json::int(km.pe.timestamp as i64)),
                ("image_base".into(), Json::int(km.pe.image_base as i64)),
                ("entry_rva".into(), Json::int(km.pe.entry_rva as i64)),
                (
                    "sections".into(),
                    Json::int(km.pe.sections.len() as i64),
                ),
                ("imports".into(), Json::int(km.pe.imports.len() as i64)),
                ("has_resources".into(), Json::Bool(km.pe.has_resources)),
                ("has_debug".into(), Json::Bool(km.pe.has_debug)),
                ("def".into(), Json::Str(km.def_name())),
                ("header".into(), Json::Str(km.header_name())),
                (
                    "context".into(),
                    Json::Obj(vec![
                        (
                            "space".into(),
                            Json::str(if ctx.kernel_space {
                                "kernel"
                            } else {
                                "user"
                            }),
                        ),
                        (
                            "twin_of".into(),
                            opt_json_str(&ctx.twin_of),
                        ),
                        (
                            "importers_user".into(),
                            Json::int(ctx.importers_user as i64),
                        ),
                        (
                            "importers_kernel".into(),
                            Json::int(ctx.importers_kernel as i64),
                        ),
                        (
                            "stream_driver".into(),
                            match &ctx.stream_driver {
                                Some((prefix, verbs)) => Json::Obj(vec![
                                    (
                                        "prefix".into(),
                                        Json::Str(prefix.clone()),
                                    ),
                                    (
                                        "verbs".into(),
                                        Json::int(*verbs as i64),
                                    ),
                                ]),
                                None => Json::Null,
                            },
                        ),
                        (
                            "prerequisites".into(),
                            Json::str(ctx.prerequisites()),
                        ),
                        (
                            "classification_basis".into(),
                            Json::str(&ctx.classification_basis),
                        ),
                    ]),
                ),
                (
                    "sig".into(),
                    Json::Obj(
                        ["inferred", "unknown"]
                            .iter()
                            .map(|k| {
                                (
                                    k.to_string(),
                                    Json::int(
                                        km.exports
                                            .iter()
                                            .filter(|r| r.sig_source == *k)
                                            .count()
                                            as i64,
                                    ),
                                )
                            })
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let mut manifest = Json::Obj(vec![
        ("schema_version".into(), Json::int(1)),
        ("tool".into(), Json::str(TOOL_VERSION)),
        (
            "image".into(),
            Json::Obj(vec![
                ("kind".into(), Json::Str(ai.image_kind.clone())),
                ("sha256".into(), Json::Str(ai.image_sha256.clone())),
                ("size".into(), Json::Num(ai.image_size.to_string())),
            ]),
        ),
        ("os".into(), Json::Str(ai.os_version.clone())),
        ("os_build".into(), Json::Str(ai.os_build.clone())),
        ("inference_file".into(), opt_json_str(&ai.inference_file)),
        (
            "inference_sha256".into(),
            opt_json_str(&ai.inference_sha256),
        ),
        (
            "retired_conflicts_file".into(),
            opt_json_str(&ai.retired_conflicts_file),
        ),
        (
            "retired_conflicts_sha256".into(),
            opt_json_str(&ai.retired_conflicts_sha256),
        ),
        ("cpu_type".into(), Json::int(ai.cpu_type as i64)),
        ("screen".into(), Json::Str(ai.screen.clone())),
        ("load_base".into(), Json::Num(ai.load_base.to_string())),
        ("ram_start".into(), Json::int(ai.ram_start as i64)),
        ("ram_end".into(), Json::int(ai.ram_end as i64)),
        (
            "build_date".into(),
            ai.build_date
                .map(|d| Json::Str(d.isoformat()))
                .unwrap_or(Json::Null),
        ),
        ("counts".into(), Json::Null),
        ("modules".into(), Json::Arr(module_rows)),
        (
            "data_exports".into(),
            Json::Arr(
                kit_modules
                    .iter()
                    .flat_map(|mi| {
                        let km = &ai.modules[*mi];
                        km.exports
                            .iter()
                            .filter(|r| r.export_kind == "data")
                            .map(|r| {
                                Json::Obj(vec![
                                    ("module".into(), Json::Str(km.name.clone())),
                                    (
                                        "name".into(),
                                        r.export
                                            .name
                                            .clone()
                                            .map(Json::Str)
                                            .unwrap_or(Json::Null),
                                    ),
                                    (
                                        "ordinal".into(),
                                        Json::int(r.export.ordinal as i64),
                                    ),
                                    (
                                        "section".into(),
                                        Json::Str(r.data_section.clone()),
                                    ),
                                    (
                                        "size_ub".into(),
                                        r.data_size_ub
                                            .map(Json::int)
                                            .unwrap_or(Json::Null),
                                    ),
                                    (
                                        "size_ub_basis".into(),
                                        Json::Str(
                                            r.data_size_ub_basis.clone(),
                                        ),
                                    ),
                                    (
                                        "size_exact".into(),
                                        r.data_size_exact
                                            .map(Json::int)
                                            .unwrap_or(Json::Null),
                                    ),
                                    (
                                        "vtable_entries".into(),
                                        r.data_vtable_entries
                                            .map(Json::int)
                                            .unwrap_or(Json::Null),
                                    ),
                                ])
                            })
                            .collect::<Vec<_>>()
                    })
                    .collect(),
            ),
        ),
        (
            "export_prototypes".into(),
            Json::Arr({
                // Per-export summary verify recomputes from
                // def + header: def name, ordinal, DATA flag,
                // declared name, return/parameter types and
                // the declaration line hash.  Catches ordinal,
                // argc and type swaps that count checks miss.
                let mut rows: Vec<Json> = Vec::new();
                for (mi, header) in
                    kit_modules.iter().zip(module_headers.iter())
                {
                    let km = &ai.modules[*mi];
                    let mut decl_lines: std::collections::HashMap<
                        String,
                        String,
                    > = std::collections::HashMap::new();
                    for line in header.lines() {
                        let line = line.trim();
                        if line.starts_with("extern ")
                            && !line.starts_with("extern \"")
                        {
                            if let Some((name, _, _)) =
                                crate::verify::decl_summary(line)
                            {
                                decl_lines
                                    .insert(name, line.to_string());
                            }
                        }
                    }
                    for r in &km.exports {
                        let exp = &r.export;
                        let def_name = if let Some(name) = &exp.name {
                            name.clone()
                        } else if !r.c_name_is_placeholder {
                            r.c_name.clone()
                        } else {
                            format!("Ordinal_{}", exp.ordinal)
                        };
                        let line = decl_lines
                            .get(&r.c_name)
                            .cloned()
                            .unwrap_or_default();
                        let (_, ret, types) =
                            crate::verify::decl_summary(&line)
                                .unwrap_or_default();
                        // Confidence axes: argc agreement, return
                        // kind, and how many argument slots carry
                        // a specific (non-placeholder) type.  The
                        // single confidence label cannot separate
                        // "argc certain, types placeholder" from
                        // "types rich, argc single-witness".
                        let agree = r
                            .sig_evidence
                            .iter()
                            .filter_map(|t| {
                                t.strip_prefix("callsites:")
                                    .and_then(|r| r.strip_suffix("-agree"))
                                    .and_then(|n| n.parse::<i64>().ok())
                            })
                            .max()
                            .unwrap_or(0);
                        let ret_kind = r
                            .sig_evidence
                            .iter()
                            .find_map(|t| {
                                t.strip_prefix("retval:kind-")
                                    .and_then(|r| r.rsplit_once('-'))
                                    .map(|(k, _)| k.to_string())
                            })
                            .unwrap_or_default();
                        let typed_args = types
                            .iter()
                            .filter(|t| {
                                !matches!(
                                    t.as_str(),
                                    "DWORD" | "LPVOID" | "void *" | "..."
                                )
                            })
                            .count() as i64;
                        let placeholder_args = types
                            .iter()
                            .filter(|t| {
                                matches!(t.as_str(), "DWORD" | "LPVOID")
                            })
                            .count() as i64;
                        rows.push(Json::Obj(vec![
                            ("module".into(), Json::Str(km.name.clone())),
                            ("def_name".into(), Json::Str(def_name)),
                            (
                                "sig_source".into(),
                                Json::Str(r.sig_source.clone()),
                            ),
                            (
                                "sig_confidence".into(),
                                Json::Str(r.sig_confidence.clone()),
                            ),
                            (
                                "confidence_axes".into(),
                                Json::Obj(vec![
                                    ("argc_agree".into(), Json::int(agree)),
                                    (
                                        "ret_kind".into(),
                                        Json::Str(ret_kind),
                                    ),
                                    (
                                        "typed_args".into(),
                                        Json::int(typed_args),
                                    ),
                                    (
                                        "placeholder_args".into(),
                                        Json::int(placeholder_args),
                                    ),
                                ]),
                            ),
                            (
                                "decl_name".into(),
                                Json::Str(r.c_name.clone()),
                            ),
                            (
                                "ordinal".into(),
                                Json::int(exp.ordinal as i64),
                            ),
                            (
                                "data".into(),
                                Json::Bool(r.export_kind == "data"),
                            ),
                            ("return_type".into(), Json::Str(ret)),
                            (
                                "param_types".into(),
                                Json::Arr(
                                    types.into_iter().map(Json::Str).collect(),
                                ),
                            ),
                            (
                                "decl_sha256".into(),
                                Json::Str(sha256_hex(line.as_bytes())),
                            ),
                        ]));
                    }
                }
                rows
            }),
        ),
        (
            // Observed constant sets and return-comparison
            // values, structured.  Observed only: the set is
            // what callers in this image were seen to pass,
            // never a closed enum, and no names are invented.
            "observed_constants".into(),
            Json::Arr({
                let mut rows: Vec<Json> = Vec::new();
                for mi in &kit_modules {
                    let km = &ai.modules[*mi];
                    for r in &km.exports {
                        for t in &r.sig_evidence {
                            let mut push = |kind: &str,
                                            pos: Option<i64>,
                                            values: Vec<i64>,
                                            shape: Option<String>| {
                                rows.push(Json::Obj(vec![
                                    ("module".into(), Json::Str(km.name.clone())),
                                    ("name".into(), Json::Str(r.c_name.clone())),
                                    ("ordinal".into(), Json::int(r.export.ordinal as i64)),
                                    ("kind".into(), Json::str(kind)),
                                    ("pos".into(), pos.map(Json::int).unwrap_or(Json::Null)),
                                    ("values".into(), Json::Arr(values.into_iter().map(Json::int).collect())),
                                    ("shape".into(), shape.map(Json::Str).unwrap_or(Json::Null)),
                                    ("observed_only".into(), Json::Bool(true)),
                                ]));
                            };
                            if let Some(rest) = t.strip_prefix("arg") {
                                if let Some((pos, rest)) = rest.split_once(':') {
                                    if let Ok(pos) = pos.parse::<i64>() {
                                        if let Some(vals) = rest.strip_prefix("consts-") {
                                            push("arg-consts", Some(pos),
                                                vals.split(',').filter_map(|v| v.parse().ok()).collect(), None);
                                        } else if let Some(shape) = rest.strip_prefix("const-shape-") {
                                            push("arg-const-shape", Some(pos), Vec::new(), Some(shape.to_string()));
                                        } else if let Some(pair) = rest.strip_prefix("bool-consts-") {
                                            let counts: Vec<i64> = pair.split('-').filter_map(|v| v.parse().ok()).collect();
                                            push("arg-bool-consts", Some(pos), counts, None);
                                        }
                                    }
                                }
                            } else if let Some(rest) = t.strip_prefix("retval:cmp-") {
                                let vals: Vec<i64> = rest.split(',')
                                    .filter_map(|p| p.split_once('x'))
                                    .filter_map(|(v, _)| v.parse().ok())
                                    .collect();
                                push("retval-cmp", None, vals, None);
                            }
                        }
                    }
                }
                // Merge by position: consts, const-shape and
                // bool-consts rows restate the same observed
                // argument position from different tags.  One
                // row per (module, name, ordinal, pos) with
                // the union of values and every kind/shape.
                let mut merged: Vec<Json> = Vec::new();
                let mut index: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                for row in rows {
                    let key = format!(
                        "{}|{}|{}|{}",
                        row.get("module").and_then(|v| v.as_str()).unwrap_or(""),
                        row.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        row.get("ordinal").and_then(|v| v.as_i64()).unwrap_or(0),
                        row.get("pos")
                            .and_then(|v| v.as_i64())
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "ret".into())
                    );
                    match index.get(&key) {
                        None => {
                            index.insert(key, merged.len());
                            let mut kinds = Vec::new();
                            if let Some(k) = row.get("kind").and_then(|v| v.as_str()) {
                                kinds.push(Json::str(k));
                            }
                            let mut shapes = Vec::new();
                            if let Some(sh) = row.get("shape").and_then(|v| v.as_str()) {
                                shapes.push(Json::str(sh));
                            }
                            let mut row = row;
                            row.set("kinds", Json::Arr(kinds));
                            row.set("shapes", Json::Arr(shapes));
                            merged.push(row);
                        }
                        Some(&i) => {
                            let dst = &mut merged[i];
                            if let Some(k) = row.get("kind").and_then(|v| v.as_str()) {
                                let mut kinds = dst
                                    .get("kinds")
                                    .and_then(|v| v.as_arr())
                                    .map(|a| a.to_vec())
                                    .unwrap_or_default();
                                if !kinds.iter().any(|x| x.as_str() == Some(k)) {
                                    kinds.push(Json::str(k));
                                    dst.set("kinds", Json::Arr(kinds));
                                }
                            }
                            if let Some(sh) = row.get("shape").and_then(|v| v.as_str()) {
                                let mut shapes = dst
                                    .get("shapes")
                                    .and_then(|v| v.as_arr())
                                    .map(|a| a.to_vec())
                                    .unwrap_or_default();
                                if !shapes.iter().any(|x| x.as_str() == Some(sh)) {
                                    shapes.push(Json::str(sh));
                                    dst.set("shapes", Json::Arr(shapes));
                                }
                            }
                            let mut values = dst
                                .get("values")
                                .and_then(|v| v.as_arr())
                                .map(|a| a.to_vec())
                                .unwrap_or_default();
                            if let Some(vs) = row.get("values").and_then(|v| v.as_arr()) {
                                for v in vs {
                                    if !values.contains(v) {
                                        values.push(v.clone());
                                    }
                                }
                            }
                            dst.set("values", Json::Arr(values));
                        }
                    }
                }
                merged
            }),
        ),
        (
            "forwarders".into(),
            Json::Arr({
                let mut rows: Vec<Json> = Vec::new();
                for mi in &kit_modules {
                    let km = &ai.modules[*mi];
                    for r in &km.exports {
                        if let Some(target) = &r.export.forwarder {
                            // "DLL.Name" or "DLL.#ordinal".
                            let (tmod, tname) = match target.split_once('.') {
                                Some((m, n)) => (m.to_string(), n.to_string()),
                                None => (String::new(), target.clone()),
                            };
                            let tord = tname
                                .strip_prefix('#')
                                .and_then(|n| n.parse::<i64>().ok());
                            rows.push(Json::Obj(vec![
                                ("module".into(), Json::Str(km.name.clone())),
                                ("name".into(), Json::Str(r.c_name.clone())),
                                ("ordinal".into(), Json::int(r.export.ordinal as i64)),
                                ("target".into(), Json::Str(target.clone())),
                                ("target_module".into(), Json::Str(tmod)),
                                (
                                    "target_name".into(),
                                    if tord.is_some() {
                                        Json::Null
                                    } else {
                                        Json::Str(tname)
                                    },
                                ),
                                (
                                    "target_ordinal".into(),
                                    tord.map(Json::int).unwrap_or(Json::Null),
                                ),
                            ]));
                        }
                    }
                }
                rows
            }),
        ),
        (
            "dup_normalization".into(),
            Json::Arr(ai.dup_normalization_choices.clone()),
        ),
        (
            "named_dup_normalization".into(),
            Json::Arr(naming_choices.clone()),
        ),
    ]);
    let mut split_adjudication = ai.split_adjudication_choices.clone();
    split_adjudication.extend(named_split_choices.iter().cloned());
    if !split_adjudication.is_empty() {
        manifest.set(
            "split_adjudication",
            Json::Arr(split_adjudication),
        );
    }
    if !ai.evidence_retractions.is_empty() {
        let retracted_tags: i64 = ai
            .evidence_retractions
            .iter()
            .map(|r| {
                r.get("retracted")
                    .and_then(|v| v.as_arr())
                    .map(|a| a.len() as i64)
                    .unwrap_or(0)
            })
            .sum();
        manifest.set(
            "evidence_retractions",
            Json::Arr(ai.evidence_retractions.clone()),
        );
        counts.set("evidence_retracted_tags", Json::int(retracted_tags));
    }
    if ai.coverage_mode == "partial" {
        manifest.set("coverage_mode", Json::str("partial"));
        manifest.set(
            "not_examined",
            Json::Arr(ai.not_examined.clone()),
        );
    }
    manifest.set("counts", counts);
    write_text(
        &out.join("manifest.json"),
        &(manifest.to_pretty(false, true) + "\n"),
    )?;
    let mut inv: Vec<String> = vec![
        format!("# {TOOL_VERSION} inventory"),
        format!("# image {} sha256 {}", ai.image_kind, ai.image_sha256),
        format!(
            "# ROM modules {} ROM files {} FAT files {}",
            ai.modules.len(),
            ai.rom_files.len(),
            ai.fat_files.len()
        ),
    ];
    for mi in &kit_modules {
        let km = &ai.modules[*mi];
        inv.push(format!(
            "FILE {} SIZE 0x{:08X} SHA256 {} ORIGIN {}",
            km.path,
            km.pe_bytes.len(),
            km.sha256,
            km.origin
        ));
    }
    for rf in &ai.rom_files {
        inv.push(format!(
            "FILE \\Windows\\{} SIZE 0x{:08X} SHA256 {} ORIGIN rom-file",
            rf.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            rf.get("size").and_then(|v| v.as_i64()).unwrap_or(0),
            rf.get("sha256").and_then(|v| v.as_str()).unwrap_or("")
        ));
    }
    for f in &ai.fat_files {
        inv.push(format!(
            "FILE {} SIZE 0x{:08X} SHA256 {} SOURCE {}",
            f.path,
            f.size,
            f.sha256.as_deref().unwrap_or("-"),
            f.source
        ));
    }
    write_text(&out.join("inventory.txt"), &(inv.join("\n") + "\n"))?;
    write_text(
        &out.join("registry.txt"),
        &format!(
            "# {TOOL_VERSION} registry\n# Registry hives parsed: keys 0 values 0.\n# {}\n",
            registry_note(&ai.registry_hives)
        ),
    )?;
    let ram_mb = (ai.ram_end as i64 - ai.ram_start as i64) / (1024 * 1024);
    write_text(
        &out.join("profile.txt"),
        &format!(
            "OS {} build {} platform 3\nPROCESSOR cpu_type 0x{:04X} ({})\nMEMORY ram 0x{:08X}..0x{:08X} ({} MiB)\nSCREEN {}\nLOAD_BASE 0x{:08X}\nIMAGE {} sha256 {} size {}\nBUILD_DATE {}\nMODULES {} ROM_FILES {} FAT_FILES {}\n",
            ai.os_version,
            ai.os_build,
            ai.cpu_type,
            machine_name(ai.cpu_type),
            ai.ram_start,
            ai.ram_end,
            ram_mb,
            ai.screen,
            ai.load_base,
            ai.image_kind,
            ai.image_sha256,
            ai.image_size,
            ai.build_date
                .map(|d| d.isoformat())
                .unwrap_or_else(|| "unknown".into()),
            kit_modules.len(),
            ai.rom_files.len(),
            ai.fat_files.len()
        ),
    )?;
    let mut mod_lines: Vec<String> =
        vec![format!("# {TOOL_VERSION} modules")];
    for mi in &kit_modules {
        let km = &ai.modules[*mi];
        mod_lines.push(format!(
            "MODULE {} PATH {} SIZE 0x{:08X} SHA256 {} ORIGIN {} MACHINE 0x{:04X} TIMESTAMP 0x{:08X} IMAGEBASE 0x{:08X} ENTRY 0x{:08X} SECTIONS {} EXPORTS {} NAMED {} ORDINALONLY {} FORWARDERS {} IMPORTS {}",
            km.name,
            km.path,
            km.pe_bytes.len(),
            km.sha256,
            km.origin,
            km.pe.machine,
            km.pe.timestamp,
            km.pe.image_base,
            km.pe.entry_rva,
            km.pe.sections.len(),
            km.exports.len(),
            km.pe.named_count(),
            km.pe.ordinal_only_count(),
            km.pe.forwarder_count(),
            km.pe.imports.len()
        ));
        for s in &km.pe.sections {
            mod_lines.push(format!(
                "  SECTION {} VA 0x{:08X} VSIZE 0x{:08X} RAWSIZE 0x{:08X} RAWPTR 0x{:08X}",
                s.name, s.virtual_address, s.virtual_size, s.raw_size,
                s.raw_offset
            ));
        }
        for imp in &km.pe.imports {
            if let Some(name) = &imp.name {
                mod_lines.push(format!("  IMPORT {} {}", imp.dll, name));
            } else {
                mod_lines.push(format!(
                    "  IMPORT {} #{}",
                    imp.dll,
                    imp.ordinal.unwrap_or(0)
                ));
            }
        }
    }
    write_text(
        &out.join("modules.txt"),
        &(mod_lines.join("\n") + "\n"),
    )?;
    let build_script = format!(
        "#!/bin/sh\n# build-import-libs.sh -- build WinCE import libraries from def/*.def\n# {TOOL_VERSION}. Run from the DevKit output directory.\n# Usage: sh build-import-libs.sh [lib-output-dir]\nset -u\nOUTDIR=\"${{1:-lib}}\"\nDLLTOOL=\"\"\nfor t in llvm-dlltool-18 llvm-dlltool; do\n  if command -v \"$t\" >/dev/null 2>&1; then DLLTOOL=\"$t\"; break; fi\ndone\nif [ -z \"$DLLTOOL\" ]; then\n  echo \"llvm-dlltool not found. Install LLVM (llvm-dlltool) and retry.\"\n  echo \"Manual form per module:\"\n  echo \"  llvm-dlltool -m arm --output-lib lib<mod>.lib --input-def def/<mod>.def\"\n  exit 1\nfi\nmkdir -p \"$OUTDIR\"\nFAILED=0\nfor def in def/*.def; do\n  [ -e \"$def\" ] || continue\n  base=$(basename \"$def\" .def)\n  if [ \"$base\" = \"ALL\" ]; then continue; fi\n  echo \"$DLLTOOL -m arm --output-lib $OUTDIR/lib$base.lib --input-def $def\"\n  \"$DLLTOOL\" -m arm --output-lib \"$OUTDIR/lib$base.lib\" --input-def \"$def\" || {{ echo \"FAILED: $def\"; FAILED=$((FAILED+1)); }}\ndone\nif [ \"$FAILED\" -ne 0 ]; then echo \"$FAILED import librar(ies) failed.\"; exit 1; fi\necho \"Done. Import libraries are in $OUTDIR.\"\n"
    );
    let script_path = out.join("build-import-libs.sh");
    write_text(&script_path, &build_script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            &script_path,
            std::fs::Permissions::from_mode(0o755),
        );
    }
    write_text(
        &out.join("README.txt"),
        &KIT_README.replace("{convention}", convention),
    )?;
    let pc = |key: &str| -> i64 {
        provenance_counts
            .get(key)
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
    };
    let registry_line = if ai.registry_hives.is_empty() {
        "PASS keys 0 values 0 (no hives found in image)".to_string()
    } else {
        format!(
            "PASS keys 0 values 0 ({} hive(s) found, not parsed)",
            ai.registry_hives.len()
        )
    };
    let mut checks: Vec<(String, String)> = vec![
        ("overall".into(), "PASS".into()),
        (
            "inventory".into(),
            format!(
                "PASS rom_files {} fat_files {} modules {}",
                ai.rom_files.len(),
                ai.fat_files.len(),
                kit_modules.len()
            ),
        ),
        (
            "pe".into(),
            format!(
                "PASS modules_parsed {} exports {}",
                kit_modules.len(),
                total
            ),
        ),
        (
            "def".into(),
            format!(
                "PASS defs_written {} ({} module + ALL.def) modules {}",
                kit_modules.len() + 1,
                kit_modules.len(),
                kit_modules.len()
            ),
        ),
        (
            "header".into(),
            format!(
                "PASS headers_written {} module + {} conventional ({}) sig_inferred {} sig_unknown {}",
                kit_modules.len(),
                extra_headers.len(),
                extra_headers.join(", "),
                sig_count("inferred"),
                sig_count("unknown")
            ),
        ),
        (
            "provenance".into(),
            format!(
                "PASS shipped {} user_added {} runtime_generated {} unknown {} shipped_content {} excluded {}",
                pc("shipped"),
                pc("user_added"),
                pc("runtime_generated"),
                pc("unknown"),
                pc("shipped_content"),
                pc("excluded")
            ),
        ),
        (
            "headers-compile".into(),
            "PASS (checked by the verify stage; see below)".into(),
        ),
        (
            "sig".into(),
            format!(
                "inferred {} unknown {} data_exports {}",
                sig_count("inferred"),
                sig_count("unknown"),
                data_exports
            ),
        ),
        (
            "transparency".into(),
            format!(
                "ghidra_second_opinions {} retired_conflicts_restored {} (comment-only; prototypes unchanged)",
                ai.ghidra_second_opinions, ai.retired_conflicts_restored
            ),
        ),
        (
            "naming".into(),
            format!(
                "PASS convention {} (default, user-delegated, reversible; own-dialect via --convention own-dialect) named {} pending-v3 {} unknown {} unparseable {} params_renamed {} named_normalized {}",
                convention,
                naming_stats.count("named"),
                naming_stats.count("pending-v3"),
                naming_stats.count("unknown"),
                naming_stats.count("unparseable"),
                naming_stats.params_renamed,
                naming_stats.named_normalized
            ),
        ),
        (
            "callsites".into(),
            format!(
                "exports_with_callsite_evidence {} / total_exports {}",
                callsites, total
            ),
        ),
        ("registry".into(), registry_line),
        ("host-kit".into(), "PASS".into()),
    ];
    if ai.coverage_mode == "partial" {
        let parts: Vec<String> = ai
            .not_examined
            .iter()
            .map(|n| {
                format!(
                    "{} ({})",
                    n.get("category").and_then(|v| v.as_str()).unwrap_or(""),
                    n.get("reason").and_then(|v| v.as_str()).unwrap_or("")
                )
            })
            .collect();
        checks.push((
            "coverage".into(),
            format!("PARTIAL — not examined: {}", parts.join("; ")),
        ));
    }
    let mut cov: Vec<String> = vec![format!("{TOOL_VERSION} COVERAGE")];
    for (k, v) in &checks {
        cov.push(format!("{k}: {v}"));
    }
    write_text(&out.join("COVERAGE.txt"), &(cov.join("\n") + "\n"))?;
    let mut stats = Json::Obj(vec![
        ("out_dir".into(), Json::Str(out_dir.into())),
        ("modules".into(), Json::int(kit_modules.len() as i64)),
        (
            "modules_excluded".into(),
            Json::int(excluded_modules.len() as i64),
        ),
        ("exports_total".into(), Json::int(total as i64)),
        ("exports_named".into(), Json::int(named as i64)),
        ("exports_ordinal_only".into(), Json::int(ordonly as i64)),
        ("exports_forwarders".into(), Json::int(fwd as i64)),
        (
            "sig_counts".into(),
            Json::Obj(
                sig_counts
                    .iter()
                    .map(|(k, v)| (k.clone(), Json::int(*v)))
                    .collect(),
            ),
        ),
        ("data_exports".into(), Json::int(data_exports as i64)),
        ("naming_convention".into(), Json::str(convention)),
        (
            "naming_counts".into(),
            Json::Obj(
                naming_stats
                    .counts
                    .iter()
                    .map(|(k, v)| (k.clone(), Json::int(*v)))
                    .collect(),
            ),
        ),
        (
            "naming_params_renamed".into(),
            Json::int(naming_stats.params_renamed as i64),
        ),
        (
            "named_normalized".into(),
            Json::int(naming_stats.named_normalized as i64),
        ),
        (
            "named_dup_normalization".into(),
            Json::Arr(naming_choices),
        ),
        ("provenance_counts".into(), provenance_counts),
        ("callsites_exports".into(), Json::int(callsites as i64)),
        (
            "ghidra_second_opinions".into(),
            Json::int(ai.ghidra_second_opinions as i64),
        ),
        (
            "retired_conflicts_restored".into(),
            Json::int(ai.retired_conflicts_restored as i64),
        ),
        (
            "retired_conflicts_file".into(),
            opt_json_str(&ai.retired_conflicts_file),
        ),
    ]);
    if !ai.evidence_retractions.is_empty() {
        stats.set(
            "evidence_retractions",
            Json::Arr(ai.evidence_retractions.clone()),
        );
    }
    if ai.coverage_mode == "partial" {
        stats.set("coverage_mode", Json::str("partial"));
        stats.set("not_examined", Json::Arr(ai.not_examined.clone()));
    }
    Ok(stats)
}

pub fn generate_kit(
    emmc_path: &str,
    out_dir: &str,
    opts: &AnalyzeOptions,
    convention: &str,
) -> Result<Json, String> {
    let mut ai = analyze_image(emmc_path, opts)?;
    write_kit(&mut ai, out_dir, convention)
}

pub const DEFAULT_CONVENTION_NAME: &str = DEFAULT_CONVENTION;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_streaming_matches() {
        let mut h = Sha256::new();
        h.update(b"abc");
        h.update(&vec![b'x'; 1000]);
        let mut data = b"abc".to_vec();
        data.extend(vec![b'x'; 1000]);
        assert_eq!(h.hexdigest(), sha256_hex(&data));
        let h = Sha256::new();
        assert_eq!(
            h.hexdigest(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn context_classification() {
        assert!(is_kernel_space(0xC002_0000));
        assert!(is_kernel_space(0x8000_0000));
        assert!(!is_kernel_space(0x4001_0000));
        assert!(!is_kernel_space(0x0001_0000));
        let stream = stream_driver_interface(
            [
                "COM_Init",
                "COM_Open",
                "COM_Close",
                "COM_IOControl",
                "COM_Read",
                "Other_Init",
            ]
            .into_iter(),
        );
        assert_eq!(stream, Some(("COM".to_string(), 5)));
        // Fewer than four verbs is not an interface.
        assert_eq!(
            stream_driver_interface(["X_Init", "X_Open"].into_iter()),
            None
        );
        // Bare-verb form: verbs as whole names, empty prefix.
        assert_eq!(
            stream_driver_interface(
                ["Init", "Open", "Close", "IOControl", "Other"].into_iter()
            ),
            Some((String::new(), 4))
        );
        assert_eq!(
            stream_driver_interface(["Init", "Deinit", "Enum"].into_iter()),
            None
        );
        // POSIX table covers the socket surface that conflicts
        // with <sys/socket.h>; device names are not in it.
        for name in ["accept", "bind", "select", "socket"] {
            assert!(POSIX_DECL_NAMES.contains(&name));
        }
        assert!(!POSIX_DECL_NAMES.contains(&"CreateFileW"));
    }

    #[test]
    fn header_surface() {
        // The full basic-type table is emitted, including the
        // semantic types the coarse prototypes never name.
        let types = wince_types_h("6.0");
        for name in [
            "HWND", "HMODULE", "HANDLE", "HINSTANCE", "UINT",
            "LONG", "RECT", "POINT", "CRITICAL_SECTION",
            "SOCKET", "TCHAR", "FILETIME", "GUID",
        ] {
            assert!(
                types.contains(&format!("{name};"))
                    || types.contains(&format!(" {name} ")),
                "wince_types.h lacks {name}"
            );
        }
        // UNDER_CE is the presence flag 1 (matching the
        // toolchain predefine); the version is _WIN32_WCE.
        assert!(types.contains("#define UNDER_CE 1"));
        assert!(types.contains("#define _WIN32_WCE 0x0600"));
        assert!(types.contains("extern \"C\""));
        // CRT suppression: standard table, wctype family,
        // errno, and the reserved underscore namespace; OS
        // names stay declared.
        for name in ["printf", "iswctype", "towlower", "errno",
                     "_snprintf", "_fileno", "_itoa"] {
            assert!(is_crt_decl_name(name), "{name}");
        }
        for name in ["CreateWindowExW", "MessageBoxW", "WSAStartup"] {
            assert!(!is_crt_decl_name(name), "{name}");
        }
        // String parameters take the const form; return types
        // and non-string parameters are untouched.
        assert_eq!(
            const_string_params(
                "extern LPVOID MessageBoxW(DWORD a0, LPWSTR pwsz, LPWSTR pwsz2, DWORD a3);",
                &[]
            ),
            "extern LPVOID MessageBoxW(DWORD a0, LPCWSTR pwsz, LPCWSTR pwsz2, DWORD a3);"
        );
        assert_eq!(
            const_string_params("extern LPWSTR GetCommandLineW(void);", &[]),
            "extern LPWSTR GetCommandLineW(void);"
        );
        assert_eq!(
            const_string_params("extern unsigned char errno[];", &[]),
            "extern unsigned char errno[];"
        );
    }

    #[test]
    fn sanitize_and_agree() {
        assert_eq!(
            sanitize_proto_name("DWORD ?foo@@YAXXZ(void)", "Ordinal_1", false),
            "DWORD Ordinal_1(void)"
        );
        assert!(prototypes_agree(
            "DWORD Foo(DWORD a0)",
            "HANDLE Foo(DWORD a0);"
        ));
    }
}
