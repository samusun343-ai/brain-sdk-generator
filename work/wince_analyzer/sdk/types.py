"""wince_types.h content (DESIGN.md §5: sdk/types.py).

Base WinCE types for the generated kit headers.  Written from public
Win32 / Windows CE API knowledge (the public type surface: base
scalar types, handles, structs with their public layouts, and opaque
forward declarations for COM / shell structs).  It contains NO
device-derived data.  Self-contained: no libc headers are used, and
it compiles standalone with clang --target=armv5te-none-eabi
-ffreestanding -fshort-wchar -fsyntax-only.

The generated per-module headers include this file, so every type
used by any prototype in the kit — inferred prototypes that use
only these base types — is defined here.  (Inferred prototypes that
need a type outside this file must extend it; the verifier's
header-compile check enforces coverage.)
"""

from __future__ import annotations

__all__ = ["WINCE_TYPES_H", "GUARD"]

GUARD = "WINCE_TYPES_H"

WINCE_TYPES_H = r"""/* wince_types.h -- base WinCE types (DevKitGen 1.0).
   Standard Win32/CE base types from public Win32 knowledge.
   Self-contained: no libc headers are used. Structs the
   generated headers actually use are defined with their real
   layouts; exotic structs are opaque forward declarations
   (enough to compile against; fill in fields as needed). */
#ifndef DEVKIT_WINCE_TYPES_H
#define DEVKIT_WINCE_TYPES_H

typedef void VOID;
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef int BOOL;
typedef int LONG;
typedef short SHORT;
typedef unsigned short USHORT;
typedef unsigned char UCHAR;
typedef char CHAR;
typedef int INT;
typedef float FLOAT;
typedef double DOUBLE;
typedef unsigned int UINT;
typedef unsigned int ULONG;
typedef unsigned short WCHAR;
typedef WCHAR *LPWSTR;
typedef const WCHAR *LPCWSTR;
typedef WCHAR *LPWCHAR;
typedef const WCHAR *LPCWCHAR;
typedef char *LPSTR;
typedef const char *LPCSTR;
typedef char *LPCHAR;
typedef void *HANDLE;
typedef HANDLE *LPHANDLE;
typedef void *HINSTANCE;
typedef HINSTANCE HMODULE;
typedef void *HWND;
typedef void *HDC;
typedef void *HKEY;
typedef HKEY *PHKEY;
typedef void *HBITMAP;
typedef void *HBRUSH;
typedef void *HFONT;
typedef void *HPEN;
typedef void *HCURSOR;
typedef void *HICON;
typedef void *HMENU;
typedef void *HGDIOBJ;
typedef HANDLE HGLOBAL;
typedef HANDLE HLOCAL;
typedef void *HRGN;
typedef void *HIMAGELIST;
typedef void *HINTERNET;
typedef void *HPROPSHEETPAGE;
typedef void *LPVOID;
typedef void *PVOID;
typedef const void *LPCVOID;
typedef unsigned int WPARAM;
typedef unsigned int LPARAM;
typedef int LRESULT;
typedef unsigned int DWORD_PTR;
typedef unsigned int SIZE_T;
typedef unsigned int UINT_PTR;
typedef int INT_PTR;
typedef int LONG_PTR;
typedef unsigned int ULONG_PTR;
typedef LONG HRESULT;
typedef DWORD COLORREF;
typedef WORD ATOM;
typedef DWORD REGSAM;
typedef UINT SOCKET;
typedef HANDLE WSAEVENT;
typedef void *FARPROC;
typedef WORD INTERNET_PORT;
typedef int INTERNET_SCHEME;
typedef unsigned short u_short;
typedef unsigned long u_long;
typedef unsigned char u_char;
typedef unsigned int u_int;
typedef __builtin_va_list va_list;
typedef DWORD GROUP;
typedef struct sockaddr { unsigned short sa_family; char sa_data[14]; } SOCKADDR;
typedef struct in_addr { unsigned long s_addr; } IN_ADDR;
typedef struct sockaddr_in { short sin_family; unsigned short sin_port;
  struct in_addr sin_addr; char sin_zero[8]; } SOCKADDR_IN;
typedef struct timeval { long tv_sec; long tv_usec; } TIMEVAL;
typedef struct addrinfo { int ai_flags; int ai_family; int ai_socktype;
  int ai_protocol; unsigned int ai_addrlen; char *ai_canonname;
  struct sockaddr *ai_addr; struct addrinfo *ai_next; } ADDRINFO;
typedef struct hostent { char *h_name; char **h_aliases; short h_addrtype;
  short h_length; char **h_addr_list; } HOSTENT;
typedef struct protoent { char *p_name; char **p_aliases;
  short p_proto; } PROTOENT;
typedef struct servent { char *s_name; char **s_aliases; short s_port;
  char *s_proto; } SERVENT;
typedef struct { unsigned int fd_count; SOCKET fd_array[64]; } fd_set;
typedef BYTE *LPBYTE;
typedef BYTE *PBYTE;
typedef WORD *LPWORD;
typedef WORD *PWORD;
typedef DWORD *LPDWORD;
typedef DWORD *PDWORD;
typedef BOOL *LPBOOL;
typedef BOOL *PBOOL;
typedef LONG *LPLONG;
typedef LONG *PLONG;
typedef INT *LPINT;
typedef INT *PINT;
typedef UINT *LPUINT;
typedef UINT *PUINT;
typedef ULONG *LPULONG;
typedef ULONG *PULONG;

typedef LRESULT (*WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef INT_PTR (*DLGPROC)(HWND, UINT, WPARAM, LPARAM);
typedef void (*TIMERPROC)(HWND, UINT, UINT_PTR, DWORD);
typedef DWORD (*LPTHREAD_START_ROUTINE)(LPVOID);
typedef int (*MRUENUMPROC)(LPVOID, LPVOID);
typedef void (*INTERNET_STATUS_CALLBACK)(HINTERNET, DWORD_PTR, DWORD, LPVOID, DWORD);
typedef void (*LPWSAOVERLAPPED_COMPLETION_ROUTINE)(DWORD, DWORD, LPVOID, DWORD);

typedef struct { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID;
typedef GUID CLSID;
typedef GUID IID;
typedef const CLSID *REFCLSID;
typedef const IID *REFIID;
typedef const GUID *REFGUID;
typedef CLSID *LPCLSID;
typedef IID *LPIID;
typedef WCHAR *LPOLESTR;
typedef const WCHAR *LPCOLESTR;
typedef WCHAR **SNB;
typedef int DEVICE_POWER_STATE;
typedef DEVICE_POWER_STATE *PDEVICE_POWER_STATE;

typedef struct IUnknown IUnknown;
typedef IUnknown *LPUNKNOWN;
typedef struct IStorage IStorage;
typedef IStorage *LPSTORAGE;
typedef struct IStream IStream;
typedef IStream *LPSTREAM;
typedef struct IMalloc IMalloc;
typedef IMalloc *LPMALLOC;
typedef struct IPersistStorage IPersistStorage;
typedef IPersistStorage *LPPERSISTSTORAGE;
typedef struct IOleClientSite IOleClientSite;
typedef struct IShellView IShellView;
typedef struct IShellFolder IShellFolder;
typedef IShellFolder *LPSHELLFOLDER;
typedef struct IMessageFilter IMessageFilter;
typedef IMessageFilter *LPMESSAGEFILTER;
typedef struct IShellFolderViewCB IShellFolderViewCB;
typedef struct COAUTHINFO COAUTHINFO;
typedef struct ITEMIDLIST ITEMIDLIST;
typedef ITEMIDLIST *LPITEMIDLIST;
typedef const ITEMIDLIST *LPCITEMIDLIST;
typedef struct FORMATETC FORMATETC;
typedef FORMATETC *LPFORMATETC;
typedef struct BROWSEINFOW BROWSEINFOW;
typedef BROWSEINFOW *LPBROWSEINFOW;
typedef struct MRUINFO MRUINFO;
typedef MRUINFO *LPMRUINFO;
typedef struct PROPSHEETHEADERW PROPSHEETHEADERW;
typedef const PROPSHEETHEADERW *LPCPROPSHEETHEADERW;
typedef struct PROPSHEETPAGEW PROPSHEETPAGEW;
typedef const PROPSHEETPAGEW *LPCPROPSHEETPAGEW;
typedef struct SHINPUTDIALOG SHINPUTDIALOG;
typedef SHINPUTDIALOG *LPSHINPUTDIALOG;
typedef struct SHINITDLGINFO SHINITDLGINFO;
typedef SHINITDLGINFO *PSHINITDLGINFO;
typedef enum { SIP_UP = 0, SIP_DOWN = 1, SIP_FORCEDOWN = 2,
  SIP_UNCHANGED = 3, SIP_INPUTDIALOG = 4 } SIPSTATE;

typedef struct { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME;
typedef FILETIME *LPFILETIME;
typedef FILETIME *PFILETIME;
typedef struct { WORD wYear; WORD wMonth; WORD wDayOfWeek; WORD wDay;
  WORD wHour; WORD wMinute; WORD wSecond; WORD wMilliseconds; } SYSTEMTIME;
typedef SYSTEMTIME *LPSYSTEMTIME;
typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime;
  FILETIME ftLastAccessTime; FILETIME ftLastWriteTime;
  DWORD nFileSizeHigh; DWORD nFileSizeLow; DWORD dwReserved0;
  WCHAR cFileName[260];
  WCHAR cAlternateFileName[14]; } WIN32_FIND_DATAW;
typedef WIN32_FIND_DATAW *LPWIN32_FIND_DATAW;
typedef struct { DWORD dwOSVersionInfoSize; DWORD dwMajorVersion;
  DWORD dwMinorVersion; DWORD dwBuildNumber; DWORD dwPlatformId;
  WCHAR szCSDVersion[128]; } OSVERSIONINFOW;
typedef OSVERSIONINFOW *LPOSVERSIONINFOW;
typedef struct { DWORD dwOSVersionInfoSize; DWORD dwMajorVersion;
  DWORD dwMinorVersion; DWORD dwBuildNumber; DWORD dwPlatformId;
  char szCSDVersion[128]; } OSVERSIONINFOA;
typedef OSVERSIONINFOA *LPOSVERSIONINFOA;
typedef struct { WORD wProcessorArchitecture; WORD wReserved;
  DWORD dwPageSize; LPVOID lpMinimumApplicationAddress;
  LPVOID lpMaximumApplicationAddress; DWORD dwActiveProcessorMask;
  DWORD dwNumberOfProcessors; DWORD dwProcessorType;
  DWORD dwAllocationGranularity; WORD wProcessorLevel;
  WORD wProcessorRevision; } SYSTEM_INFO;
typedef SYSTEM_INFO *LPSYSTEM_INFO;
typedef struct { DWORD dwLength; DWORD dwMemoryLoad; DWORD dwTotalPhys;
  DWORD dwAvailPhys; DWORD dwTotalPageFile; DWORD dwAvailPageFile;
  DWORD dwTotalVirtual; DWORD dwAvailVirtual; } MEMORYSTATUS;
typedef MEMORYSTATUS *LPMEMORYSTATUS;
typedef struct { LPVOID BaseAddress; LPVOID AllocationBase;
  DWORD AllocationProtect; DWORD RegionSize; DWORD State;
  DWORD Protect; DWORD Type; } MEMORY_BASIC_INFORMATION;
typedef MEMORY_BASIC_INFORMATION *PMEMORY_BASIC_INFORMATION;
typedef struct { DWORD nLength; LPVOID lpSecurityDescriptor;
  BOOL bInheritHandle; } SECURITY_ATTRIBUTES;
typedef SECURITY_ATTRIBUTES *LPSECURITY_ATTRIBUTES;
typedef struct { ULONG_PTR Internal; ULONG_PTR InternalHigh;
  DWORD dwOffset; DWORD dwOffsetHigh; HANDLE hEvent; } OVERLAPPED;
typedef OVERLAPPED *LPOVERLAPPED;
typedef OVERLAPPED WSAOVERLAPPED;
typedef WSAOVERLAPPED *LPWSAOVERLAPPED;
typedef struct { DWORD LowPart; DWORD HighPart; } ULARGE_INTEGER;
typedef ULARGE_INTEGER *PULARGE_INTEGER;
typedef struct { DWORD LowPart; LONG HighPart; } LARGE_INTEGER;
typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime;
  FILETIME ftLastAccessTime; FILETIME ftLastWriteTime;
  DWORD dwVolumeSerialNumber; DWORD nFileSizeHigh; DWORD nFileSizeLow;
  DWORD nNumberOfLinks; DWORD nFileIndexHigh; DWORD nFileIndexLow;
  } BY_HANDLE_FILE_INFORMATION;
typedef BY_HANDLE_FILE_INFORMATION *LPBY_HANDLE_FILE_INFORMATION;
typedef struct { DWORD cb; LPWSTR lpReserved; LPWSTR lpDesktop;
  LPWSTR lpTitle; DWORD dwX; DWORD dwY; DWORD dwXSize; DWORD dwYSize;
  DWORD dwXCountChars; DWORD dwYCountChars; DWORD dwFillAttribute;
  DWORD dwFlags; WORD wShowWindow; WORD cbReserved2; LPBYTE lpReserved2;
  HANDLE hStdInput; HANDLE hStdOutput; HANDLE hStdError; } STARTUPINFOW;
typedef STARTUPINFOW *LPSTARTUPINFOW;
typedef struct { HANDLE hProcess; HANDLE hThread; DWORD dwProcessId;
  DWORD dwThreadId; } PROCESS_INFORMATION;
typedef PROCESS_INFORMATION *LPPROCESS_INFORMATION;
typedef struct { LPVOID DebugInfo; LONG LockCount; LONG RecursionCount;
  HANDLE OwningThread; HANDLE LockSemaphore; DWORD SpinCount;
  } CRITICAL_SECTION;
typedef CRITICAL_SECTION *LPCRITICAL_SECTION;
typedef struct { LONG left; LONG top; LONG right; LONG bottom; } RECT;
typedef RECT *LPRECT;
typedef struct { LONG x; LONG y; } POINT;
typedef POINT *LPPOINT;
typedef struct { LONG cx; LONG cy; } SIZE;
typedef SIZE *LPSIZE;
typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam;
  DWORD time; POINT pt; } MSG;
typedef MSG *LPMSG;
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore;
  BOOL fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT;
typedef PAINTSTRUCT *LPPAINTSTRUCT;
typedef struct { UINT style; WNDPROC lpfnWndProc; int cbClsExtra;
  int cbWndExtra; HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor;
  HBRUSH hbrBackground; LPCWSTR lpszMenuName; LPCWSTR lpszClassName;
  } WNDCLASSW;
typedef struct { UINT cbSize; UINT style; WNDPROC lpfnWndProc;
  int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
  HCURSOR hCursor; HBRUSH hbrBackground; LPCWSTR lpszMenuName;
  LPCWSTR lpszClassName; HICON hIconSm; } WNDCLASSEXW;
typedef struct { LONG lfHeight; LONG lfWidth; LONG lfEscapement;
  LONG lfOrientation; LONG lfWeight; BYTE lfItalic; BYTE lfUnderline;
  BYTE lfStrikeOut; BYTE lfCharSet; BYTE lfOutPrecision;
  BYTE lfClipPrecision; BYTE lfQuality; BYTE lfPitchAndFamily;
  WCHAR lfFaceName[32]; } LOGFONTW;
typedef struct { LONG tmHeight; LONG tmAscent; LONG tmDescent;
  LONG tmInternalLeading; LONG tmExternalLeading; LONG tmAveCharWidth;
  LONG tmMaxCharWidth; LONG tmWeight; LONG tmOverhang;
  LONG tmDigitizedAspectX; LONG tmDigitizedAspectY; WCHAR tmFirstChar;
  WCHAR tmLastChar; WCHAR tmDefaultChar; WCHAR tmBreakChar; BYTE tmItalic;
  BYTE tmUnderlined; BYTE tmStruckOut; BYTE tmPitchAndFamily;
  BYTE tmCharSet; } TEXTMETRICW;
typedef TEXTMETRICW *LPTEXTMETRICW;
typedef struct { UINT cbSize; UINT fMask; int nMin; int nMax; UINT nPage;
  int nPos; int nTrackPos; } SCROLLINFO;
typedef SCROLLINFO *LPSCROLLINFO;
typedef const SCROLLINFO *LPCSCROLLINFO;
typedef struct { LONG Bias; WCHAR StandardName[32]; SYSTEMTIME StandardDate;
  LONG StandardBias; WCHAR DaylightName[32]; SYSTEMTIME DaylightDate;
  LONG DaylightBias; } TIME_ZONE_INFORMATION;
typedef TIME_ZONE_INFORMATION *LPTIME_ZONE_INFORMATION;
typedef struct { WORD wVersion; WORD wHighVersion; char szDescription[257];
  char szSystemStatus[129]; WORD iMaxSockets; WORD iMaxUdpDg;
  char *lpVendorInfo; } WSADATA;
typedef WSADATA *LPWSADATA;
typedef struct { int ChainLen; DWORD ChainEntries[7]; } WSAPROTOCOLCHAIN;
typedef struct { DWORD dwServiceFlags1; DWORD dwServiceFlags2;
  DWORD dwServiceFlags3; DWORD dwServiceFlags4; DWORD dwProviderFlags;
  GUID ProviderId; DWORD dwCatalogEntryId; WSAPROTOCOLCHAIN ProtocolChain;
  int iVersion; int iAddressFamily; int iMaxSockAddr; int iMinSockAddr;
  int iSocketType; int iProtocol; int iProtocolMaxOffset;
  int iNetworkByteOrder; int iSecurityScheme; DWORD dwMessageSize;
  DWORD dwProviderReserved; WCHAR szProtocol[255]; } WSAPROTOCOL_INFOW;
typedef WSAPROTOCOL_INFOW *LPWSAPROTOCOL_INFOW;
typedef struct { DWORD dwStructSize; LPWSTR lpszScheme; DWORD dwSchemeLength;
  INTERNET_SCHEME nScheme; LPWSTR lpszHostName; DWORD dwHostNameLength;
  INTERNET_PORT nPort; LPWSTR lpszUserName; DWORD dwUserNameLength;
  LPWSTR lpszPassword; DWORD dwPasswordLength; LPWSTR lpszUrlPath;
  DWORD dwUrlPathLength; LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
  } URL_COMPONENTSW;
typedef URL_COMPONENTSW *LPURL_COMPONENTSW;
typedef struct { DWORD cbSize; DWORD dwMajorVersion; DWORD dwMinorVersion;
  DWORD dwBuildNumber; DWORD dwPlatformID; } DLLVERSIONINFO;
typedef struct { DWORD dwReserved1; LPWSTR pwszName; COAUTHINFO *pAuthInfo;
  DWORD dwReserved2; } COSERVERINFO;
typedef struct { const IID *pIID; IUnknown *pItf; HRESULT hr; } MULTI_QI;
typedef struct { DWORD dwSize; DWORD th32ModuleID; DWORD th32ProcessID;
  DWORD GlblcntUsage; DWORD ProccntUsage; BYTE *modBaseAddr;
  DWORD modBaseSize; HMODULE hModule; WCHAR szModule[256];
  WCHAR szExePath[260]; BYTE bReservedCE[12]; } MODULEENTRY32W;
/* NOTE (round 4, 2026-12-06): CE MODULEENTRY32W is 1076 bytes, not the
   desktop 1064. All field offsets are unchanged, so the extra 12 bytes
   are trailing; their field names are not yet identified (the size is
   QEMU-verified, round-3 report sec. 9). A too-small struct makes the
   caller allocate 12 bytes short of what Module32First writes. */
typedef MODULEENTRY32W *LPMODULEENTRY32W;
typedef struct { DWORD dwSize; DWORD cntUsage; DWORD th32ProcessID;
  ULONG_PTR th32DefaultHeapID; DWORD th32ModuleID; DWORD cntThreads;
  DWORD th32ParentProcessID; LONG pcPriClassBase; DWORD dwFlags;
  WCHAR szExeFile[260]; DWORD th32MemoryBase; DWORD th32AccessKey;
  } PROCESSENTRY32W;
/* NOTE (round 4, 2026-12-06): CE PROCESSENTRY32W is 564 bytes, not the
   desktop 556. The two trailing CE fields are documented (Windows CE
   3.0 book Table 5.4; pinvoke.net Windows Mobile 6.x variant): 
   th32MemoryBase @556, th32AccessKey @560. Process32First fails with
   error 87 unless dwSize is 564. */
typedef PROCESSENTRY32W *LPPROCESSENTRY32W;
typedef struct { DWORD dwSize; DWORD cntUsage; DWORD th32ThreadID;
  DWORD th32OwnerProcessID; LONG tpBasePri; LONG tpDeltaPri;
  DWORD dwFlags; BYTE bReservedCE[8]; } THREADENTRY32;
/* NOTE (round 4, 2026-12-06): CE THREADENTRY32 is 36 bytes, not the
   desktop 28. All field offsets are unchanged, so the extra 8 bytes
   are trailing; their field names are not yet identified (the size is
   QEMU-verified, round-3 report sec. 9). */
typedef THREADENTRY32 *LPTHREADENTRY32;
typedef struct { DWORD dwSize; DWORD dwICC; } INITCOMMONCONTROLSEX;
typedef INITCOMMONCONTROLSEX *LPINITCOMMONCONTROLSEX;
typedef struct { int iBitmap; int idCommand; BYTE fsState; BYTE fsStyle;
  BYTE bReserved[2]; DWORD_PTR dwData; int iString; } TBBUTTON;
typedef const TBBUTTON *LPCTBBUTTON;
typedef struct { HICON hIcon; int iIcon; DWORD dwAttributes;
  WCHAR szDisplayName[260]; WCHAR szTypeName[80]; } SHFILEINFOW;
typedef WORD FILEOP_FLAGS;
typedef struct { HWND hwnd; UINT wFunc; LPCWSTR pFrom; LPCWSTR pTo;
  FILEOP_FLAGS fFlags; BOOL fAnyOperationsAborted; LPVOID hNameMappings;
  LPCWSTR lpszProgressTitle; } SHFILEOPSTRUCTW;
typedef SHFILEOPSTRUCTW *LPSHFILEOPSTRUCTW;
typedef struct { DWORD cbSize; HWND hwndParent; DWORD dwFlags;
  UINT nToolBarId; HINSTANCE hInstRes; int nBmpId; int cBmpImages;
  HWND hwndMB; } SHMENUBARINFO;
typedef struct { DWORD cbSize; DWORD fdwFlags; RECT rcVisibleDesktop;
  RECT rcSipRect; DWORD dwImDataSize; LPVOID pvImData; } SIPINFO;
typedef struct { UINT cbSize; RECT rcExclude; } TPMPARAMS;
typedef TPMPARAMS *LPTPMPARAMS;
typedef struct { DWORD style; DWORD dwExtendedStyle; WORD cdit;
  short x; short y; short cx; short cy; } DLGTEMPLATEW;
typedef const DLGTEMPLATEW *LPCDLGTEMPLATEW;
typedef struct { UINT cbSize; IShellFolder *pshf; IShellView *psvOuter;
  IShellFolderViewCB *psfvcb; } SFV_CREATE;

/* ---- Dictionary-expansion types (2026-12-05) ----
   Added for the 269 dictionary additions (CC-BY-4.0
   Microsoft documentation).  Types used only via pointers are
   opaque forward declarations, following the IUnknown pattern
   above.  Types passed BY VALUE in the new prototypes get their
   public definition: DATE is a double, DISPID is LONG, BSTR is
   OLECHAR * (WCHAR * here), CY is the public 64-bit currency
   layout (DWORD Lo, LONG Hi), LCID is DWORD, VARTYPE is unsigned
   short, VARIANT_BOOL is short.  No layout was invented from SDK
   headers. */
typedef WCHAR *BSTR;
typedef struct { DWORD Lo; LONG Hi; } CY;
typedef double DATE;
typedef LONG DISPID;
typedef DWORD LCID;
typedef unsigned short VARTYPE;
typedef short VARIANT_BOOL;
typedef enum { SYS_WIN16 = 0, SYS_WIN32 = 1, SYS_MAC = 2,
  SYS_WIN64 = 3 } SYSKIND;
typedef struct tagVARIANT VARIANT;
typedef VARIANT VARIANTARG;
typedef struct tagDISPPARAMS DISPPARAMS;
typedef struct tagEXCEPINFO EXCEPINFO;
typedef struct tagSAFEARRAY SAFEARRAY;
typedef struct tagSAFEARRAYBOUND SAFEARRAYBOUND;
typedef struct tagNUMPARSE NUMPARSE;
typedef struct tagUDATE UDATE;
typedef struct tagDEC DECIMAL;
typedef struct IDispatch IDispatch;
typedef struct IErrorInfo IErrorInfo;
typedef struct ICreateErrorInfo ICreateErrorInfo;
typedef struct ITypeLib ITypeLib;
typedef struct ICreateTypeLib2 ICreateTypeLib2;
typedef struct IBindCtx IBindCtx;
typedef IBindCtx *LPBC;
typedef struct IOleAdviseHolder IOleAdviseHolder;
typedef IOleAdviseHolder *LPOLEADVISEHOLDER;
typedef struct IOleObject IOleObject;
typedef IOleObject *LPOLEOBJECT;
typedef struct tagSTGMEDIUM STGMEDIUM;
typedef STGMEDIUM *LPSTGMEDIUM;
typedef struct ILockBytes ILockBytes;
typedef const RECT *LPCRECT;
typedef BROWSEINFOW *LPBROWSEINFO;
typedef SHFILEINFOW SHFILEINFO;
typedef WCHAR *LPTSTR;
typedef const WCHAR *LPCTSTR;
typedef struct tagCHOOSECOLOR CHOOSECOLOR;
typedef CHOOSECOLOR *LPCHOOSECOLOR;
typedef struct tagCHOOSEFONTW CHOOSEFONTW;
typedef CHOOSEFONTW *LPCHOOSEFONTW;
typedef struct tagPAGESETUPDLGW PAGESETUPDLGW;
typedef PAGESETUPDLGW *LPPAGESETUPDLGW;
typedef struct tagPRINTDLGW PRINTDLGW;
typedef PRINTDLGW *LPPRINTDLGW;
typedef struct tagHEAPENTRY32 HEAPENTRY32;
typedef HEAPENTRY32 *LPHEAPENTRY32;
typedef struct tagHEAPLIST32 HEAPLIST32;
typedef HEAPLIST32 *LPHEAPLIST32;
typedef struct _WSABUF WSABUF;
typedef WSABUF *LPWSABUF;
typedef struct _QOS QOS;
typedef QOS *LPQOS;
typedef int (*LPCONDITIONPROC)(LPWSABUF lpCallerId, LPWSABUF lpCallerData,
  LPQOS lpSQOS, LPQOS lpGQOS, LPWSABUF lpCalleeId, LPWSABUF lpCalleeData,
  GROUP *g, DWORD dwCallbackData);
typedef struct IDirectDraw IDirectDraw;
typedef IDirectDraw *LPDIRECTDRAW;
typedef void *HMONITOR;
typedef BOOL (*LPDDENUMCALLBACKEXW)(GUID *lpGUID,
  LPWSTR lpDriverDescription, LPWSTR lpDriverName, LPVOID lpContext,
  HMONITOR hm);

/* ---- Dictionary-expansion types, batch 3 (2026-12-05) ----
   Added for the 69 batch-3 dictionary entries (CC-BY-4.0
   Microsoft documentation + pinvoke.net signatures-only for the two
   mmtimer entries).  Layouts verified against public sources:
   WAVEFORMATEX — Microsoft Learn mmeapi.h page (wFormatTag,
   nChannels, nSamplesPerSec, nAvgBytesPerSec, nBlockAlign,
   wBitsPerSample, cbSize); WAVEHDR — CE 5.0 page aa452420;
   MMTIME — Microsoft Learn (wType + ms/sample/cb/ticks/smpte/midi
   union); WAVEINCAPS / WAVEOUTCAPS — public Mmsystem.h layout
   (wMid, wPid, vDriverVersion, szPname[MAXPNAMELEN=32], dwFormats,
   wChannels, wReserved1; WAVEOUTCAPS adds dwSupport); MMRESULT is
   UINT; HWAVEIN / HWAVEOUT are handles (void *, following the HWND
   convention in this file); TIMECALLBACK is the Win32 mmsystem.h
   callback (void (CALLBACK)(UINT, UINT, DWORD, DWORD, DWORD)) with
   DWORD, not DWORD_PTR, per the CE 5.0 timeSetEvent page aa448195;
   WSAESETSERVICEOP is the Winsock2.h enum (RNRSERVICE_REGISTER 0,
   RNRSERVICE_DEREGISTER 1, RNRSERVICE_DELETE 2, per Microsoft
   Learn); WSAQUERYSETW and IDirectDrawClipper are used only via
   pointers, so they stay opaque forward declarations following the
   QOS / IDirectDraw pattern above.  szPname is WCHAR: this device
   is Unicode-only (TCHAR = WCHAR). */
typedef void *HWAVEIN;
typedef HWAVEIN *LPHWAVEIN;
typedef void *HWAVEOUT;
typedef HWAVEOUT *LPHWAVEOUT;
typedef UINT MMRESULT;
typedef struct tWAVEFORMATEX {
  WORD  wFormatTag;
  WORD  nChannels;
  DWORD nSamplesPerSec;
  DWORD nAvgBytesPerSec;
  WORD  nBlockAlign;
  WORD  wBitsPerSample;
  WORD  cbSize;
} WAVEFORMATEX;
typedef WAVEFORMATEX *LPWAVEFORMATEX;
typedef const WAVEFORMATEX *LPCWAVEFORMATEX;
typedef struct wavehdr_tag {
  LPSTR lpData;
  DWORD dwBufferLength;
  DWORD dwBytesRecorded;
  DWORD dwUser;
  DWORD dwFlags;
  DWORD dwLoops;
  struct wavehdr_tag *lpNext;
  DWORD reserved;
} WAVEHDR;
typedef WAVEHDR *LPWAVEHDR;
typedef struct mmtime_tag {
  UINT wType;
  union {
    DWORD ms;
    DWORD sample;
    DWORD cb;
    DWORD ticks;
    struct {
      BYTE hour;
      BYTE min;
      BYTE sec;
      BYTE frame;
      BYTE fps;
      BYTE dummy;
      BYTE pad[2];
    } smpte;
    struct {
      DWORD songptrpos;
    } midi;
  } u;
} MMTIME;
typedef MMTIME *LPMMTIME;
typedef struct tagWAVEINCAPS {
  WORD wMid;
  WORD wPid;
  UINT vDriverVersion;
  WCHAR szPname[32];
  DWORD dwFormats;
  WORD wChannels;
  WORD wReserved1;
} WAVEINCAPS;
typedef WAVEINCAPS *LPWAVEINCAPS;
typedef struct tagWAVEOUTCAPS {
  WORD wMid;
  WORD wPid;
  UINT vDriverVersion;
  WCHAR szPname[32];
  DWORD dwFormats;
  WORD wChannels;
  WORD wReserved1;
  DWORD dwSupport;
} WAVEOUTCAPS;
typedef WAVEOUTCAPS *LPWAVEOUTCAPS;
typedef void (TIMECALLBACK)(UINT uTimerID, UINT uMsg, DWORD dwUser,
  DWORD dw1, DWORD dw2);
typedef TIMECALLBACK *LPTIMECALLBACK;
typedef struct _WSAQUERYSETW WSAQUERYSETW;
typedef WSAQUERYSETW *LPWSAQUERYSETW;
typedef enum _WSAESETSERVICEOP {
  RNRSERVICE_REGISTER = 0,
  RNRSERVICE_DEREGISTER = 1,
  RNRSERVICE_DELETE = 2
} WSAESETSERVICEOP;
typedef struct IDirectDrawClipper IDirectDrawClipper;
typedef IDirectDrawClipper *LPDIRECTDRAWCLIPPER;

/* ---- Dictionary-expansion types, batch 4 (2026-12-05) ----
   Added for the 557 batch-4 dictionary entries (499
   Windows.Win32.winmd-derived, MIT, + 58 MicrosoftDocs/sdk-api
   .md-derived, CC-BY-4.0).  Layouts verified against the public
   source for each type: struct fields and delegate Invoke
   signatures read from Windows.Win32.winmd (the same checked-in
   microsoft/windows-rs copy the signatures came from; see
   coverage-report-4.md), bitfield layouts from Microsoft Learn
   (SCRIPT_PROPERTIES, DCB) and the public mingw-w64 / Wine
   headers (SCRIPT_LOGATTR, SCRIPT_DIGITSUBSTITUTE, COMSTAT).
   Handles follow the void * convention of this file (HWND
   etc.); types used only via pointers are opaque forward
   declarations, except CONTEXT (see its note: the .winmd CONTEXT
   is the x86 layout, this device is ARM, and it is used only via
   pointer).  size_t is unsigned int: 32-bit CE (SIZE_T above is
   already unsigned int).  DWORD_PTR / ULONG_PTR / UINT_PTR are
   already unsigned int above, per the 32-bit CE convention, so
   ACMSTREAMHEADER / MIXERLINEW / MOUSEINPUT / KEYBDINPUT use
   them as written. */
typedef unsigned int size_t;
typedef DWORD FOURCC;
typedef UINT MMVERSION;
typedef WORD COLOR16;
typedef unsigned long long ULONGLONG;
typedef LONG SCODE;
typedef WORD SECURITY_DESCRIPTOR_CONTROL;
typedef void *HACCEL;
typedef void *HACMDRIVER;
typedef void *HACMDRIVERID;
typedef void *HACMSTREAM;
typedef HACMSTREAM *LPHACMSTREAM;
typedef void *HDPA;
typedef void *HDSA;
typedef void *HDWP;
typedef void *HGESTUREINFO;
typedef void *HIMC;
typedef void *HKL;
typedef void *HMIXER;
typedef HMIXER *LPHMIXER;
typedef void *HMIXEROBJ;
typedef void *HPALETTE;
typedef void *HRSRC;
typedef HICON *LPHICON;
typedef HWND *LPHWND;
typedef GUID *LPGUID;
typedef LARGE_INTEGER *LPLARGE_INTEGER;
typedef LOGFONTW *LPLOGFONTW;
typedef SOCKADDR *LPSOCKADDR;
typedef struct tag_SCRIPT_PROPERTIES {
  DWORD langid : 16;
  DWORD fNumeric : 1;
  DWORD fComplex : 1;
  DWORD fNeedsWordBreaking : 1;
  DWORD fNeedsCaretInfo : 1;
  DWORD bCharSet : 8;
  DWORD fControl : 1;
  DWORD fPrivateUseArea : 1;
  DWORD fNeedsCharacterJustify : 1;
  DWORD fInvalidGlyph : 1;
  DWORD fInvalidLogAttr : 1;
  DWORD fCDM : 1;
  DWORD fAmbiguousCharSet : 1;
  DWORD fClusterSizeVaries : 1;
  DWORD fRejectInvalid : 1;
} SCRIPT_PROPERTIES;
typedef void *SCRIPT_STRING_ANALYSIS;
typedef SCRIPT_STRING_ANALYSIS *LPSCRIPT_STRING_ANALYSIS;
typedef void *SCRIPT_CACHE;
typedef SCRIPT_CACHE *LPSCRIPT_CACHE;
typedef struct tag_SCRIPT_CONTROL {
  DWORD uDefaultLanguage : 16;
  DWORD fContextDigits : 1;
  DWORD fInvertPreBoundDir : 1;
  DWORD fInvertPostBoundDir : 1;
  DWORD fLinkStringBefore : 1;
  DWORD fLinkStringAfter : 1;
  DWORD fNeutralOverride : 1;
  DWORD fNumericOverride : 1;
  DWORD fLegacyBidiClass : 1;
  DWORD fReserved : 8;
} SCRIPT_CONTROL;
typedef SCRIPT_CONTROL *LPSCRIPT_CONTROL;
typedef struct tag_SCRIPT_DIGITSUBSTITUTE {
  DWORD NationalDigitLanguage : 16;
  DWORD TraditionalDigitLanguage : 16;
  DWORD DigitSubstitute : 8;
  DWORD dwReserved;
} SCRIPT_DIGITSUBSTITUTE;
typedef SCRIPT_DIGITSUBSTITUTE *LPSCRIPT_DIGITSUBSTITUTE;
typedef struct tag_SCRIPT_FONTPROPERTIES {
  int cBytes;
  WORD wgBlank;
  WORD wgDefault;
  WORD wgInvalid;
  WORD wgKashida;
  int iKashidaWidth;
} SCRIPT_FONTPROPERTIES;
typedef SCRIPT_FONTPROPERTIES *LPSCRIPT_FONTPROPERTIES;
typedef struct tag_SCRIPT_STATE {
  WORD uBidiLevel : 5;
  WORD fOverrideDirection : 1;
  WORD fInhibitSymSwap : 1;
  WORD fCharShape : 1;
  WORD fDigitSubstitute : 1;
  WORD fInhibitLigate : 1;
  WORD fDisplayZWG : 1;
  WORD fArabicNumContext : 1;
  WORD fGcpClusters : 1;
  WORD fReserved : 1;
  WORD fEngineReserved : 2;
} SCRIPT_STATE;
typedef SCRIPT_STATE *LPSCRIPT_STATE;
typedef struct tag_SCRIPT_ANALYSIS {
  WORD eScript : 10;
  WORD fRTL : 1;
  WORD fLayoutRTL : 1;
  WORD fLinkBefore : 1;
  WORD fLinkAfter : 1;
  WORD fLogicalOrder : 1;
  WORD fNoGlyphIndex : 1;
  SCRIPT_STATE s;
} SCRIPT_ANALYSIS;
typedef SCRIPT_ANALYSIS *LPSCRIPT_ANALYSIS;
typedef struct tag_SCRIPT_ITEM {
  int iCharPos;
  SCRIPT_ANALYSIS a;
} SCRIPT_ITEM;
typedef SCRIPT_ITEM *LPSCRIPT_ITEM;
typedef struct tag_SCRIPT_LOGATTR {
  BYTE fSoftBreak : 1;
  BYTE fWhiteSpace : 1;
  BYTE fCharStop : 1;
  BYTE fWordStop : 1;
  BYTE fInvalid : 1;
  BYTE fReserved : 3;
} SCRIPT_LOGATTR;
typedef SCRIPT_LOGATTR *LPSCRIPT_LOGATTR;
typedef struct tag_SCRIPT_TABDEF {
  int cTabStops;
  int iScale;
  int *pTabStops;
  int iTabOrigin;
} SCRIPT_TABDEF;
typedef SCRIPT_TABDEF *LPSCRIPT_TABDEF;
typedef struct tag_SCRIPT_VISATTR {
  WORD uJustification : 4;
  WORD fClusterStart : 1;
  WORD fDiacritic : 1;
  WORD fZeroWidth : 1;
  WORD fReserved : 1;
  WORD fShapeReserved : 8;
} SCRIPT_VISATTR;
typedef SCRIPT_VISATTR *LPSCRIPT_VISATTR;
typedef struct tagACMDRIVERDETAILSW {
  DWORD cbStruct;
  FOURCC fccType;
  FOURCC fccComp;
  WORD wMid;
  WORD wPid;
  DWORD vdwACM;
  DWORD vdwDriver;
  DWORD fdwSupport;
  DWORD cFormatTags;
  DWORD cFilterTags;
  HICON hicon;
  WCHAR szShortName[32];
  WCHAR szLongName[128];
  WCHAR szCopyright[80];
  WCHAR szLicensing[128];
  WCHAR szFeatures[512];
} ACMDRIVERDETAILSW;
typedef ACMDRIVERDETAILSW *LPACMDRIVERDETAILSW;
typedef struct tagACMFORMATDETAILSW {
  DWORD cbStruct;
  DWORD dwFormatIndex;
  DWORD dwFormatTag;
  DWORD fdwSupport;
  LPWAVEFORMATEX pwfx;
  DWORD cbwfx;
  WCHAR szFormat[128];
} ACMFORMATDETAILSW;
typedef ACMFORMATDETAILSW *LPACMFORMATDETAILSW;
typedef struct tagACMFORMATTAGDETAILSW {
  DWORD cbStruct;
  DWORD dwFormatTagIndex;
  DWORD dwFormatTag;
  DWORD cbFormatSize;
  DWORD fdwSupport;
  DWORD cStandardFormats;
  WCHAR szFormatTag[48];
} ACMFORMATTAGDETAILSW;
typedef ACMFORMATTAGDETAILSW *LPACMFORMATTAGDETAILSW;
typedef struct tagACMSTREAMHEADER {
  DWORD cbStruct;
  DWORD fdwStatus;
  DWORD_PTR dwUser;
  LPBYTE pbSrc;
  DWORD cbSrcLength;
  DWORD cbSrcLengthUsed;
  DWORD_PTR dwSrcUser;
  LPBYTE pbDst;
  DWORD cbDstLength;
  DWORD cbDstLengthUsed;
  DWORD_PTR dwDstUser;
  DWORD dwReservedDriver[10];
} ACMSTREAMHEADER;
typedef ACMSTREAMHEADER *LPACMSTREAMHEADER;
typedef struct tagMIXERCAPSW {
  WORD wMid;
  WORD wPid;
  MMVERSION vDriverVersion;
  WCHAR szPname[32];
  DWORD fdwSupport;
  DWORD cDestinations;
} MIXERCAPSW;
typedef MIXERCAPSW *LPMIXERCAPSW;
typedef struct tagMIXERCONTROLW {
  DWORD cbStruct;
  DWORD dwControlID;
  DWORD dwControlType;
  DWORD fdwControl;
  DWORD cMultipleItems;
  WCHAR szShortName[16];
  WCHAR szName[64];
  union {
    struct { LONG lMinimum; LONG lMaximum; };
    struct { DWORD dwMinimum; DWORD dwMaximum; };
    DWORD dwReserved[6];
  } Bounds;
  union {
    DWORD cSteps;
    DWORD cbCustomData;
    DWORD dwReserved[6];
  } Metrics;
} MIXERCONTROLW;
typedef MIXERCONTROLW *LPMIXERCONTROLW;
typedef struct tagMIXERCONTROLDETAILS {
  DWORD cbStruct;
  DWORD dwControlID;
  DWORD cChannels;
  union {
    HWND hwndOwner;
    DWORD cMultipleItems;
  };
  DWORD cbDetails;
  LPVOID paDetails;
} MIXERCONTROLDETAILS;
typedef MIXERCONTROLDETAILS *LPMIXERCONTROLDETAILS;
typedef struct tagMIXERLINECONTROLSW {
  DWORD cbStruct;
  DWORD dwLineID;
  union {
    DWORD dwControlID;
    DWORD dwControlType;
  };
  DWORD cControls;
  DWORD cbmxctrl;
  LPMIXERCONTROLW pamxctrl;
} MIXERLINECONTROLSW;
typedef MIXERLINECONTROLSW *LPMIXERLINECONTROLSW;
typedef struct tagMIXERLINEW {
  DWORD cbStruct;
  DWORD dwDestination;
  DWORD dwSource;
  DWORD dwLineID;
  DWORD fdwLine;
  DWORD_PTR dwUser;
  DWORD dwComponentType;
  DWORD cChannels;
  DWORD cConnections;
  DWORD cControls;
  WCHAR szShortName[16];
  WCHAR szName[64];
  struct {
    DWORD dwType;
    DWORD dwDeviceID;
    WORD wMid;
    WORD wPid;
    MMVERSION vDriverVersion;
    WCHAR szPname[32];
  } Target;
} MIXERLINEW;
typedef MIXERLINEW *LPMIXERLINEW;
typedef struct _DMO_MEDIA_TYPE {
  GUID majortype;
  GUID subtype;
  BOOL bFixedSizeSamples;
  BOOL bTemporalCompression;
  ULONG lSampleSize;
  GUID formattype;
  IUnknown *pUnk;
  ULONG cbFormat;
  BYTE *pbFormat;
} DMO_MEDIA_TYPE;
typedef DMO_MEDIA_TYPE *LPDMO_MEDIA_TYPE;
typedef struct _DMO_PARTIAL_MEDIATYPE {
  GUID type;
  GUID subtype;
} DMO_PARTIAL_MEDIATYPE;
typedef DMO_PARTIAL_MEDIATYPE *LPDMO_PARTIAL_MEDIATYPE;
typedef struct IEnumDMO IEnumDMO;
typedef IEnumDMO *LPIEnumDMO;
typedef struct tagCANDIDATEFORM {
  DWORD dwIndex;
  DWORD dwStyle;
  POINT ptCurrentPos;
  RECT rcArea;
} CANDIDATEFORM;
typedef CANDIDATEFORM *LPCANDIDATEFORM;
typedef struct tagCANDIDATELIST {
  DWORD dwSize;
  DWORD dwStyle;
  DWORD dwCount;
  DWORD dwSelection;
  DWORD dwPageStart;
  DWORD dwPageSize;
  DWORD dwOffset[1];
} CANDIDATELIST;
typedef CANDIDATELIST *LPCANDIDATELIST;
typedef struct tagCOMPOSITIONFORM {
  DWORD dwStyle;
  POINT ptCurrentPos;
  RECT rcArea;
} COMPOSITIONFORM;
typedef COMPOSITIONFORM *LPCOMPOSITIONFORM;
typedef BOOL (*CALINFO_ENUMPROCW)(LPWSTR lpCalendarInfoString);
typedef BOOL (*CODEPAGE_ENUMPROCW)(LPWSTR lpCodePageString);
typedef BOOL (*DATEFMT_ENUMPROCW)(LPWSTR lpDateFormatString);
typedef int (*FONTENUMPROCW)(const LOGFONTW *lpelfe,
  const TEXTMETRICW *lpntme, DWORD FontType, LPARAM lParam);
typedef BOOL (*LOCALE_ENUMPROCW)(LPWSTR lpLocaleString);
typedef BOOL (*MONITORENUMPROC)(HMONITOR hMonitor, HDC hdcMonitor,
  LPRECT lprcMonitor, LPARAM dwData);
typedef int (*PFNDACOMPARE)(LPVOID p1, LPVOID p2, LPARAM lParam);
typedef int (*PFNDAENUMCALLBACK)(LPVOID p, LPVOID pData);
typedef int (*REGISTERWORDENUMPROCW)(LPCWSTR lpszReading, DWORD dwStyle,
  LPCWSTR lpszString, LPVOID lpData);
typedef BOOL (*TIMEFMT_ENUMPROCW)(LPWSTR lpTimeFormatString);
typedef BOOL (*WNDENUMPROC)(HWND hWnd, LPARAM lParam);
typedef struct _EXCEPTION_POINTERS EXCEPTION_POINTERS;
typedef struct _EXCEPTION_RECORD EXCEPTION_RECORD;
typedef LONG (*PVECTORED_EXCEPTION_HANDLER)(
  EXCEPTION_POINTERS *ExceptionInfo);
typedef UINT_PTR (*LPOFNHOOKPROC)(HWND hdlg, UINT uiMsg, WPARAM wParam,
  LPARAM lParam);
typedef struct tagABC {
  int abcA;
  UINT abcB;
  int abcC;
} ABC;
typedef ABC *LPABC;
typedef struct tagACCEL {
  BYTE fVirt;
  WORD key;
  WORD cmd;
} ACCEL;
typedef ACCEL *LPACCEL;
typedef struct tagBITMAPINFOHEADER {
  DWORD biSize;
  LONG biWidth;
  LONG biHeight;
  WORD biPlanes;
  WORD biBitCount;
  DWORD biCompression;
  DWORD biSizeImage;
  LONG biXPelsPerMeter;
  LONG biYPelsPerMeter;
  DWORD biClrUsed;
  DWORD biClrImportant;
} BITMAPINFOHEADER;
typedef struct tagRGBQUAD {
  BYTE rgbBlue;
  BYTE rgbGreen;
  BYTE rgbRed;
  BYTE rgbReserved;
} RGBQUAD;
typedef struct tagBITMAPINFO {
  BITMAPINFOHEADER bmiHeader;
  RGBQUAD bmiColors[1];
} BITMAPINFO;
typedef BITMAPINFO *LPBITMAPINFO;
typedef struct tagFONTSIGNATURE {
  DWORD fsUsb[4];
  DWORD fsCsb[2];
} FONTSIGNATURE;
typedef struct tagCHARSETINFO {
  UINT ciCharset;
  UINT ciACP;
  FONTSIGNATURE fs;
} CHARSETINFO;
typedef CHARSETINFO *LPCHARSETINFO;
typedef struct tagMENUITEMINFOW {
  UINT cbSize;
  UINT fMask;
  UINT fType;
  UINT fState;
  UINT wID;
  HMENU hSubMenu;
  HBITMAP hbmpChecked;
  HBITMAP hbmpUnchecked;
  ULONG_PTR dwItemData;
  LPWSTR dwTypeData;
  UINT cch;
  HBITMAP hbmpItem;
} MENUITEMINFOW;
typedef MENUITEMINFOW *LPMENUITEMINFOW;
typedef const MENUITEMINFOW *LPCMENUITEMINFOW;
typedef struct tagCOMMPROP {
  WORD wPacketLength;
  WORD wPacketVersion;
  DWORD dwServiceMask;
  DWORD dwReserved1;
  DWORD dwMaxTxQueue;
  DWORD dwMaxRxQueue;
  DWORD dwMaxBaud;
  DWORD dwProvSubType;
  DWORD dwProvCapabilities;
  DWORD dwSettableParams;
  DWORD dwSettableBaud;
  WORD wSettableData;
  WORD wSettableStopParity;
  DWORD dwCurrentTxQueue;
  DWORD dwCurrentRxQueue;
  DWORD dwProvSpec1;
  DWORD dwProvSpec2;
  WCHAR wcProvChar[1];
} COMMPROP;
typedef COMMPROP *LPCOMMPROP;
typedef struct _COMMTIMEOUTS {
  DWORD ReadIntervalTimeout;
  DWORD ReadTotalTimeoutMultiplier;
  DWORD ReadTotalTimeoutConstant;
  DWORD WriteTotalTimeoutMultiplier;
  DWORD WriteTotalTimeoutConstant;
} COMMTIMEOUTS;
typedef COMMTIMEOUTS *LPCOMMTIMEOUTS;
typedef struct tagCOMSTAT {
  DWORD fCtsHold : 1;
  DWORD fDsrHold : 1;
  DWORD fRlsdHold : 1;
  DWORD fXoffHold : 1;
  DWORD fXoffSent : 1;
  DWORD fEof : 1;
  DWORD fTxim : 1;
  DWORD fReserved : 25;
  DWORD cbInQue;
  DWORD cbOutQue;
} COMSTAT;
typedef COMSTAT *LPCOMSTAT;
/* CONTEXT is deliberately opaque here: the Win32 CONTEXT in the
   .winmd is the x86 layout, but this device is ARM (ARM926EJ-S);
   GetThreadContext / SetThreadContext use it only via pointer,
   so no layout is baked in. */
typedef struct _CONTEXT CONTEXT;
typedef CONTEXT *LPCONTEXT;
typedef struct _CPINFO {
  UINT MaxCharSize;
  BYTE DefaultChar[2];
  BYTE LeadByte[12];
} CPINFO;
typedef CPINFO *LPCPINFO;
typedef struct _CURRENCYFMTW {
  UINT NumDigits;
  UINT LeadingZero;
  UINT Grouping;
  LPWSTR lpDecimalSep;
  LPWSTR lpThousandSep;
  UINT NegativeOrder;
  UINT PositiveOrder;
  LPWSTR lpCurrencySymbol;
} CURRENCYFMTW;
typedef CURRENCYFMTW *LPCURRENCYFMTW;
typedef struct _DCB {
  DWORD DCBlength;
  DWORD BaudRate;
  DWORD fBinary : 1;
  DWORD fParity : 1;
  DWORD fOutxCtsFlow : 1;
  DWORD fOutxDsrFlow : 1;
  DWORD fDtrControl : 2;
  DWORD fDsrSensitivity : 1;
  DWORD fTXContinueOnXoff : 1;
  DWORD fOutX : 1;
  DWORD fInX : 1;
  DWORD fErrorChar : 1;
  DWORD fNull : 1;
  DWORD fRtsControl : 2;
  DWORD fAbortOnError : 1;
  DWORD fDummy2 : 17;
  WORD wReserved;
  WORD XonLim;
  WORD XoffLim;
  BYTE ByteSize;
  BYTE Parity;
  BYTE StopBits;
  CHAR XonChar;
  CHAR XoffChar;
  CHAR ErrorChar;
  CHAR EofChar;
  CHAR EvtChar;
  WORD wReserved1;
} DCB;
typedef DCB *LPDCB;
typedef struct _POINTL {
  LONG x;
  LONG y;
} POINTL;
typedef struct _devicemodeW {
  WCHAR dmDeviceName[32];
  WORD dmSpecVersion;
  WORD dmDriverVersion;
  WORD dmSize;
  WORD dmDriverExtra;
  DWORD dmFields;
  union {
    struct {
      SHORT dmOrientation;
      SHORT dmPaperSize;
      SHORT dmPaperLength;
      SHORT dmPaperWidth;
      SHORT dmScale;
      SHORT dmCopies;
      SHORT dmDefaultSource;
      SHORT dmPrintQuality;
    };
    struct {
      POINTL dmPosition;
      DWORD dmDisplayOrientation;
      DWORD dmDisplayFixedOutput;
    };
  };
  SHORT dmColor;
  SHORT dmDuplex;
  SHORT dmYResolution;
  SHORT dmTTOption;
  SHORT dmCollate;
  WCHAR dmFormName[32];
  WORD dmLogPixels;
  DWORD dmBitsPerPel;
  DWORD dmPelsWidth;
  DWORD dmPelsHeight;
  union {
    DWORD dmDisplayFlags;
    DWORD dmNup;
  };
  DWORD dmDisplayFrequency;
  DWORD dmICMMethod;
  DWORD dmICMIntent;
  DWORD dmMediaType;
  DWORD dmDitherType;
  DWORD dmReserved1;
  DWORD dmReserved2;
  DWORD dmPanningWidth;
  DWORD dmPanningHeight;
} DEVMODEW;
typedef DEVMODEW *LPDEVMODEW;
typedef struct tagGOFFSET {
  LONG du;
  LONG dv;
} GOFFSET;
typedef GOFFSET *LPGOFFSET;
typedef struct tagIMEMENUITEMINFOW {
  UINT cbSize;
  UINT fType;
  UINT fState;
  UINT wID;
  HBITMAP hbmpChecked;
  HBITMAP hbmpUnchecked;
  DWORD dwItemData;
  WCHAR szString[80];
  HBITMAP hbmpItem;
} IMEMENUITEMINFOW;
typedef IMEMENUITEMINFOW *LPIMEMENUITEMINFOW;
typedef struct tagMOUSEINPUT {
  LONG dx;
  LONG dy;
  DWORD mouseData;
  DWORD dwFlags;
  DWORD time;
  ULONG_PTR dwExtraInfo;
} MOUSEINPUT;
typedef struct tagKEYBDINPUT {
  WORD wVk;
  WORD wScan;
  DWORD dwFlags;
  DWORD time;
  ULONG_PTR dwExtraInfo;
} KEYBDINPUT;
typedef struct tagHARDWAREINPUT {
  DWORD uMsg;
  WORD wParamL;
  WORD wParamH;
} HARDWAREINPUT;
typedef struct tagINPUT {
  DWORD type;
  union {
    MOUSEINPUT mi;
    KEYBDINPUT ki;
    HARDWAREINPUT hi;
  };
} INPUT;
typedef INPUT *LPINPUT;
typedef struct _MODULEINFO {
  LPVOID lpBaseOfDll;
  DWORD SizeOfImage;
  LPVOID EntryPoint;
} MODULEINFO;
typedef MODULEINFO *LPMODULEINFO;
typedef struct _NUMBERFMTW {
  UINT NumDigits;
  UINT LeadingZero;
  UINT Grouping;
  LPWSTR lpDecimalSep;
  LPWSTR lpThousandSep;
  UINT NegativeOrder;
} NUMBERFMTW;
typedef NUMBERFMTW *LPNUMBERFMTW;
typedef struct tagOPENFILENAMEW {
  DWORD lStructSize;
  HWND hwndOwner;
  HINSTANCE hInstance;
  LPCWSTR lpstrFilter;
  LPWSTR lpstrCustomFilter;
  DWORD nMaxCustFilter;
  DWORD nFilterIndex;
  LPWSTR lpstrFile;
  DWORD nMaxFile;
  LPWSTR lpstrFileTitle;
  DWORD nMaxFileTitle;
  LPCWSTR lpstrInitialDir;
  LPCWSTR lpstrTitle;
  DWORD Flags;
  WORD nFileOffset;
  WORD nFileExtension;
  LPCWSTR lpstrDefExt;
  LPARAM lCustData;
  LPOFNHOOKPROC lpfnHook;
  LPCWSTR lpTemplateName;
  LPVOID pvReserved;
  DWORD dwReserved;
  DWORD FlagsEx;
} OPENFILENAMEW;
typedef OPENFILENAMEW *LPOPENFILENAMEW;
typedef struct _PARSEDURLA {
  DWORD cbSize;
  LPCSTR pszProtocol;
  UINT cchProtocol;
  LPCSTR pszSuffix;
  UINT cchSuffix;
  UINT nScheme;
} PARSEDURLA;
typedef PARSEDURLA *LPPARSEDURLA;
typedef struct _PARSEDURLW {
  DWORD cbSize;
  LPCWSTR pszProtocol;
  UINT cchProtocol;
  LPCWSTR pszSuffix;
  UINT cchSuffix;
  UINT nScheme;
} PARSEDURLW;
typedef PARSEDURLW *LPPARSEDURLW;
/* PROPVARIANT: full public layout (wtypes.h / propidl.h), field
   list and member types verified against Windows.Win32.winmd.
   DECIMAL is completed here: the batch-1 section above only
   forward-declares struct tagDEC. */
struct tagDEC {
  WORD wReserved;
  BYTE scale;
  BYTE sign;
  ULONG Hi32;
  ULONGLONG Lo64;
};
typedef struct tagCLIPDATA {
  ULONG cbSize;
  LONG ulClipFmt;
  BYTE *pClipData;
} CLIPDATA;
typedef struct tagBSTRBLOB {
  ULONG cbSize;
  BYTE *pData;
} BSTRBLOB;
typedef struct tagBLOB {
  ULONG cbSize;
  BYTE *pBlobData;
} BLOB;
typedef struct tagVERSIONEDSTREAM {
  GUID guidVersion;
  IStream *pStream;
} VERSIONEDSTREAM;
typedef VERSIONEDSTREAM *LPVERSIONEDSTREAM;
typedef SAFEARRAY *LPSAFEARRAY;
typedef struct tagPROPVARIANT PROPVARIANT;
typedef struct tagCAC { ULONG cElems; CHAR *pElems; } CAC;
typedef struct tagCAUB { ULONG cElems; UCHAR *pElems; } CAUB;
typedef struct tagCAI { ULONG cElems; SHORT *pElems; } CAI;
typedef struct tagCAUI { ULONG cElems; USHORT *pElems; } CAUI;
typedef struct tagCAL { ULONG cElems; LONG *pElems; } CAL;
typedef struct tagCAUL { ULONG cElems; ULONG *pElems; } CAUL;
typedef struct tagCAH { ULONG cElems; LARGE_INTEGER *pElems; } CAH;
typedef struct tagCAUH { ULONG cElems; ULARGE_INTEGER *pElems; } CAUH;
typedef struct tagCAFLT { ULONG cElems; FLOAT *pElems; } CAFLT;
typedef struct tagCADBL { ULONG cElems; DOUBLE *pElems; } CADBL;
typedef struct tagCABOOL { ULONG cElems; VARIANT_BOOL *pElems; } CABOOL;
typedef struct tagCASCODE { ULONG cElems; SCODE *pElems; } CASCODE;
typedef struct tagCACY { ULONG cElems; CY *pElems; } CACY;
typedef struct tagCADATE { ULONG cElems; DATE *pElems; } CADATE;
typedef struct tagCAFILETIME { ULONG cElems; FILETIME *pElems; } CAFILETIME;
typedef struct tagCACLSID { ULONG cElems; CLSID *pElems; } CACLSID;
typedef struct tagCACLIPDATA { ULONG cElems; CLIPDATA *pElems; } CACLIPDATA;
typedef struct tagCABSTR { ULONG cElems; BSTR *pElems; } CABSTR;
typedef struct tagCABSTRBLOB { ULONG cElems; BSTRBLOB *pElems; } CABSTRBLOB;
typedef struct tagCALPSTR { ULONG cElems; LPSTR *pElems; } CALPSTR;
typedef struct tagCALPWSTR { ULONG cElems; LPWSTR *pElems; } CALPWSTR;
typedef struct tagCAPROPVARIANT { ULONG cElems; PROPVARIANT *pElems; } CAPROPVARIANT;
struct tagPROPVARIANT {
  VARTYPE vt;
  WORD wReserved1;
  WORD wReserved2;
  WORD wReserved3;
  union {
    CHAR cVal;
    UCHAR bVal;
    SHORT iVal;
    USHORT uiVal;
    LONG lVal;
    ULONG ulVal;
    INT intVal;
    UINT uintVal;
    LARGE_INTEGER hVal;
    ULARGE_INTEGER uhVal;
    FLOAT fltVal;
    DOUBLE dblVal;
    VARIANT_BOOL boolVal;
    VARIANT_BOOL __OBSOLETE__VARIANT_BOOL;
    SCODE scode;
    CY cyVal;
    DATE date;
    FILETIME filetime;
    CLSID *puuid;
    CLIPDATA *pclipdata;
    BSTR bstrVal;
    BSTRBLOB bstrblobVal;
    BLOB blob;
    LPSTR pszVal;
    LPWSTR pwszVal;
    IUnknown *punkVal;
    IDispatch *pdispVal;
    IStream *pStream;
    IStorage *pStorage;
    LPVERSIONEDSTREAM pVersionedStream;
    LPSAFEARRAY parray;
    CAC cac;
    CAUB caub;
    CAI cai;
    CAUI caui;
    CAL cal;
    CAUL caul;
    CAH cah;
    CAUH cauh;
    CAFLT caflt;
    CADBL cadbl;
    CABOOL cabool;
    CASCODE cascode;
    CACY cacy;
    CADATE cadate;
    CAFILETIME cafiletime;
    CACLSID cauuid;
    CACLIPDATA caclipdata;
    CABSTR cabstr;
    CABSTRBLOB cabstrblob;
    CALPSTR calpstr;
    CALPWSTR calpwstr;
    CAPROPVARIANT capropvar;
    CHAR *pcVal;
    UCHAR *pbVal;
    SHORT *piVal;
    USHORT *puiVal;
    LONG *plVal;
    ULONG *pulVal;
    INT *pintVal;
    UINT *puintVal;
    FLOAT *pfltVal;
    DOUBLE *pdblVal;
    VARIANT_BOOL *pboolVal;
    DECIMAL *pdecVal;
    SCODE *pscode;
    CY *pcyVal;
    DATE *pdate;
    BSTR *pbstrVal;
    IUnknown *ppunkVal;
    IDispatch *ppdispVal;
    LPSAFEARRAY *pparray;
    PROPVARIANT *pvarVal;
  };
};
typedef PROPVARIANT *LPPROPVARIANT;
typedef struct _SHELLEXECUTEINFOW {
  DWORD cbSize;
  ULONG fMask;
  HWND hwnd;
  LPCWSTR lpVerb;
  LPCWSTR lpFile;
  LPCWSTR lpParameters;
  LPCWSTR lpDirectory;
  int nShow;
  HINSTANCE hInstApp;
  LPVOID lpIDList;
  LPCWSTR lpClass;
  HKEY hkeyClass;
  DWORD dwHotKey;
  union {
    HANDLE hIcon;
    HANDLE hMonitor;
  };
  HANDLE hProcess;
} SHELLEXECUTEINFOW;
typedef SHELLEXECUTEINFOW *LPSHELLEXECUTEINFOW;
typedef struct _STRRET {
  UINT uType;
  union {
    LPWSTR pOleStr;
    UINT uOffset;
    CHAR cStr[260];
  };
} STRRET;
typedef STRRET *LPSTRRET;
typedef struct _STYLEBUFW {
  DWORD dwStyle;
  WCHAR szDescription[32];
} STYLEBUFW;
typedef STYLEBUFW *LPSTYLEBUFW;
typedef struct tagTIMECAPS {
  UINT wPeriodMin;
  UINT wPeriodMax;
} TIMECAPS;
typedef TIMECAPS *LPTIMECAPS;
typedef struct tagWAVEFILTER {
  DWORD cbStruct;
  DWORD dwFilterTag;
  DWORD fdwFilter;
  DWORD dwReserved[5];
} WAVEFILTER;
typedef WAVEFILTER *LPWAVEFILTER;
typedef enum _WSACOMPLETIONTYPE {
  NSP_NOTIFY_IMMEDIATELY = 0,
  NSP_NOTIFY_HWND = 1,
  NSP_NOTIFY_EVENT = 2,
  NSP_NOTIFY_PORT = 3,
  NSP_NOTIFY_APC = 4
} WSACOMPLETIONTYPE;
typedef struct _WSACOMPLETION {
  WSACOMPLETIONTYPE Type;
  union {
    struct {
      HWND hWnd;
      UINT uMsg;
      WPARAM context;
    } WindowMessage;
    struct {
      LPWSAOVERLAPPED lpOverlapped;
    } Event;
    struct {
      LPWSAOVERLAPPED lpOverlapped;
      LPWSAOVERLAPPED_COMPLETION_ROUTINE lpfnCompletionProc;
    } Apc;
    struct {
      LPWSAOVERLAPPED lpOverlapped;
      HANDLE hPort;
      ULONG_PTR Key;
    } Port;
  } Parameters;
} WSACOMPLETION;
typedef WSACOMPLETION *LPWSACOMPLETION;
typedef struct _WSANETWORKEVENTS {
  LONG lNetworkEvents;
  int iErrorCode[10];
} WSANETWORKEVENTS;
typedef WSANETWORKEVENTS *LPWSANETWORKEVENTS;
typedef struct _CREDENTIAL_ATTRIBUTEW {
  LPWSTR Keyword;
  DWORD Flags;
  DWORD ValueSize;
  LPBYTE Value;
} CREDENTIAL_ATTRIBUTEW;
typedef CREDENTIAL_ATTRIBUTEW *PCREDENTIAL_ATTRIBUTEW;
typedef struct _CREDENTIALW {
  DWORD Flags;
  DWORD Type;
  LPWSTR TargetName;
  LPWSTR Comment;
  FILETIME LastWritten;
  DWORD CredentialBlobSize;
  LPBYTE CredentialBlob;
  DWORD Persist;
  DWORD AttributeCount;
  PCREDENTIAL_ATTRIBUTEW Attributes;
  LPWSTR TargetAlias;
  LPWSTR UserName;
} CREDENTIALW;
typedef CREDENTIALW *PCREDENTIALW;
typedef struct tagPOINTS {
  SHORT x;
  SHORT y;
} POINTS;
typedef struct _GESTUREINFO {
  UINT cbSize;
  DWORD dwFlags;
  DWORD dwID;
  HWND hwndTarget;
  POINTS ptsLocation;
  DWORD dwInstanceID;
  DWORD dwSequenceID;
  ULONGLONG ullArguments;
  UINT cbExtraArgs;
} GESTUREINFO;
typedef GESTUREINFO *PGESTUREINFO;
typedef struct _NOTIFYICONDATAW {
  DWORD cbSize;
  HWND hWnd;
  UINT uID;
  UINT uFlags;
  UINT uCallbackMessage;
  HICON hIcon;
  WCHAR szTip[128];
  DWORD dwState;
  DWORD dwStateMask;
  WCHAR szInfo[256];
  union {
    UINT uTimeout;
    UINT uVersion;
  };
  WCHAR szInfoTitle[64];
  DWORD dwInfoFlags;
  GUID guidItem;
  HICON hBalloonIcon;
} NOTIFYICONDATAW;
typedef NOTIFYICONDATAW *PNOTIFYICONDATAW;
typedef struct _SID_IDENTIFIER_AUTHORITY {
  BYTE Value[6];
} SID_IDENTIFIER_AUTHORITY;
typedef struct _SID {
  BYTE Revision;
  BYTE SubAuthorityCount;
  SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
  DWORD SubAuthority[1];
} SID;
typedef SID *PSID;
typedef struct _ACL {
  BYTE AclRevision;
  BYTE Sbz1;
  WORD AclSize;
  WORD AceCount;
  WORD Sbz2;
} ACL;
typedef ACL *PACL;
typedef struct _SECURITY_DESCRIPTOR {
  BYTE Revision;
  BYTE Sbz1;
  SECURITY_DESCRIPTOR_CONTROL Control;
  PSID Owner;
  PSID Group;
  PACL Sacl;
  PACL Dacl;
} SECURITY_DESCRIPTOR;
typedef SECURITY_DESCRIPTOR *PSECURITY_DESCRIPTOR;
typedef struct _TRIVERTEX {
  LONG x;
  LONG y;
  COLOR16 Red;
  COLOR16 Green;
  COLOR16 Blue;
  COLOR16 Alpha;
} TRIVERTEX;
typedef TRIVERTEX *PTRIVERTEX;
typedef struct IDataObject IDataObject;
typedef IDataObject *LPDATAOBJECT;
typedef struct IDropSource IDropSource;
typedef IDropSource *LPDROPSOURCE;
typedef struct IDropTarget IDropTarget;
typedef IDropTarget *LPDROPTARGET;
typedef struct IConnectionPoint IConnectionPoint;
typedef IConnectionPoint *LPIConnectionPoint;

#endif /* DEVKIT_WINCE_TYPES_H */
"""
