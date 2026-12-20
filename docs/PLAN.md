# Tradewinds 2 to Android ARM64 by Static Recompilation (Option A1)

Status: approved architecture, M0 feasibility gate **PASSED** (`99.530%` full `.text`, `99.940%` game code).
Supersedes the initial dual-module (`Tradewinds2.exe` + `gd204.dll`) proposal and the earlier clean-room asset-reader roadmap.

Date: 2026-12-20

---

## 1. Objective

One ARM64 APK, built by CI, that installs and plays *Tradewinds 2* (Sandlot Games, 2005) with no import step and no runtime x86 emulation layer.

Hard constraints, all testable on the artifact:

| Constraint | Test |
|---|---|
| No emulator | `.so` exports no interpreter loop; no Wine, Box64, QEMU, X server, or container image in the APK |
| No x86 decoder at runtime | decoding happens at build time only; the shipped binary cannot decode x86 |
| Standalone | install, tap, play; no `adb push`, no file picker, no first-run download, no `INTERNET` permission |
| CI-built | GitHub Actions produces the debug artifact and a signed release on tag |
| ARM64 | `arm64-v8a`, NDK clang, minSdk 21 |

Non-goals: modding support; 32-bit `armeabi-v7a` (incompatible with a contiguous 4 GB `PROT_NONE` guest address-space reservation on 32-bit user VA); recompiling `gd204.dll`, `bass.dll`, or `Tradewinds2.dll`.

---

## 2. Route & Verified Binary Facts (M0 Census)

Translate **only `Tradewinds2.exe`** ahead of time from x86 to C, and link it against native C++17 shims for **GapiDraw36** (the 36 imported `gd204.dll` methods), **BASS12** (the 12 imported `BASS.dll` functions), and Win32 (`KERNEL32`, `USER32`, `GDI32`, `SHELL32`).

Target binary verified by `tools/m0_census.py`:

| Property | Verified Value |
|---|---|
| Target image | `Tradewinds2.exe` (591,534 bytes, MSVC 7.1 / Linker 7.10, no `.reloc`) |
| SHA-256 | `7ebe847a54f3bf6fcb1353b0df77aaf329f4c7267488ac2769b0420ec0750796` |
| PE `AddressOfEntryPoint` | `0x00491000` (`.garr` GameHouse DRM stub: `push 0x491080; call [mainDLLInit]`) |
| **Real OEP** | **`0x0045CABE`** (`WinMainCRTStartup`, recovered via `.lock` key `0x7D7F7B7D ^ 0x7D3AB1C3`) |
| `.text` section | `0x00401000..0x00470A9A` (457,370 bytes, **unencrypted plaintext**) |
| Code discovery (M0) | **99.940%** of game code (`0x401000..0x45B5F0`), **99.530%** of full `.text` (130,900 insns, 24 jump tables, 2 index tables) |
| Import surface | `KERNEL32` 91, `USER32` 32, `GDI32` 1 (`GetDeviceCaps`), `SHELL32` 1 (`ShellExecuteExA`), `gd204` 36 (75 call sites), `BASS` 12 |

Four decisive findings from M0 shaped this plan:

1. **Skip `.garr` and `Tradewinds2.dll` completely.** The PE header entry point (`0x491000`) only calls `Tradewinds2.dll!mainDLLInit`, which never returns — it XOR-decrypts the real OEP and executes `jmp edi`. Stubbing `mainDLLInit` would crash. Starting execution and code discovery directly at **`0x0045CABE`** deletes the DRM and `WININET` surface cleanly.
2. **Do NOT recompile `gd204.dll`.** `Tradewinds2.exe` only calls **36** C++ methods across 4 classes (`CGapiSurface` 14, `CGapiDisplay` 13, `CGapiTimer` 4, `CGapiInput` 5) at 75 call sites. It wraps `CGapiSurface*` opaquely at `[this + 0x18]` and overrides only a single virtual destructor (`0x47656C[0] = 0x4564F0`). Shimming those 36 methods natively cuts code to recompile by 42% (dropping 331 KB of `gd204.dll` `.text`) and eliminates DirectDraw7 COM, GDI32 DIBs, OLE32/OLEAUT32 (`OleLoadPicture`), WINMM, and 86 Win32 imports.
3. **The game is two-threaded.** `CGapiApplication::Run()` spawns a worker thread via `_beginthreadex`/`CreateThread` (`0x45B4AA`, resumed at `0x45B50B`) running the frame loop (`0x45A8F0`), while the main thread pumps Windows messages via `MsgWaitForMultipleObjects` (`0x45B535`). The runtime must therefore be multi-thread safe from day one.
4. **Why static recompilation still beats clean-room even though the XML cipher is solved.** Inspection of `0x459D90` and `0x4754F0` solved the `TW2_00.data` cipher (`(byte - key[i % 20]) & 0xFF`, `key = "klxd8794lkds87934poi"`), decoding all 25/25 XML files (1.93 MB) to 100% ASCII. However, those tables drive ~1,518 compiled C++ game functions (~370 KB) implementing three custom XML engines (`scenes.txt`: 618 tags; `tasks.txt`: 110 variable/filter quests; `panels*.txt`: 343 UI tags) plus combat, economy, and saves. Static recompilation delivers 100% gameplay parity in weeks rather than months.

---

## 3. Architecture

```
build time (host / CI, Python)
  Tradewinds2.exe (sha256-pinned, real OEP 0x0045CABE)
    --> PE parse + recursive descent + FuncInfo EH + jump tables
    --> Capstone x86 -> C lifter (~20 deterministic .c TUs)
    --> import manifest verification

runtime (Android ARM64, NativeActivity)
  +----------------------------------------------------------+
  | Translated Tradewinds2.exe (C, compiled by NDK clang)    |
  |  - Signature: void sub_XXXXXX(CpuContext* ctx)           |
  |  - Memory: 4 GB PROT_NONE mmap arena (g_arena + addr)    |
  |  - Original PE image mapped read-only at base 0x00400000 |
  +----------------------------------------------------------+
  | Native Shims (C++17)                                     |
  |  - GapiDraw36: CGapiSurface / Display / Timer / Input    |
  |      (stb_image + RGBA/RGB565 software blitter)          |
  |  - BASS12: stb_vorbis + miniaudio (OpenSL ES / AAudio)   |
  |  - Win32: kernel32 (91), user32 (32), GetDeviceCaps (1), |
  |      ShellExecuteExA (1), 2-thread runtime + sandbox VFS |
  +----------------------------------------------------------+
  | Platform Shell (NativeActivity, EGL/GLES2, touch/vkeys)  |
  +----------------------------------------------------------+
```

Core design rules:

- **4 GB virtual arena (`g_arena + guest_addr`):** Reserved via `mmap(NULL, 1ULL << 32, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)` with committed regions (`mprotect`) for the PE image (`0x00400000`), guest stacks, and guest heap. Guest code never relies on fixed host address `0x400000` (PIE/ASLR safe on Android ARM64).
- **Per-thread `CpuContext*`:** Every translated function receives `CpuContext* ctx` (held in a callee-saved ARM64 register alongside `uint8_t* g_arena`), giving each thread isolated `eax..edi`, `esp`, `ebp`, flags, x87 stack (`double st[8]`, `top`, `cw`, `sw`), `fs:[0]` SEH head, and `lastError`.
- **Read-only image bytes:** Original PE bytes remain mapped at `g_arena + 0x00400000` for constant data, strings, vtables, and any self-reads. No executable guest pages exist (W^X clean).
- **No runtime decoder:** Any unresolved jump or indirect call target faults with a diagnostic naming the guest VA. No interpreter ships.
- **Lifter in Python (`pefile` + `capstone`):** Lifts 130,900 instructions in seconds; deterministic output split into ~20 `.c` translation units for parallel compilation and `ccache` hits.

---

## 4. Component Specifications

### 4.1 Lifter (`tools/lift.py`)

- Hash-pinned to `Tradewinds2.exe` SHA-256 (`7ebe847a54f3bf6f...`).
- Code discovery reuses the M0 algorithm (`tools/m0_census.py`): real OEP `0x0045CABE`, `.rdata`/`.data` code pointers, MSVC 7.1 `FuncInfo` EH tables (`784` records, `2,398` unwind funclets), EH stubs (`637`), and switch jump/index tables (`24` jump tables, `2` byte-index tables). No Ghidra/IDA dependency is needed in CI.
- Indirect calls (`662` sites, mostly C++ vtables) and virtual tail-jumps (`16` sites) dispatch through a static guest-VA switch/hash table (`dispatch(ctx, target_va)`).
- Semantics verified by M0 ISA census:
  1. **32-bit wraparound arithmetic & flags:** exact `CF`, `ZF`, `SF`, `OF`, `PF` (especially for `adc`/`sbb`, `mul`/`imul`/`div`/`idiv`, shifts/rotates, and `neg; sbb; inc` idioms).
  2. **x87 using native ARM64 IEEE 754 `double`:** Windows MSVC 7.1 CRT sets the x87 FPU control word to **53-bit double precision** (not 80-bit extended). M0 confirmed only `2,630` x87 instructions across `35` mnemonics, only `3` `tbyte` loads (all inside CRT `strtod` at `0x465E46–0x465E6B`, zero in game code), and only `fsqrt` (11), `fsin` (4), `fldcw` (2), `frndint` (1). Native `double` is both faster and faithful to Windows MSVC behavior.
  3. **CRT SSE2 / `cpuid`:** M0 found `25` SSE2/MMX instructions (`0x45C710–0x460DA6`) and `2` `cpuid` instructions (`0x460D98`, `0x460DAB`), all in CRT `__sse2_available` detection. Returning SSE2=0 from `cpuid` cleanly routes CRT through its scalar paths (with the 25 ops lifted or trapped safely).
  4. **String ops (`85` sites):** `rep movsd` (40), `rep movsb` (21), `rep stosd` (14), `rep stosb` (5), `repne scasb` (3), `repe cmpsb` (2), honouring `DF`.
  5. **SEH (`fs:[0]`):** M0 confirmed `2,522` `fs:[0]` accesses across MSVC `/EHsc` prologues/epilogues, **`0` C++ `try/catch` blocks**, and `0` direct game callers of `_CxxThrowException`. Maintaining `ctx->fs0` satisfies all normal execution without needing full C++ exception unwinding; `RaiseException` logs diagnostics and aborts.

### 4.2 Native GapiDraw36 Shim (`app/src/main/cpp/gapidraw_shim.*`)

Replaces `gd204.dll` completely by implementing the 36 imported `__thiscall` methods:

- **`CGapiSurface` (14 methods, guest object size `0x50` bytes):** stores a native handle ID in guest object bytes `[this + 4]` (preserving `[this + 0]` vtable pointer). Backed by an RGBA32 (or RGB565-quantized where needed) pixel buffer:
  - `CreateSurface(flags, w, h)` (`0x101`) and `CreateSurface(flags, ptr, size)` (`0x100`, decoded via vendored `stb_image.h`).
  - `SetClipper`, `SetColorKey`, `GetWidth`, `GetHeight`, `GetPixel`, `SetPixel`, `FillRect`, `BltFast`, `AlphaBltFast`, `Blt`.
  - Returns exact GapiDraw `HRESULT`s (`GD_OK = 0`, `GDERR_*` matching checks at `0x456963`).
- **`CGapiDisplay` (13 methods):** `OpenDisplay` (800×600 logical framebuffer), `CloseDisplay`, `SetDisplayMode`, `GetBackBuffer` (binds backbuffer handle into guest `CGapiSurface`), `Flip` (publishes frame to GLES2 texture upload), `GetHWStatus`, `SurfacesAreLost` (returns `0`), `RestoreAllVideoSurfaces`, `SuspendDisplay`, `ResumeDisplay`, `DeviceToLogical`.
- **`CGapiTimer` (4 methods):** `StartTimer(fps)` and `WaitForNextFrame()` using `clock_gettime(CLOCK_MONOTONIC)` + `nanosleep`.
- **`CGapiInput` (5 methods, guest object size `0x4` bytes):** `OpenInput`, `CloseInput`, `GetKeyList`.

Bitmap fonts (`assets/xml/fonts.txt`: `ramseyplus-*.jpg` + `-alpha.png` + `.fm`) are rendered by `Tradewinds2.exe` itself through `CGapiSurface` blits — no GDI font rasterizer is needed.

### 4.3 Win32 & 2-Thread Runtime (`app/src/main/cpp/win32_shim.*`)

- **Threading & Sync:** Real `std::thread` for `CreateThread` (`CREATE_SUSPENDED` + `ResumeThread`), real `std::mutex` for `CRITICAL_SECTION`, condition-variable `Event` for `CreateEventA`/`SetEvent`/`ResetEvent`/`WaitForSingleObject`, and `MsgWaitForMultipleObjects` waking on either the exit event or queued `MSG` items. Per-thread `TlsAlloc`/`TlsGetValue`/`TlsSetValue`/`TlsFree` for MSVC `LIBCMT`.
- **Memory:** Thread-safe allocator over the 4 GB guest arena backing `VirtualAlloc`/`VirtualFree`/`VirtualProtect`/`VirtualQuery`, `HeapCreate`/`HeapDestroy`/`HeapAlloc`/`HeapReAlloc`/`HeapFree`/`HeapSize`.
- **File I/O (`CreateFileA`, `ReadFile`, `WriteFile`, `SetFilePointer`, `SetEndOfFile`, `FindFirstFileA`/`FindNextFileA`/`FindClose`):** Virtualized over bundled APK assets (`TW2_00.data`, `TW2_01.data`, `default_settings.dat` — 20 bytes / 5 dwords: `0.75f, 1.0f, 128, 1, 0`) for read-only game files, and Android internal/external app files dir for writes (settings & `.sav` saves).
- **Locale/CRT boilerplate:** Minimal C-locale implementations for `CompareStringA`/`W`, `GetStringTypeA`/`W`, `LCMapStringA`/`W`, `GetCPInfo`, `GetACP`, `GetOEMCP`, `GetLocaleInfoA`, `GetTimeZoneInformation`, `MultiByteToWideChar`, `WideCharToMultiByte`, `GetVersionExA`, `GetModuleHandleA`, `GetModuleFileNameA`, `GetCommandLineA`, `GetStartupInfoA`.
- **USER32 (32 imports):** Virtual `HWND` + `WNDCLASSA` registry + thread-safe `MSG` queue (`PeekMessageA`, `TranslateMessage`, `DispatchMessageA`, `PostMessageA`, `PostQuitMessage`, `DefWindowProcA`, `GetCursorPos`, `ScreenToClient`, `GetSystemMetrics`).
- **GDI32 (1 import) & SHELL32 (1 import):** `GetDeviceCaps` (returns 32 bpp / 96 dpi), `ShellExecuteExA` (no-op / log).

### 4.4 Audio (`app/src/main/cpp/bass_shim.*`)

Implements all 12 `BASS.dll` imports (`BASS_Init`, `BASS_Free`, `BASS_SampleLoad`, `BASS_SampleGetChannel`, `BASS_SampleFree`, `BASS_StreamCreateFileUser`, `BASS_StreamFree`, `BASS_ChannelPlay`, `BASS_ChannelStop`, `BASS_ChannelIsActive`, `BASS_ChannelSetAttributes`, `BASS_ErrorGetCode`):

- **`stb_vorbis`** decoding the 65 OGG files via the guest VFS callback passed to `BASS_StreamCreateFileUser` (calling back into lifted guest code via `dispatch(ctx, cb_va)`).
- **`miniaudio`** single-header output backend, which automatically selects **OpenSL ES** on API 21–25 and **AAudio** on API 26+, satisfying `minSdk 21` cleanly without API-level conflicts.

### 4.5 Platform Shell (`app/src/main/cpp/main.cpp`)

- Pure-NDK `NativeActivity`, EGL/GLES2, landscape, 800×600 4:3 letterboxed quad (optional stretch toggle).
- Touch events mapped to logical 800×600 coordinates and posted as `WM_MOUSEMOVE` / `WM_LBUTTONDOWN` / `WM_LBUTTONUP` (plus right-click gesture/toggle and hotkey bar from `help/controls.htm`).
- In-app alphanumeric overlay keyboard for captain/ship naming (no Java/JNI IME needed).

---

## 5. Milestones

| # | Milestone | Accept When | Status / Gate |
|---|---|---|---|
| **M0** | Feasibility census | `tools/m0_census.py` pins `Tradewinds2.exe` SHA-256, verifies ≥ 99.5% `.text` coverage from real OEP `0x0045CABE`, audits `gd204` opacity & EH `try/catch` count | **PASSED** (`99.530%` total, `99.940%` game) |
| **M1** | Lifter v1 | `tools/lift.py` lifts full `Tradewinds2.exe` into ~20 deterministic `.c` TUs; compiles cleanly with host & NDK ARM64 clang; reaches `0x0045CABE` and faults cleanly on first unimplemented import | Next |
| **M2** | CPU semantics | Host x86 fixture suite (flags, `adc`/`sbb`, `mul`/`div`, shifts, native-`double` x87, `rep*`, `fs:[0]`, indirect dispatch) passes bit-for-bit against x86 oracle | Correctness gate |
| **M3** | Arena + Win32 + 2-Thread | Guest boots `WinMainCRTStartup` → `WinMain` → `CGapiApplication::Run`, spawns worker thread, pumps messages for 10 s without fault | |
| **M4** | Native GapiDraw36 & First Frame | All 36 `gd204` methods implemented; splash screen and main menu render accurately on ARM64 device | Visual gate |
| **M5** | Input & Virtual Keyboard | Touch navigation, hotkeys, and captain/ship name entry start a new game | |
| **M6** | Native BASS12 Audio | Music & SFX play via `miniaudio` + `stb_vorbis`; volumes obey `default_settings.dat` | |
| **M7** | Gameplay Parity | Sail between two ports, trade cargo, complete a task, win a sea battle, save, relaunch, resume | Ship gate |
| **M8** | Hardening & CI Release | 30 min soak test at 60 fps; airplane-mode standalone check; CI debug + signed tag release APK | Release |

---

## 6. CI & Build Plumbing

- [CMakeLists.txt](../app/src/main/cpp/CMakeLists.txt): enables both `C` and `CXX` (`project(tw2 C CXX)`) to compile generated `.c` translation units alongside C++17 shims.
- [app/build.gradle](../app/build.gradle): targets `arm64-v8a` and stages `*.data` plus `default_settings.dat` from `-Ptw2DataDir` with `noCompress 'data', 'dat'`.
- [.github/workflows/build-apk.yml](../.github/workflows/build-apk.yml): runs host parser check (`tools/build_host.sh`), optional M0 census & lifter when `TW2_DATA_URL` secret is supplied (with `ccache` caching for generated `.c` TUs), and builds/uploads debug and signed release APKs.

---

## 7. Risks & Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Indirect call / virtual tail-jump lands on unseeded address | runtime trap | M0 already hit `99.940%` game coverage; dispatch table logs exact guest VA & caller; add any discovered edge target to lifter seeds |
| Subtle x86 flag or `rep`/shift edge bug | silent economy/combat drift | M2 host fixture suite comparing lifted C vs x86 oracle on every CI run |
| `CGapiSurface` pixel format / colorkey mismatch | wrong colors or missing transparency | Verify exact color format in `0x456540` byte-swap and `AlphaBltFast`/`BltFast` flags against PC reference screenshots |
| `BASS_StreamCreateFileUser` guest callback re-entrancy | audio deadlock or crash | Invoke guest VFS callbacks with a dedicated audio-thread `CpuContext` and thread-safe pack reader |
| Generated C compile time (~20–35 MB across ~20 TUs) | slow CI | Deterministic TU splitting + `ccache` + pinned NDK clang (`26.1.10909125`) |
| Redistribution of translated engine | legal | Build from user-owned copy via CI secret; never commit `*.exe`, `*.dll`, `*.data`, or generated C |
