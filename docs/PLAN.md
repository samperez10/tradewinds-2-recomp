# Tradewinds 2 to Android ARM64 by static recompilation

Status: proposal, pending external review. Supersedes the earlier asset-reader
milestone as the shipping route; that code remains as a diagnostic tool.

Date: 2026-12-20

---

## 1. Objective

One APK, built by CI, that installs and plays Tradewinds 2 with no import step
and no emulation layer.

Hard constraints, all testable on the artifact:

| Constraint | Test |
|---|---|
| No emulator | `.so` exports no interpreter loop; no Wine, Box64, QEMU, X server, or container image in the APK |
| No x86 decoder at runtime | decoding happens at build time only; the shipped binary cannot decode x86 |
| Standalone | install, tap, play; no `adb push`, no file picker, no first-run download, no `INTERNET` permission |
| CI-built | GitHub Actions produces the debug artifact and a signed release on tag |
| ARM64 | `arm64-v8a`, NDK clang, minSdk 21 |

Non-goals: modding support; save compatibility with the desktop build (it comes
free, but is not a requirement); 32-bit ARM initially (add later by compiling the
same C for `armeabi-v7a`).

## 2. Route and what it retires

Translate the original machine code ahead of time and reunite it with a native
Windows shim. This is what `eendor/bookworm-adventures-android-recomp` does for a
comparable PopCap title: IDA listing, Capstone lifting, C backend, Rust Win32
runtime, NDK. That repository carries no licence, so nothing is copied; only the
technique is adopted.

The import census of the retail files:

| Module | Size | Imports that must be satisfied |
|---|---|---|
| `Tradewinds2.exe` | 591,534 | kernel32 91, user32 32, gdi32 1 (`GetDeviceCaps`), shell32 1 (`ShellExecuteExA`), gd204 36, BASS 12, `mainDLLInit` 1 |
| `gd204.dll` | 409,600 | DDRAW 1 (`DirectDrawCreateEx`), kernel32 69, user32 17, gdi32 7, winmm 3, ole32 1, oleaut32 1 |
| `Tradewinds2.dll` | 37,376 | copy protection; entry point is a single export |

Three consequences:

1. The content cipher stops mattering. The 25 text tables could not be decoded
   (entropy 6.5 to 6.7, no XOR, linear or periodic key). The recompiled original
   decodes them itself. The only unbounded unknown in the project is deleted
   rather than solved.
2. Copy protection is one function. `mainDLLInit` can be stubbed, and
   `LoadLibraryA`/`GetProcAddress` for that module intercepted. The earlier
   `WININET` phone-home risk disappears.
3. GapiDraw is a software blitter. It reaches DirectDraw through exactly one
   entry point and writes pixels itself via `SetPixels`/`GetBuffer`, then calls
   `Flip`. The graphics layer is therefore a small DirectDraw stub plus one
   texture upload per frame, not a DirectDraw implementation, and there is no
   Direct3D at all.

The recompilation target is 1.0 MB of x86 across two modules. The reference
project's engine image was 4.7 MB.

What this route costs: the APK carries the original engine logic in translated
form, the port is not modifiable, and debugging happens at guest-instruction
granularity. If the goal is a legally clean reimplementation, this is the wrong
plan; section 11 explains why the alternative is worse.

## 3. Architecture

```
build time (host)
  Tradewinds2.exe --+
  gd204.dll       --+--> PE parse -> code discovery -> Capstone -> IR -> C
                      -> import table -> shim signature manifest

runtime (device)
  +---------------------------------------------+
  | translated guest code (C, compiled by NDK)  |  exe + gd204, one address space
  +---------------------------------------------+
  | shim: kernel32 user32 gdi32 winmm ole32     |  C++17, enumerable per import
  |       oleaut32 shell32 + DirectDraw stub    |
  +---------------------------------------------+
  | platform: NativeActivity, EGL/GLES2,        |
  |           touch input, miniaudio + vorbis    |
  +---------------------------------------------+
```

Design rules, each a decision a reviewer should be able to challenge:

- Guest memory is a reserved 32-bit arena. Images are mapped at their preferred
  bases, `0x400000` for the exe and `0x10000000` for gd204, so absolute addresses
  and vtables inside the code stay valid without relocation. The arena is an
  `mmap` reserve plus committed regions; access goes through bounds-checked
  accessors in debug builds and direct pointers in release.
- The original image bytes stay mapped read-only as data. If the copy protection
  or CRT performs a self-CRC over its own image, it passes. Translated code never
  executes from that memory, so there is no W^X problem on Android.
- No decoder ships. Any target the lifter could not resolve is a build error, not
  a runtime interpreter. A debug-only interpreter behind `-DTW2_INTERP` is
  allowed and never released.
- Lifter language is Python (`pefile` plus `capstone`, both already available
  here), emitting C. It runs offline, and throughput does not matter for 1 MB.
  This diverges from the reference project's Rust on purpose: CI needs only
  `pip install capstone`, and the lifter can be developed in this environment.
- Runtime shim is C++17, matching the existing repository, so CI, CMake and the
  NativeActivity shell are reused unchanged.

## 4. Component specifications

### 4.1 Lifter

Inputs are hash-pinned to the exact bytes in the archive item, so version drift
fails the build instead of producing silent corruption.

Code discovery is the highest-risk part. i386 PE has no unwind tables, so
boundaries come from: the PE entry point; all 239 gd204 exports; the 36 resolved
import thunks used by the exe; relocation entries; direct `call`/`jmp` immediates
found during recursive descent; and jump tables recovered from
`mov reg,[table+idx*4]` followed by `jmp reg`. As a cross-check, run Ghidra
headless (free) or an IDA listing in CI purely to produce a function-start set,
and diff it against ours. Any function present in one set and absent from the
other is a build warning that a human resolves.

Per-function codegen: guest `eax..edi`, `eip` and `flags` become locals; each
instruction becomes straight-line C; memory access goes through `g_rd32` and
`g_wr32`; imports become `imp_kernel32_CreateFileA(...)`. Control flow becomes C
labels and `goto`. Indirect calls go through a dispatch table keyed by guest
address.

Semantics that must be exact, in priority order:

1. 32-bit wraparound arithmetic and flags. `adc`/`sbb` chains depend on CF;
   `mul`/`div` and shifts set flags differently from their high-level
   equivalents.
2. x87 at 80-bit precision. aarch64 `long double` is IEEE binary128, not x87
   extended, so a software 80-bit type (64-bit mantissa, 15-bit exponent) is
   required, or the precision drift must be documented. The original is MSVC
   2005 i386 and uses `fild`, `fmul`, `fstp` throughout the economy and combat
   math.
3. String operations honouring DF, including `rep movs`, `stos` and `scas`.
4. SEH: a fake TIB with an `fs:[0]` exception chain. The pack parser prologue
   already shows this shape (it pushes a handler address then stores `esp` into
   `fs:[0]`), and `RaiseException` is imported.
5. TLS if the CRT uses it, plus `__security_cookie` handling.

### 4.2 Shim surface

Enumerated, not estimated. The 91 plus 69 kernel32 imports split as:

- CRT and locale boilerplate (`CompareStringA`, `GetStringTypeA`/`W`, `GetCPInfo`,
  `GetACP`, `GetOEMCP`, `GetLocaleInfoA`, `GetTimeZoneInformation`, `MulDiv`).
  Map to C locale semantics. `CompareStringA` needs care because sorts affect
  menu order.
- Memory (`VirtualAlloc`, `HeapAlloc`, `GlobalAlloc`/`GlobalLock`): one
  bump/free-list heap over the arena, honouring the `PAGE_*` flags the game asks
  for.
- File I/O (`CreateFileA`, `ReadFile`, `WriteFile`, `SetFilePointer`,
  `FindFirstFileA`): rooted in the app sandbox, so saves work by construction.
- Time (`timeGetTime`, `QueryPerformanceCounter`, `GetTickCount`, `Sleep`):
  `clock_gettime`. Frame pacing runs through `CGapiTimer`, which uses
  `timeGetTime`, so this is gameplay-visible.
- Sync and threads (`InitializeCriticalSection`, `InterlockedExchange`): the guest
  is single-threaded, so mutexes are assertions.
- user32 (32 imports): a virtual `HWND`, class registration, and
  `PeekMessage`/`DispatchMessage` driving a synthesized queue from touch events.
  No real windows exist.
- gdi32: `CreateDIBSection` returns guest memory, which is how gd204 rasterises
  font glyphs, plus `SelectObject` and `GetDeviceCaps`.
- ole32 and oleaut32: `CreateStreamOnHGlobal` over guest memory, and
  `OleLoadPicture` decoding JPEG through stb_image into a DIB.
- shell32: `ShellExecuteExA` becomes a no-op, or an Android intent to the bundled
  help.

### 4.3 GapiDraw and DirectDraw

`DirectDrawCreateEx` returns our `IDirectDraw7`; GapiDraw then locks surfaces and
software-blits. Slots to implement, confirmed by the M0 census: `SetCooperativeLevel`,
`SetDisplayMode`, `CreateSurface`, `RestoreDisplayMode`, `GetDisplayMode`,
`CreateClipper`; and on the surface `Lock`, `Unlock`, `Blt`, `BltFast`, `Flip`,
`GetAttachedSurface`, `SetClipper`, `GetSurfaceDesc`, `SetColorKey`, `IsLost`,
`Restore`, `GetDC` and `ReleaseDC`.

Present path: after `Flip`, upload the locked back buffer to a GLES2 texture with
`glTexSubImage2D` restricted to the dirty rectangle, then draw one full-screen
quad preserving the original aspect ratio. At 800x600x4 that is 1.9 MB per full
frame, trivial for any SoC shipped since 2016.

Because GapiDraw does its own blending (`_GDALPHABLTFX`, and the asset packs carry
separate JPG bases plus `-alpha.png` masks), visuals come out pixel-identical
without us implementing blend modes.

### 4.4 Audio

Twelve BASS functions: `BASS_Init`, `BASS_Free`, `BASS_SampleLoad`,
`BASS_SampleGetChannel`, `BASS_SampleFree`, `BASS_StreamCreateFileUser`,
`BASS_StreamFree`, `BASS_ChannelPlay`, `BASS_ChannelStop`, `BASS_ChannelIsActive`,
`BASS_ChannelSetAttributes`, `BASS_ErrorGetCode`. Implement with stb_vorbis over
the 65 OGG files, fed through the VFS callback that `BASS_StreamCreateFileUser`
expects, plus a small mixer and AAudio output.

`default_settings.dat` holds four little-endian values (`0.75f`, `1.0f`, `128`,
`1`), consistent with volume, music, sample rate and flags, so settings round-trip
through the existing kernel32 file layer with no special handling.

### 4.5 Platform

- NativeActivity, EGL/GLES2, landscape, original 4:3 letterboxed with an optional
  stretch toggle.
- Touch to absolute mouse for the map and menus, plus a hit-tested virtual key bar
  for the hotkeys documented in `help/controls.htm`.
- Text entry without Java. NativeActivity cannot show the IME
  (`native_app_glue` does not implement `onCreateInputConnection`), and the
  reference project shipped dedicated soft-keyboard fixes for exactly this. We
  avoid JNI with an in-app alphanumeric keyboard for the two places the game
  asks for text: character name and ship name.
- Saves: the game writes them through its own kernel32 calls into the sandbox, so
  persistence and desktop save compatibility are free.

## 5. Milestones

| # | Milestone | Accept when | Gate |
|---|---|---|---|
| M0 | Feasibility census | DirectDraw slots enumerated from call sites; discovery coverage of both images at least 99.5 percent of `.text`; a synthetic recompiled `ret`-only module links and runs on device | go/no-go |
| M1 | Lifter v1 | whole exe and gd204 translate; generated C compiles with NDK clang; guest reaches the entry point and faults at the first unimplemented import | |
| M2 | CPU semantics | a fixture suite of hand-written x86 programs (arithmetic, flags, x87, strings, SEH) produces identical results under our translator and under `qemu-i386` on the host, used as a dev-only oracle | |
| M3 | kernel32 and arena | guest reaches `WinMain`, registers its window class, the message pump runs, no fault for 10 s | |
| M4 | First frame | GapiDraw initialises, splash and menu render on screen | visual |
| M5 | Input | navigate menus and start a new game by touch | |
| M6 | Audio | music and effects play; volumes obey `default_settings.dat` | |
| M7 | Gameplay parity | sail between two ports, trade cargo, win a sea battle, save, relaunch, resume | the real gate |
| M8 | Hardening | 30 minutes of play without fault; 60 fps on a mid-range 2020 device; release build with checks off | |
| M9 | Release | CI builds and signs; APK installs and plays with airplane mode on; `docs/format.md` written | |

M0 is deliberately cheap and decides everything. If the DirectDraw surface is
wider than the slots listed above, clippers, overlays, palettes or `GetDC`, M0
exposes it before any lifter work begins.

## 6. CI

Reuses the existing workflow and Gradle setup. Additions:

1. Fetch the original modules from a secret into `work/`. They are never
   committed: `*.exe`, `*.dll` and `*.data` are ignored.
2. Run the lifter, emitting C into `build/generated/`, split into roughly 20
   translation units to parallelise clang and keep each object a few MB.
3. Compile with `ccache` and a content-hash cache key, so untouched functions are
   not recompiled. Generation must be deterministic for that cache to hit.
4. Run the M2 fixture suite on the x86_64 host before the Android build; it
   catches semantics regressions without a device.
5. Package and upload `tw2-debug-apk`; tag builds sign and attach.

Two CI risks worth stating: generated C for 1 MB of x86 is likely 20 to 40 MB
across thousands of functions, so build time and runner memory are real
constraints; and NDK clang must be pinned so codegen output stays stable for
caching.

## 7. Verification strategy

- The host fixture suite (M2) is the primary correctness lever, because
  guest-semantics bugs stay invisible until they corrupt a price or a hit roll.
- Screenshot checkpoints diffed against a reference captured from the PC build,
  the same evidence discipline the reference project keeps under
  `work/visual-review`.
- An import-coverage report per build: every import either implemented or
  explicitly stubbed, with the stub count trended down and asserted against a
  threshold.
- A dev-only `qemu-i386` oracle for fixtures. Never shipped; the APK stays
  translation-only.

## 8. Effort

In spare-time sessions: M0 two; lifter core eight to twelve; CPU semantics eight
to twelve, dominated by x87 and flags; shim ten to fifteen; DirectDraw and
present three to five; audio two to three; input and platform two to three;
hardening five to ten. Ballpark four to seven months of evenings, with the widest
error bar on code discovery and x87 precision. The reference project's trajectory,
twenty-seven builds and still fixing a heap bug in a boss fight, is the honest
calibration for the tail.

## 9. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Code discovery misses functions (no i386 unwind data) | crashes deep in play | Ghidra or IDA boundary diff in CI; coverage instrumentation; gaps are build errors |
| x87 80-bit versus aarch64 binary128 | silent economy and combat drift | software 80-bit type; fixture tests comparing bit patterns |
| `long double` misuse by the compiler | same | lint that bans `long double` in the shim |
| SEH and `RaiseException` paths | abort on CRT invalid-parameter | fake TIB, exception-chain unwinding, `RaiseException` to diagnostics |
| Copy protection doing an image self-CRC | refuses to start | keep original images mapped read-only at original bases; stub `mainDLLInit` if it still balks |
| Jump tables missed, wild indirect calls | intermittent crashes | dispatch-table verification pass; runtime diagnostic naming the guest address |
| Generated C size and CI build time | slow iteration | TU splitting, ccache, content-hash keys |
| Timing differences (`timeGetTime`, `CGapiTimer`) | animation pacing | fixed-step option; compare frame traces against reference |
| No licence on the reference implementation | cannot copy code | technique-only adoption; everything written from scratch |
| Redistribution of translated engine | legal | build from an owned copy; no public release of the artifact |

What would make this route be abandoned: if M0 finds GapiDraw depends on
DirectDraw features beyond surface allocation and locking (overlays, palettes,
clipper-driven hardware stretch), or if discovery coverage stalls below about
99 percent after the Ghidra diff, then the cost curve no longer beats
reimplementation and that should be said at M0 rather than at M5.

## 10. What already exists and is reused

The repository at commit `ee5a181`: NativeActivity shell, CMake, Gradle, CI
workflow, signing script, host harness. The pack reader stays as a diagnostic
tool, used in M0 and M3 to prove our understanding of the asset layout
independently of the guest code, but it is no longer the content path.

## 11. Why the alternative is worse

The reimplementation route (decode the cipher, rebuild the engine on GLES) has a
better legal position and a smaller APK, but it is gated on an unsolved cipher and
on inferring game rules by observation. Its first milestone is a research result;
this plan's first milestone is a measurement. If legal cleanliness outranks
time-to-playable, section 11 is the fork and this plan should be discarded rather
than adapted.

## 12. Questions for the reviewer

1. Is translating the original engine acceptable, given it is not a clean-room
   reimplementation?
2. Is a Python lifter acceptable for a roughly 1 MB target, or is build-time cost
   a concern worth a faster language?
3. Is the M0 gate the right place to stop, or should the project be judged only at
   M4, first frame?
4. Should 32-bit ARM be in scope from the start? It is nearly free to compile the
   generated C twice but doubles device testing.
5. For x87, is a software 80-bit type mandatory, or is documented `double`
   precision acceptable for a casual trading game?
