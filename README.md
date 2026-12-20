# tradewinds-2-recomp (tw2-android)

Native Android ARM64 (`arm64-v8a`) port of *Tradewinds 2* (Sandlot Games, 2005) via **ahead-of-time static x86 → C recompilation** of `Tradewinds2.exe` paired with native C++17 shims for **GapiDraw36**, **BASS12**, and **Win32** — no emulator, no Wine/Box64/QEMU, no runtime x86 decoder, and no `gd204.dll` or `bass.dll` required.

No copyrighted game binaries or assets are stored in this repository. GitHub Actions builds the APK from your own copy of the game via the `TW2_DATA_URL` secret.

## Architecture (Option A1 — Milestones 0–6 Complete)

- **Lifter (`tools/m0_census.py`, `tools/lift.py`):**
  - Bypasses the `.garr` GameHouse DRM wrapper and enters directly at the real unencrypted OEP (`0x0045CABE`, MSVC 7.1 `WinMainCRTStartup`).
  - Achieves **99.940%** game-code coverage (`99.530%` full `.text`), lifting 5,041 functions (149,190 instructions, 121 unique mnemonics) into 20 deterministic C11 translation units (`~13 MB`).
- **CPU Runtime (`app/src/main/cpp/recomp_runtime.h` + `tools/cpu_test.cpp`):**
  - Per-thread `CpuContext*`, 4 GB `PROT_NONE` `mmap` guest arena (`g_arena + guest_va`), exact x86 ALU/flag/shift/`rcr`/`mul`/`div`/`idiv`/`rep*` semantics, native ARM64 IEEE `double` x87 (matching Windows MSVC 53-bit FPU mode), and `fs:[0]` TIB support.
- **Win32 + 2-Thread Runtime (`guest_arena`, `win32_vfs`, `win32_kernel32`, `win32_user32`):**
  - All **125 / 125** Win32 imports (`KERNEL32` 91, `USER32` 32, `GDI32` 1, `SHELL32` 1), real 2-thread `CGapiApplication::Run` execution (`CreateThread` / `ResumeThread` / `MsgWaitForMultipleObjects` / `ExitThread`), synchronous `WM_NCCREATE`/`WM_CREATE` callbacks into guest `WndProc`, and a layered sandbox VFS (writable saves + read-only APK `AAssetManager`).
- **Native GapiDraw36 Renderer (`gapidraw_shim.{h,cpp}`):**
  - All **36 / 36** `gd204.dll` C++ methods (`CGapiSurface`, `CGapiDisplay`, `CGapiTimer`, `CGapiInput`) backed by RGBA32 surfaces, `stb_image.h`, colorkey/opacity `BltFast`, grayscale-alpha `AlphaBltFast`, rotated/scaled `Blt`, and double-buffered 800×600 GLES2 presentation.
- **Native BASS12 Audio (`bass_shim.{h,cpp}`):**
  - All **12 / 12** `BASS.dll` 2.1 imports backed by `stb_vorbis.c` + `miniaudio.h` (OpenSL ES on Android API 21–25, AAudio on API 26+).
- **Android NativeActivity Shell (`android_recomp_main.cpp`):**
  - Pure NDK (`android:hasCode="false"`), landscape 4:3 letterboxed GLES2 quad, touch-to-mouse, right-click toggle (`RMB`), `ESC` button (and Android Back key), and a zero-JNI on-screen QWERTY keyboard (`KB`) for captain & ship naming.

See [docs/PLAN.md](docs/PLAN.md) for full technical specifications and binary census data.

## Building the Standalone Playable APK in GitHub Actions

1. Create a `.zip` containing these 4 files from your own *Tradewinds 2* installation:
   - `Tradewinds2.exe`
   - `TW2_00.data`
   - `TW2_01.data`
   - `default_settings.dat`
   *(You do not need `gd204.dll`, `bass.dll`, or `Tradewinds2.dll`.)*
2. Host the zip at a private download URL and add it as repository secret **`TW2_DATA_URL`** under **Settings → Secrets and variables → Actions**.
3. Run **Actions → build-apk** (or push to `main` / tag `v*`).
   - CI runs `tools/build_host.sh` (M2 CPU semantics + packtest), `tools/m0_census.py`, `tools/lift.py`, the host end-to-end 800×600 frame rendering test (`tools/recomp_boot_test.cpp`), compiles all 20 lifted TUs + native shims with Android NDK 26.1 (`arm64-v8a`, cached with `ccache`), and uploads **`tw2-debug-apk`** (and signed **`tw2-release-apk`** on `v*` tags).
4. Download and sideload the APK:
   ```bash
   adb install -r app-debug.apk
   ```

Without `TW2_DATA_URL`, CI still runs `cpu_test` + `packtest` and builds the diagnostic sprite-viewer shell APK.

## Host Verification (Local)

```bash
# No game data needed: M2 CPU semantics suite + synthetic pack check
bash tools/build_host.sh

# With your own copy of Tradewinds 2: M0 census + M1 lift
python3 tools/m0_census.py "/path/to/Tradewinds 2/Tradewinds2.exe"
python3 tools/lift.py "/path/to/Tradewinds 2/Tradewinds2.exe" -o work/generated
```
