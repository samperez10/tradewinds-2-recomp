# tw2-android

Android port of Tradewinds 2 (Sandlot Games, 2005), built as a native ARM64
APK by GitHub Actions and sideloaded for testing.

No game data is stored in this repository. The app reads your own copy of the
game files, either baked into the APK at build time (`-Ptw2DataDir=...`) or left
on the device in its external files directory — the same "bring your own assets"
model the static-recompilation ports use. Both are handled by the same binary:
bundled assets win, external files are the fallback.

## What works right now (milestone 1)

The native shell proves the whole pipeline end to end:

- loads packs from the APK assets when bundled, else from the external files dir
- parses the pack index (magic `0xDCAC`, `name\0 + u32 offset + u32 size`)
- verifies index + payload sizes account for the file byte for byte
- decodes real sprites (PNG with alpha, JPG) and renders them in a paged grid
- writes `report.txt` next to the data and mirrors it to logcat

Host verification of the parser and decoder, run against the retail packs:

```
TW2_00.data  1929197 bytes  index 788      25 entries   payload  1928409  accounted exact
TW2_01.data 10312540 bytes  index 160839 2768 entries   payload 10151701  accounted exact
decoded 2699 image(s), 0 failed, 33207133 pixels
```

The same check runs in CI against a synthetic fixture, so no copyrighted data is
needed to test the format code.

Not implemented yet: the XML content tables are obfuscated by a byte
substitution cipher, and there is no renderer for scenes, text, input mapping or
audio (the game uses BASS, which this port will have to replace).

## Layout

```
app/src/main/cpp/pack.{h,cpp}   pack reader, stats, report
app/src/main/cpp/main.cpp       NativeActivity, EGL/GLES2 sprite grid
app/src/main/cpp/stb_image.h    vendored image decoder (public domain)
tools/packtest.cpp              host harness: parse + decode + accounting check
tools/make_fixture.py           synthetic pack so CI needs no game data
tools/build_host.sh             compile and run the harness
scripts/sign-and-build.sh       signed release build
```

Pure NDK: `android:hasCode="false"`, one `NativeActivity`, no Java or Kotlin
sources, so builds stay fast and there is nothing to keep in sync.

## Build in CI

Push and open the run under **Actions → build-apk**. Every run uploads
`tw2-debug-apk` (signed with the debug key, installs directly). Tagging
`v*` additionally builds a release APK, signs it with the keystore in secrets
(falling back to a throwaway key) and attaches it to a GitHub release.

### Bundling the game data

Set the `TW2_DATA_URL` secret to a zip containing `TW2_00.data` and
`TW2_01.data`. The workflow unpacks it and passes `-Ptw2DataDir`, so the APK
carries the packs and needs no `adb push`. The staging task copies only
`*.data`, and assets are stored with `noCompress 'data'`, so
`AAsset_getBuffer` hands back a pointer into the APK instead of a copy.

Locally the same switch works:

```bash
gradle assembleDebug -Ptw2DataDir="/path/to/Tradewinds 2"
```

Leave it unset and the APK ships without data. Committing the packs to the repo
is deliberately not done: the assets are still Sandlot's, and a public repo or
release artifact would redistribute them. A private repo or a build-time
download keeps that decision yours.

## Install and test

```bash
# grab the artifact from the run page, then
adb install -r app-debug.apk

# only needed when the APK was built without bundled data
adb push "Tradewinds 2/TW2_00.data" /sdcard/Android/data/dev.vibe.tw2/files/tw2/
adb push "Tradewinds 2/TW2_01.data" /sdcard/Android/data/dev.vibe.tw2/files/tw2/

adb shell am start -n dev.vibe.tw2/android.app.NativeActivity
adb logcat -s tw2
adb pull /sdcard/Android/data/dev.vibe.tw2/files/report.txt
```

`report.txt` starts with a `source:` line telling you which mode was used.
Tap to page through the decoded sprites. A dark blue screen with content in
logcat only means no packs were found, check the path above.

## Roadmap

1. Decode the substituted XML tables (`ports`, `goods`, `tasks`, `ships`, `worldmap`).
2. Scene renderer driven by those tables, replacing GapiDraw blits with GLES2.
3. Input mapping from `controldefs.txt`, save files, audio via OpenSL/libvorbis.
4. Same pack reader reused for the other GapiDraw titles (Westward, Glyph,
   Super Granny, Tradewinds Legends), which share `gd204.dll`.
