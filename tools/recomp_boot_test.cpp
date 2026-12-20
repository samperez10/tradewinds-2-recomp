// End-to-End Host ARM64 / x86_64 Verification Runner (Milestones 3 + 4 + 6).
// Links all 173 native imports (125 Win32 + 36 GapiDraw36 + 12 BASS12) against
// lifted Tradewinds2.exe, boots from real OEP 0x0045CABE, verifies real rendered
// 800x600 frames via CGapiDisplay::Flip, optionally dumps PPM frames, and exits cleanly.
//
// Usage:
//   ./recomp_boot_test "/path/to/Tradewinds 2" [--dump-dir work/frames] [--frames 5]

#include "bass_shim.h"
#include "gapidraw_shim.h"
#include "guest_arena.h"
#include "recomp_decls.h"
#include "recomp_imports.h"
#include "recomp_runtime.h"
#include "win32_vfs.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-function"
#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#pragma GCC diagnostic pop

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <vector>

using namespace tw2;

namespace {

void writePpm(const std::string& path, const uint32_t* rgba, int w, int h) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return;
    std::fprintf(f, "P6\n%d %d\n255\n", w, h);
    for (int i = 0; i < w * h; ++i) {
        uint32_t px = rgba[i];
        uint8_t rgb[3] = {
            static_cast<uint8_t>(px & 0xFFu),
            static_cast<uint8_t>((px >> 8) & 0xFFu),
            static_cast<uint8_t>((px >> 16) & 0xFFu),
        };
        std::fwrite(rgb, 1, 3, f);
    }
    std::fclose(f);
}

struct ScriptedClick {
    uint64_t frame = 0;
    int x = 0;
    int y = 0;
};

}  // namespace

extern "C" {

void tw2_cpuid(CpuContext* ctx) {
    if (ctx->eax == 0) {
        ctx->eax = 1;
        ctx->ebx = 0x756e6547u;
        ctx->edx = 0x49656e69u;
        ctx->ecx = 0x6c65746eu;
    } else {
        ctx->eax = 0x00000680u;
        ctx->ebx = 0;
        ctx->ecx = 0;
        ctx->edx = 0x00000001u;  // FPU present, SSE/SSE2=0
    }
}

void tw2_import_call(CpuContext* ctx, uint32_t iat_va, const char* dll, const char* sym) {
    const uint32_t retVa = mem_rd32(ctx->mem, ctx->esp);
    std::fprintf(stderr, "BOOT TEST FAIL: unimplemented import %s!%s (IAT=0x%08x ret=0x%08x)\n",
                 dll, sym, iat_va, retVa);
    std::exit(1);
}

void tw2_unimplemented(CpuContext* ctx, uint32_t va, const char* msg) {
    std::fprintf(stderr, "BOOT TEST TRAP at 0x%08x: %s (esp=0x%08x eax=0x%08x)\n",
                 va, msg, ctx->esp, ctx->eax);
    std::exit(2);
}

}  // extern "C"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s \"/path/to/Tradewinds 2\" [--dump-dir dir] [--frames N]\n", argv[0]);
        return 2;
    }
    const std::string gameDir = argv[1];
    std::string dumpDir;
    uint64_t targetFrames = 6;
    bool memAssets = false;
    bool clickMenu = false;
    std::vector<ScriptedClick> clicks;
    std::vector<uint64_t> dumpFrames;
    uint64_t sailPortFrame = 0;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--dump-dir") == 0 && i + 1 < argc) {
            dumpDir = argv[++i];
            mkdir(dumpDir.c_str(), 0755);
        } else if (std::strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            targetFrames = static_cast<uint64_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(argv[i], "--mem-assets") == 0) {
            memAssets = true;
        } else if (std::strcmp(argv[i], "--click-menu") == 0) {
            clickMenu = true;
        } else if (std::strcmp(argv[i], "--click") == 0 && i + 1 < argc) {
            int cx = 0, cy = 0;
            unsigned long long cf = 0;
            if (std::sscanf(argv[++i], "%d,%d@%llu", &cx, &cy, &cf) == 3) {
                clicks.push_back({static_cast<uint64_t>(cf), cx, cy});
            }
        } else if (std::strcmp(argv[i], "--dump-frame") == 0 && i + 1 < argc) {
            dumpFrames.push_back(static_cast<uint64_t>(std::atoll(argv[++i])));
        } else if (std::strcmp(argv[i], "--sail-port") == 0 && i + 1 < argc) {
            sailPortFrame = static_cast<uint64_t>(std::atoll(argv[++i]));
        }
    }

    const std::string exePath = gameDir + "/Tradewinds2.exe";
    const char* tmpEnv = std::getenv("TMPDIR");
    const std::string saveDir = std::string(tmpEnv ? tmpEnv : "/data/data/com.termux/files/usr/tmp") + "/tw2-e2e-save";

    if (!guestArena().init()) return 2;
    if (memAssets) {
        // Mirror Android APK execution: preload the 4 APK asset files into Win32Runtime's
        // zero-copy asset cache and run with an empty dataDir.
        const char* kAssets[] = {"Tradewinds2.exe", "TW2_00.data", "TW2_01.data", "default_settings.dat"};
        for (const char* nm : kAssets) {
            std::string p = gameDir + "/" + nm;
            FILE* f = std::fopen(p.c_str(), "rb");
            if (!f) {
                std::fprintf(stderr, "BOOT TEST FAIL: missing asset %s\n", p.c_str());
                return 2;
            }
            std::fseek(f, 0, SEEK_END);
            long sz = std::ftell(f);
            std::fseek(f, 0, SEEK_SET);
            std::vector<uint8_t> buf(static_cast<size_t>(sz));
            if (sz > 0) (void)std::fread(buf.data(), 1, static_cast<size_t>(sz), f);
            std::fclose(f);
            win32Runtime().preloadAsset(nm, buf.data(), buf.size());
        }
        auto exeBuf = win32Runtime().findCachedAsset("Tradewinds2.exe");
        if (!exeBuf || !guestArena().loadPeFromBytes(exeBuf->data(), exeBuf->size())) return 2;
        win32Runtime().configurePaths("", saveDir);
    } else {
        if (!guestArena().loadPeFromFile(exePath)) return 2;
        win32Runtime().configurePaths(gameDir, saveDir);
    }

    std::atomic<bool> quitSent{false};
    std::atomic<uint64_t> maxNonBlack{0};
    double peakRmsL = 0.0;
    double peakRmsR = 0.0;

    gapiSetFlipCallback([&](const uint32_t* rgba, int w, int h, uint64_t seq) {
        uint64_t nonBlack = 0;
        uint64_t sumR = 0, sumG = 0, sumB = 0;
        const int total = w * h;
        for (int i = 0; i < total; ++i) {
            uint32_t px = rgba[i];
            uint32_t r = px & 0xFFu;
            uint32_t g = (px >> 8) & 0xFFu;
            uint32_t b = (px >> 16) & 0xFFu;
            if ((r | g | b) != 0) ++nonBlack;
            sumR += r; sumG += g; sumB += b;
        }
        if (nonBlack > maxNonBlack.load()) maxNonBlack.store(nonBlack);

        auto sendClick = [&](int cx, int cy) {
            uint32_t hwnd = win32Runtime().findWindow("GameFactoryApp", "");
            if (hwnd == 0) hwnd = 0x00010001u;
            uint32_t lParam = (static_cast<uint32_t>(cy) << 16) | (static_cast<uint32_t>(cx) & 0xFFFFu);
            win32Runtime().setCursorPos(cx, cy);
            win32Runtime().postMessage({hwnd, 0x0200u, 0u, lParam, Win32Runtime::tickCountMs(), cx, cy});
            win32Runtime().postMessage({hwnd, 0x0201u, 1u, lParam, Win32Runtime::tickCountMs(), cx, cy});
            win32Runtime().postMessage({hwnd, 0x0202u, 0u, lParam, Win32Runtime::tickCountMs(), cx, cy});
        };
        if (clickMenu && (seq == 120 || seq == 180 || seq == 220)) {
            sendClick(400, 300);
        }
        for (const auto& sc : clicks) {
            if (sc.frame == seq) {
                std::printf("[E2E-CLICK] frame #%llu -> (%d, %d)\n",
                            static_cast<unsigned long long>(seq), sc.x, sc.y);
                sendClick(sc.x, sc.y);
            }
        }
        // Log world-map ship position & sailing state when world map is active
        uint32_t wmVa = mem_rd32(guestArena().base(), 0x0048633cu);
        if (wmVa != 0 && sailPortFrame != 0 && seq == sailPortFrame) {
            // Walk linked list at [wmVa + 0x9e0]: +0=count, +4=head(node); node: +0=data, +4=next
            uint32_t curPort = mem_rd32(guestArena().base(), wmVa + 0x9c4u);
            uint32_t node = mem_rd32(guestArena().base(), wmVa + 0x9e4u);
            int guard = 0;
            while (node != 0 && guard++ < 64) {
                uint32_t port = mem_rd32(guestArena().base(), node + 0x00u);
                uint32_t next = mem_rd32(guestArena().base(), node + 0x04u);
                if (port != 0) {
                    uint8_t vis = mem_rd8(guestArena().base(), port + 0x3cu);
                    uint8_t sailable = mem_rd8(guestArena().base(), port + 0x3du);
                    uint32_t portId = mem_rd32(guestArena().base(), port + 0x00u);
                    int32_t px = static_cast<int32_t>(mem_rd32(guestArena().base(), port + 0x34u));
                    int32_t py = static_cast<int32_t>(mem_rd32(guestArena().base(), port + 0x38u));
                    if (vis && sailable && portId != curPort && px > 20 && px < 780 && py > 20 && py < 480) {
                        std::printf("[E2E-SAIL-CLICK] frame #%llu clicking unlocked portId=0x%x at (%d, %d)\n",
                                    static_cast<unsigned long long>(seq), portId, px, py);
                        sendClick(px, py);
                        break;
                    }
                }
                node = next;
            }
        }
        if (wmVa != 0 && (!clicks.empty() || sailPortFrame != 0) && (seq % 10 == 0)) {
            uint32_t wmState = mem_rd32(guestArena().base(), wmVa + 0x08u);
            uint32_t shipVa = wmVa + 0x80u;
            uint32_t shipState = mem_rd32(guestArena().base(), shipVa + 0x00u);
            float sx = mem_rd_f32(guestArena().base(), shipVa + 0x04u);
            float sy = mem_rd_f32(guestArena().base(), shipVa + 0x08u);
            float totalLen = mem_rd_f32(guestArena().base(), shipVa + 0x8f4u);
            float distDone = mem_rd_f32(guestArena().base(), shipVa + 0x84u);
            if (wmState != 0 || shipState != 0) {
                std::printf("[E2E-SAIL] #%llu wmState=%u shipState=%u pos=(%.1f,%.1f) dist=%.1f/%.1f\n",
                            static_cast<unsigned long long>(seq), wmState, shipState, sx, sy, distDone, totalLen);
            }
        }
        if (clickMenu && seq >= 150 && (seq % 10 == 0)) {
            float pcm[1024 * 2];
            bassMixTestFrames(pcm, 1024);
            double accL = 0.0, accR = 0.0;
            for (int i = 0; i < 1024; ++i) {
                accL += static_cast<double>(pcm[i * 2 + 0]) * pcm[i * 2 + 0];
                accR += static_cast<double>(pcm[i * 2 + 1]) * pcm[i * 2 + 1];
            }
            double rmsL = std::sqrt(accL / 1024.0);
            double rmsR = std::sqrt(accR / 1024.0);
            if (rmsL > peakRmsL) peakRmsL = rmsL;
            if (rmsR > peakRmsR) peakRmsR = rmsR;
        }

        if (seq <= 10 || seq == targetFrames || (clickMenu && (seq % 50 == 0))) {
            std::printf("[E2E-FRAME] #%llu (%dx%d): nonBlack=%llu/%d (%.1f%%) avgRGB=(%llu,%llu,%llu) audio(samples=%u,streams=%u,rmsL=%.4f,rmsR=%.4f)\n",
                        static_cast<unsigned long long>(seq), w, h,
                        static_cast<unsigned long long>(nonBlack), total,
                        100.0 * static_cast<double>(nonBlack) / total,
                        static_cast<unsigned long long>(sumR / total),
                        static_cast<unsigned long long>(sumG / total),
                        static_cast<unsigned long long>(sumB / total),
                        bassDecodedSamples(), bassDecodedStreams(),
                        peakRmsL, peakRmsR);
        }
        bool wantDump = (seq == 1 || seq == 3 || seq == targetFrames);
        for (uint64_t df : dumpFrames) {
            if (df == seq) wantDump = true;
        }
        if (!dumpDir.empty() && wantDump) {
            char fn[256];
            std::snprintf(fn, sizeof(fn), "%s/frame_%04llu.ppm", dumpDir.c_str(),
                          static_cast<unsigned long long>(seq));
            writePpm(fn, rgba, w, h);
        }
        if (seq >= targetFrames && !quitSent.exchange(true)) {
            Win32Msg q{};
            q.message = 0x0012u;  // WM_QUIT
            win32Runtime().postMessage(q);
        }
    });

    uint32_t stackTop = 0, tebVa = 0;
    if (!guestArena().allocThreadSlot(stackTop, tebVa)) return 2;

    CpuContext ctx{};
    ctx.mem = guestArena().base();
    ctx.esp = stackTop;
    ctx.fs0 = 0xFFFFFFFFu;
    ctx.teb_self = tebVa;
    ctx.fpu_cw = 0x027Fu;

    std::printf("[E2E] Booting Tradewinds2.exe at 0x0045CABE (targetFrames=%llu)...\n",
                static_cast<unsigned long long>(targetFrames));
    push32(&ctx, 0xDEAD0001u);
    sub_45cabe(&ctx);

    std::printf("[E2E] Clean return! frames=%llu maxNonBlack=%llu\n",
                static_cast<unsigned long long>(gapiFrameCount()),
                static_cast<unsigned long long>(maxNonBlack.load()));
    return (maxNonBlack.load() > 10000) ? 0 : 1;
}
