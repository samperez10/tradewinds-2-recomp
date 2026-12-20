// Native C++17 implementations of all 36 gd204.dll (GapiDraw 2.04) C++ methods
// imported by Tradewinds2.exe. Replaces gd204.dll + DirectDraw7 + GDI32 + OLE32 + WINMM.

#include "gapidraw_shim.h"
#include "guest_arena.h"
#include "recomp_runtime.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "stb_image.h"

using namespace tw2;

namespace {

constexpr uint32_t kGdOk = 0u;
constexpr uint32_t kGdErrFail = 0x80004005u;
constexpr uint32_t kBackBufferHandle = 1u;

struct Rect {
    int left = 0;
    int top = 0;
    int right = 0;
    int bottom = 0;
};

struct NativeSurface {
    int w = 0;
    int h = 0;
    std::vector<uint32_t> rgba;  // 0xAABBGGRR (little-endian R,G,B,A)
    bool hasColorKey = false;
    uint32_t colorKey = 0;       // 0x00BBGGRR
    bool hasClip = false;
    Rect clip{0, 0, 0, 0};

    void allocate(int width, int height) {
        w = std::max(0, width);
        h = std::max(0, height);
        rgba.assign(static_cast<size_t>(w) * static_cast<size_t>(h), 0xFF000000u);
        hasClip = false;
        clip = {0, 0, w, h};
    }

    Rect effectiveClip() const {
        if (!hasClip) return {0, 0, w, h};
        return {
            std::max(0, std::min(w, clip.left)),
            std::max(0, std::min(h, clip.top)),
            std::max(0, std::min(w, clip.right)),
            std::max(0, std::min(h, clip.bottom)),
        };
    }
};

struct GapiState {
    std::mutex mu;
    uint32_t nextHandle = 2u;
    std::unordered_map<uint32_t, std::shared_ptr<NativeSurface>> surfaces;

    // Front-buffer snapshot shared with EGL render loop
    std::mutex frameMu;
    std::vector<uint32_t> frontRgba = std::vector<uint32_t>(kScreenWidth * kScreenHeight, 0xFF000000u);
    int frontW = kScreenWidth;
    int frontH = kScreenHeight;
    std::atomic<uint64_t> frameSeq{0};
    FlipCallback flipCb;

    // Timer state
    std::mutex timerMu;
    uint32_t targetFps = 60u;
    std::chrono::steady_clock::time_point nextFrameTime = std::chrono::steady_clock::now();

    GapiState() {
        auto bb = std::make_shared<NativeSurface>();
        bb->allocate(kScreenWidth, kScreenHeight);
        surfaces[kBackBufferHandle] = std::move(bb);
    }

    uint32_t createSurfaceHandle() {
        std::lock_guard<std::mutex> lk(mu);
        uint32_t h = nextHandle++;
        surfaces[h] = std::make_shared<NativeSurface>();
        return h;
    }

    void destroySurfaceHandle(uint32_t h) {
        if (h <= kBackBufferHandle) return;
        std::lock_guard<std::mutex> lk(mu);
        surfaces.erase(h);
    }

    std::shared_ptr<NativeSurface> getSurface(uint32_t h) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = surfaces.find(h);
        return (it == surfaces.end()) ? nullptr : it->second;
    }
};

GapiState& gapi() {
    static GapiState s;
    return s;
}

uint32_t getObjHandle(const CpuContext* ctx, uint32_t objVa) {
    if (objVa == 0) return 0;
    return mem_rd32(ctx->mem, objVa + 4u);
}

void setObjHandle(CpuContext* ctx, uint32_t objVa, uint32_t h) {
    if (objVa != 0) mem_wr32(ctx->mem, objVa + 4u, h);
}

Rect readGuestRect(const uint8_t* mem, uint32_t rectVa, int defW, int defH) {
    if (rectVa == 0) return {0, 0, defW, defH};
    return {
        static_cast<int>(mem_rd32(mem, rectVa + 0)),
        static_cast<int>(mem_rd32(mem, rectVa + 4)),
        static_cast<int>(mem_rd32(mem, rectVa + 8)),
        static_cast<int>(mem_rd32(mem, rectVa + 12)),
    };
}

static inline uint32_t blendPixel(uint32_t dstPx, uint32_t srcPx, uint32_t alpha) {
    if (alpha >= 255u) return srcPx | 0xFF000000u;
    if (alpha == 0u) return dstPx;
    const uint32_t inv = 255u - alpha;
    const uint32_t sr = srcPx & 0xFFu;
    const uint32_t sg = (srcPx >> 8) & 0xFFu;
    const uint32_t sb = (srcPx >> 16) & 0xFFu;
    const uint32_t dr = dstPx & 0xFFu;
    const uint32_t dg = (dstPx >> 8) & 0xFFu;
    const uint32_t db = (dstPx >> 16) & 0xFFu;
    const uint32_t rr = (sr * alpha + dr * inv + 127u) / 255u;
    const uint32_t rg = (sg * alpha + dg * inv + 127u) / 255u;
    const uint32_t rb = (sb * alpha + db * inv + 127u) / 255u;
    return 0xFF000000u | (rb << 16) | (rg << 8) | rr;
}

}  // namespace

namespace tw2 {

bool gapiCopyFrontBuffer(FrameSnapshot& out, uint64_t lastSeq) {
    GapiState& st = gapi();
    const uint64_t cur = st.frameSeq.load(std::memory_order_acquire);
    if (cur == lastSeq && !out.rgba.empty()) return false;
    std::lock_guard<std::mutex> lk(st.frameMu);
    out.width = st.frontW;
    out.height = st.frontH;
    out.seq = st.frameSeq.load(std::memory_order_relaxed);
    out.rgba = st.frontRgba;
    return true;
}

void gapiSetFlipCallback(FlipCallback cb) {
    std::lock_guard<std::mutex> lk(gapi().frameMu);
    gapi().flipCb = std::move(cb);
}

uint64_t gapiFrameCount() {
    return gapi().frameSeq.load(std::memory_order_relaxed);
}

}  // namespace tw2

extern "C" {

/* ==================== CGapiSurface (14 methods) ==================== */

void imp_gd204_0CGapiSurface_QAE_XZ(CpuContext* ctx) {
    uint32_t self = ctx->ecx;
    if (self != 0) {
        std::memset(ctx->mem + self + 4u, 0, 0x4Cu);
        setObjHandle(ctx, self, gapi().createSurfaceHandle());
    }
    w32_ret(ctx, 0, self);
}

void imp_gd204_1CGapiSurface_UAE_XZ(CpuContext* ctx) {
    uint32_t self = ctx->ecx;
    uint32_t h = getObjHandle(ctx, self);
    gapi().destroySurfaceHandle(h);
    setObjHandle(ctx, self, 0u);
    w32_ret(ctx, 0, 0u);
}

// HRESULT CreateSurface(DWORD dwFlags, DWORD dwWidth, DWORD dwHeight)
void imp_gd204_CreateSurface_CGapiSurface_QAEJKKK_Z(CpuContext* ctx) {
    uint32_t self = ctx->ecx;
    uint32_t w = w32_arg(ctx, 1);
    uint32_t h = w32_arg(ctx, 2);
    uint32_t handle = getObjHandle(ctx, self);
    if (handle == 0) {
        handle = gapi().createSurfaceHandle();
        setObjHandle(ctx, self, handle);
    }
    auto surf = gapi().getSurface(handle);
    if (!surf) { w32_ret(ctx, 3, kGdErrFail); return; }
    surf->allocate(static_cast<int>(w), static_cast<int>(h));
    w32_ret(ctx, 3, kGdOk);
}

// HRESULT CreateSurface(DWORD dwFlags, BYTE* pMemory, DWORD dwSize)
void imp_gd204_CreateSurface_CGapiSurface_QAEJKPAEK_Z(CpuContext* ctx) {
    uint32_t self = ctx->ecx;
    uint32_t ptrVa = w32_arg(ctx, 1);
    uint32_t sz = w32_arg(ctx, 2);
    if (ptrVa == 0 || sz == 0) { w32_ret(ctx, 3, kGdErrFail); return; }

    int w = 0, h = 0, comp = 0;
    stbi_uc* pixels = stbi_load_from_memory(ctx->mem + ptrVa, static_cast<int>(sz), &w, &h, &comp, 4);
    if (!pixels || w <= 0 || h <= 0) {
        if (pixels) stbi_image_free(pixels);
        w32_ret(ctx, 3, kGdErrFail);
        return;
    }

    uint32_t handle = getObjHandle(ctx, self);
    if (handle == 0) {
        handle = gapi().createSurfaceHandle();
        setObjHandle(ctx, self, handle);
    }
    auto surf = gapi().getSurface(handle);
    if (!surf) {
        stbi_image_free(pixels);
        w32_ret(ctx, 3, kGdErrFail);
        return;
    }
    surf->allocate(w, h);
    std::memcpy(surf->rgba.data(), pixels, static_cast<size_t>(w) * static_cast<size_t>(h) * 4u);
    stbi_image_free(pixels);
    w32_ret(ctx, 3, kGdOk);
}

void imp_gd204_GetWidth_CGapiSurface_QAEKXZ(CpuContext* ctx) {
    auto surf = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    w32_ret(ctx, 0, surf ? static_cast<uint32_t>(surf->w) : 0u);
}

void imp_gd204_GetHeight_CGapiSurface_QAEKXZ(CpuContext* ctx) {
    auto surf = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    w32_ret(ctx, 0, surf ? static_cast<uint32_t>(surf->h) : 0u);
}

void imp_gd204_SetColorKey_CGapiSurface_QAEJK_Z(CpuContext* ctx) {
    uint32_t color = w32_arg(ctx, 0);
    auto surf = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    if (surf) {
        surf->hasColorKey = true;
        surf->colorKey = color & 0x00FFFFFFu;
    }
    w32_ret(ctx, 1, kGdOk);
}

void imp_gd204_SetClipper_CGapiSurface_QAEJPAUtagRECT_Z(CpuContext* ctx) {
    uint32_t rectVa = w32_arg(ctx, 0);
    auto surf = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    if (surf) {
        if (rectVa == 0) {
            surf->hasClip = false;
            surf->clip = {0, 0, surf->w, surf->h};
        } else {
            surf->hasClip = true;
            surf->clip = readGuestRect(ctx->mem, rectVa, surf->w, surf->h);
        }
    }
    w32_ret(ctx, 1, kGdOk);
}

void imp_gd204_GetPixel_CGapiSurface_QAEJJJPAK_Z(CpuContext* ctx) {
    int x = static_cast<int>(w32_arg(ctx, 0));
    int y = static_cast<int>(w32_arg(ctx, 1));
    uint32_t outVa = w32_arg(ctx, 2);
    auto surf = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    if (!surf || x < 0 || y < 0 || x >= surf->w || y >= surf->h) {
        if (outVa) mem_wr32(ctx->mem, outVa, 0u);
        w32_ret(ctx, 3, kGdErrFail);
        return;
    }
    uint32_t px = surf->rgba[static_cast<size_t>(y) * surf->w + x] & 0x00FFFFFFu;
    if (outVa) mem_wr32(ctx->mem, outVa, px);
    w32_ret(ctx, 3, kGdOk);
}

void imp_gd204_SetPixel_CGapiSurface_QAEJJJK_Z(CpuContext* ctx) {
    int x = static_cast<int>(w32_arg(ctx, 0));
    int y = static_cast<int>(w32_arg(ctx, 1));
    uint32_t col = w32_arg(ctx, 2);
    auto surf = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    if (surf && x >= 0 && y >= 0 && x < surf->w && y < surf->h) {
        surf->rgba[static_cast<size_t>(y) * surf->w + x] = 0xFF000000u | (col & 0x00FFFFFFu);
    }
    w32_ret(ctx, 3, kGdOk);
}

void imp_gd204_FillRect_CGapiSurface_QAEJPAUtagRECT_KKPAU_GDFILLRECTFX_Z(CpuContext* ctx) {
    uint32_t rectVa = w32_arg(ctx, 0);
    uint32_t col = w32_arg(ctx, 1);
    uint32_t flags = w32_arg(ctx, 2);
    uint32_t fxVa = w32_arg(ctx, 3);
    auto dst = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    if (!dst || dst->w <= 0 || dst->h <= 0) { w32_ret(ctx, 4, kGdOk); return; }

    Rect r = readGuestRect(ctx->mem, rectVa, dst->w, dst->h);
    Rect cl = dst->effectiveClip();
    int x0 = std::max(r.left, cl.left);
    int y0 = std::max(r.top, cl.top);
    int x1 = std::min(r.right, cl.right);
    int y1 = std::min(r.bottom, cl.bottom);
    if (x0 >= x1 || y0 >= y1) { w32_ret(ctx, 4, kGdOk); return; }

    uint32_t fillPx = 0xFF000000u | (col & 0x00FFFFFFu);
    // GapiDraw 2.04: GDFILLRECT_OPACITY = 0x01, _GDFILLRECTFX.dwOpacity at +0x00.
    uint32_t opacity = ((flags & 0x01u) && fxVa) ? std::min(255u, mem_rd32(ctx->mem, fxVa)) : 255u;
    if (opacity == 0u) { w32_ret(ctx, 4, kGdOk); return; }
    for (int y = y0; y < y1; ++y) {
        uint32_t* row = dst->rgba.data() + static_cast<size_t>(y) * dst->w;
        if (opacity >= 255u) {
            for (int x = x0; x < x1; ++x) row[x] = fillPx;
        } else {
            for (int x = x0; x < x1; ++x) row[x] = blendPixel(row[x], fillPx, opacity);
        }
    }
    w32_ret(ctx, 4, kGdOk);
}

void imp_gd204_BltFast_CGapiSurface_QAEJJJPAV1_PAUtagRECT_KPAU_GDBLTFASTFX_Z(CpuContext* ctx) {
    int dx = static_cast<int>(w32_arg(ctx, 0));
    int dy = static_cast<int>(w32_arg(ctx, 1));
    uint32_t srcObjVa = w32_arg(ctx, 2);
    uint32_t srcRectVa = w32_arg(ctx, 3);
    uint32_t flags = w32_arg(ctx, 4);
    uint32_t fxVa = w32_arg(ctx, 5);

    auto dst = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    auto src = gapi().getSurface(getObjHandle(ctx, srcObjVa));
    if (!dst || dst->w <= 0 || dst->h <= 0) { w32_ret(ctx, 6, kGdOk); return; }

    // Verified GapiDraw 2.04 flags & _GDBLTFASTFX layout (recomp_05.c:10153..10391):
    //   0x01 = GDBLTFAST_KEYSRC
    //   0x02 = GDBLTFAST_COLORFILL  (_GDBLTFASTFX + 0x00 = dwFillColor, 0x00BBGGRR)
    //   0x04 = GDBLTFAST_OPACITY    (_GDBLTFASTFX + 0x04 = dwOpacity, 0..255)
    const bool isColorFill = (flags & 0x02u) != 0 && fxVa != 0;
    const uint32_t opacity = ((flags & 0x04u) && fxVa)
                                 ? std::min(255u, mem_rd32(ctx->mem, fxVa + 0x04u))
                                 : 255u;
    if (opacity == 0u) { w32_ret(ctx, 6, kGdOk); return; }

    if (isColorFill) {
        const int defW = src ? src->w : dst->w;
        const int defH = src ? src->h : dst->h;
        Rect sr = readGuestRect(ctx->mem, srcRectVa, defW, defH);
        const int bw = sr.right - sr.left;
        const int bh = sr.bottom - sr.top;
        if (bw <= 0 || bh <= 0) { w32_ret(ctx, 6, kGdOk); return; }

        Rect cl = dst->effectiveClip();
        const int x0 = std::max(dx, cl.left);
        const int y0 = std::max(dy, cl.top);
        const int x1 = std::min(dx + bw, cl.right);
        const int y1 = std::min(dy + bh, cl.bottom);
        if (x0 >= x1 || y0 >= y1) { w32_ret(ctx, 6, kGdOk); return; }

        const uint32_t fillPx = 0xFF000000u | (mem_rd32(ctx->mem, fxVa + 0x00u) & 0x00FFFFFFu);
        for (int y = y0; y < y1; ++y) {
            uint32_t* row = dst->rgba.data() + static_cast<size_t>(y) * dst->w;
            if (opacity >= 255u) {
                for (int x = x0; x < x1; ++x) row[x] = fillPx;
            } else {
                for (int x = x0; x < x1; ++x) row[x] = blendPixel(row[x], fillPx, opacity);
            }
        }
        w32_ret(ctx, 6, kGdOk);
        return;
    }

    if (!src || src->w <= 0 || src->h <= 0) { w32_ret(ctx, 6, kGdOk); return; }

    Rect sr = readGuestRect(ctx->mem, srcRectVa, src->w, src->h);
    if (sr.left < 0) { dx -= sr.left; sr.left = 0; }
    if (sr.top < 0) { dy -= sr.top; sr.top = 0; }
    if (sr.right > src->w) sr.right = src->w;
    if (sr.bottom > src->h) sr.bottom = src->h;
    int bw = sr.right - sr.left;
    int bh = sr.bottom - sr.top;
    if (bw <= 0 || bh <= 0) { w32_ret(ctx, 6, kGdOk); return; }

    Rect cl = dst->effectiveClip();
    int sx0 = sr.left, sy0 = sr.top;
    if (dx < cl.left) { int cut = cl.left - dx; sx0 += cut; bw -= cut; dx = cl.left; }
    if (dy < cl.top) { int cut = cl.top - dy; sy0 += cut; bh -= cut; dy = cl.top; }
    if (dx + bw > cl.right) bw = cl.right - dx;
    if (dy + bh > cl.bottom) bh = cl.bottom - dy;
    if (bw <= 0 || bh <= 0) { w32_ret(ctx, 6, kGdOk); return; }

    const bool useKey = (flags & 0x01u) != 0 && src->hasColorKey;
    const uint32_t key = src->colorKey;

    for (int row = 0; row < bh; ++row) {
        const uint32_t* sp = src->rgba.data() + static_cast<size_t>(sy0 + row) * src->w + sx0;
        uint32_t* dp = dst->rgba.data() + static_cast<size_t>(dy + row) * dst->w + dx;
        if (!useKey && opacity >= 255u) {
            std::memcpy(dp, sp, static_cast<size_t>(bw) * 4u);
        } else {
            for (int col = 0; col < bw; ++col) {
                uint32_t px = sp[col];
                if (useKey && (px & 0x00FFFFFFu) == key) continue;
                dp[col] = (opacity >= 255u) ? (px | 0xFF000000u) : blendPixel(dp[col], px, opacity);
            }
        }
    }
    w32_ret(ctx, 6, kGdOk);
}

void imp_gd204_AlphaBltFast_CGapiSurface_QAEJJJPAV1_PAUtagRECT_01KPAU_GDALPHABLTFASTFX_Z(CpuContext* ctx) {
    int dx = static_cast<int>(w32_arg(ctx, 0));
    int dy = static_cast<int>(w32_arg(ctx, 1));
    uint32_t srcObjVa = w32_arg(ctx, 2);
    uint32_t srcRectVa = w32_arg(ctx, 3);
    uint32_t alphaObjVa = w32_arg(ctx, 4);
    uint32_t alphaRectVa = w32_arg(ctx, 5);
    uint32_t flags = w32_arg(ctx, 6);
    uint32_t fxVa = w32_arg(ctx, 7);

    auto dst = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    auto src = gapi().getSurface(getObjHandle(ctx, srcObjVa));
    auto alp = gapi().getSurface(getObjHandle(ctx, alphaObjVa));
    if (!dst || !src || !alp || dst->w <= 0 || src->w <= 0 || alp->w <= 0) {
        w32_ret(ctx, 8, kGdOk);
        return;
    }

    Rect sr = readGuestRect(ctx->mem, srcRectVa, src->w, src->h);
    Rect ar = readGuestRect(ctx->mem, alphaRectVa, alp->w, alp->h);
    int bw = std::min(sr.right - sr.left, ar.right - ar.left);
    int bh = std::min(sr.bottom - sr.top, ar.bottom - ar.top);
    int sx0 = sr.left, sy0 = sr.top;
    int ax0 = ar.left, ay0 = ar.top;

    if (sx0 < 0) { int c = -sx0; sx0 = 0; ax0 += c; dx += c; bw -= c; }
    if (sy0 < 0) { int c = -sy0; sy0 = 0; ay0 += c; dy += c; bh -= c; }
    if (ax0 < 0) { int c = -ax0; ax0 = 0; sx0 += c; dx += c; bw -= c; }
    if (ay0 < 0) { int c = -ay0; ay0 = 0; sy0 += c; dy += c; bh -= c; }

    Rect cl = dst->effectiveClip();
    if (dx < cl.left) { int c = cl.left - dx; sx0 += c; ax0 += c; bw -= c; dx = cl.left; }
    if (dy < cl.top) { int c = cl.top - dy; sy0 += c; ay0 += c; bh -= c; dy = cl.top; }
    if (dx + bw > cl.right) bw = cl.right - dx;
    if (dy + bh > cl.bottom) bh = cl.bottom - dy;
    if (sx0 + bw > src->w) bw = src->w - sx0;
    if (sy0 + bh > src->h) bh = src->h - sy0;
    if (ax0 + bw > alp->w) bw = alp->w - ax0;
    if (ay0 + bh > alp->h) bh = alp->h - ay0;
    if (bw <= 0 || bh <= 0) { w32_ret(ctx, 8, kGdOk); return; }

    // Verified GapiDraw 2.04: GDALPHABLTFAST_OPACITY = 0x01, _GDALPHABLTFASTFX.dwOpacity at +0x00.
    const uint32_t opacity = ((flags & 0x01u) && fxVa) ? std::min(255u, mem_rd32(ctx->mem, fxVa)) : 255u;
    if (opacity == 0u) { w32_ret(ctx, 8, kGdOk); return; }

    for (int row = 0; row < bh; ++row) {
        const uint32_t* sp = src->rgba.data() + static_cast<size_t>(sy0 + row) * src->w + sx0;
        const uint32_t* ap = alp->rgba.data() + static_cast<size_t>(ay0 + row) * alp->w + ax0;
        uint32_t* dp = dst->rgba.data() + static_cast<size_t>(dy + row) * dst->w + dx;
        for (int col = 0; col < bw; ++col) {
            uint32_t a = ap[col] & 0xFFu;  // Grayscale alpha mask (0=transparent, 255=opaque)
            if (opacity < 255u) a = (a * opacity + 127u) / 255u;
            if (a == 0u) continue;
            dp[col] = (a >= 255u) ? (sp[col] | 0xFF000000u) : blendPixel(dp[col], sp[col], a);
        }
    }
    w32_ret(ctx, 8, kGdOk);
}

void imp_gd204_Blt_CGapiSurface_QAEJPAUtagRECT_PAV1_0KPAU_GDBLTFX_Z(CpuContext* ctx) {
    uint32_t dstRectVa = w32_arg(ctx, 0);
    uint32_t srcObjVa = w32_arg(ctx, 1);
    uint32_t srcRectVa = w32_arg(ctx, 2);
    uint32_t flags = w32_arg(ctx, 3);
    uint32_t fxVa = w32_arg(ctx, 4);

    auto dst = gapi().getSurface(getObjHandle(ctx, ctx->ecx));
    auto src = gapi().getSurface(getObjHandle(ctx, srcObjVa));
    if (!dst || !src || dst->w <= 0 || src->w <= 0) { w32_ret(ctx, 5, kGdOk); return; }

    Rect dr = readGuestRect(ctx->mem, dstRectVa, dst->w, dst->h);
    Rect sr = readGuestRect(ctx->mem, srcRectVa, src->w, src->h);
    const int sw = sr.right - sr.left;
    const int sh = sr.bottom - sr.top;
    const int dw = dr.right - dr.left;
    const int dh = dr.bottom - dr.top;
    if (sw <= 0 || sh <= 0 || dw <= 0 || dh <= 0) { w32_ret(ctx, 5, kGdOk); return; }

    // Verified GapiDraw 2.04 CGapiSurface::Blt flags & _GDBLTFX layout (gd204.dll @0x10010950):
    //   0x001 = GDBLT_KEYSRC
    //   0x002 = GDBLT_COLORFILL      (_GDBLTFX + 0x00 = dwFillColor, 0x00BBGGRR)
    //   0x004 = GDBLT_OPACITY        (_GDBLTFX + 0x04 = dwOpacity, 0..255)
    //   0x100 = GDBLT_ROTATIONANGLE  (_GDBLTFX + 0x08 = nRotationAngle, hundredths of degree)
    //   0x400 = GDBLT_ROTATIONCENTER (_GDBLTFX + 0x10 = ptRotationCenter.x, +0x14 = .y)
    const bool isColorFill = (flags & 0x002u) != 0 && fxVa != 0;
    const uint32_t opacity = ((flags & 0x004u) && fxVa)
                                 ? std::min(255u, mem_rd32(ctx->mem, fxVa + 0x04u))
                                 : 255u;
    if (opacity == 0u) { w32_ret(ctx, 5, kGdOk); return; }

    Rect cl = dst->effectiveClip();
    if (isColorFill) {
        const uint32_t fillPx = 0xFF000000u | (mem_rd32(ctx->mem, fxVa + 0x00u) & 0x00FFFFFFu);
        int y0 = std::max(dr.top, cl.top);
        int y1 = std::min(dr.bottom, cl.bottom);
        int x0 = std::max(dr.left, cl.left);
        int x1 = std::min(dr.right, cl.right);
        for (int y = y0; y < y1; ++y) {
            uint32_t* drow = dst->rgba.data() + static_cast<size_t>(y) * dst->w;
            for (int x = x0; x < x1; ++x) {
                drow[x] = (opacity >= 255u) ? fillPx : blendPixel(drow[x], fillPx, opacity);
            }
        }
        w32_ret(ctx, 5, kGdOk);
        return;
    }

    const bool useKey = (flags & 0x001u) != 0 && src->hasColorKey;
    const uint32_t key = src->colorKey;
    const bool rotate = (flags & 0x100u) != 0 && fxVa != 0;

    if (!rotate) {
        int y0 = std::max(dr.top, cl.top);
        int y1 = std::min(dr.bottom, cl.bottom);
        int x0 = std::max(dr.left, cl.left);
        int x1 = std::min(dr.right, cl.right);
        for (int y = y0; y < y1; ++y) {
            int sy = sr.top + ((y - dr.top) * sh) / dh;
            if (sy < 0 || sy >= src->h) continue;
            const uint32_t* srow = src->rgba.data() + static_cast<size_t>(sy) * src->w;
            uint32_t* drow = dst->rgba.data() + static_cast<size_t>(y) * dst->w;
            for (int x = x0; x < x1; ++x) {
                int sx = sr.left + ((x - dr.left) * sw) / dw;
                if (sx < 0 || sx >= src->w) continue;
                uint32_t px = srow[sx];
                if (useKey && (px & 0x00FFFFFFu) == key) continue;
                drow[x] = (opacity >= 255u) ? (px | 0xFF000000u) : blendPixel(drow[x], px, opacity);
            }
        }
    } else {
        // GapiDraw nRotationAngle at _GDBLTFX+0x08 (hundredths of degree);
        // ptRotationCenter at +0x10/+0x14 (relative to dr top-left) when GDBLT_ROTATIONCENTER (0x400) is set.
        const int32_t angle100 = static_cast<int32_t>(mem_rd32(ctx->mem, fxVa + 0x08u));
        const double rad = static_cast<double>(angle100) * (3.14159265358979323846 / 18000.0);
        const double ca = std::cos(rad);
        const double sa = std::sin(rad);
        const double rcx = (flags & 0x400u)
                               ? static_cast<double>(static_cast<int32_t>(mem_rd32(ctx->mem, fxVa + 0x10u)))
                               : (0.5 * dw);
        const double rcy = (flags & 0x400u)
                               ? static_cast<double>(static_cast<int32_t>(mem_rd32(ctx->mem, fxVa + 0x14u)))
                               : (0.5 * dh);
        const double pivotDstX = static_cast<double>(dr.left) + rcx;
        const double pivotDstY = static_cast<double>(dr.top) + rcy;
        const double scaleX = static_cast<double>(sw) / static_cast<double>(dw);
        const double scaleY = static_cast<double>(sh) / static_cast<double>(dh);

        // Compute axis-aligned bounding box of the 4 rotated destination corners.
        const double corners[4][2] = {
            {-rcx,      -rcy},
            {dw - rcx,  -rcy},
            {-rcx,      dh - rcy},
            {dw - rcx,  dh - rcy},
        };
        double minX = pivotDstX, maxX = pivotDstX, minY = pivotDstY, maxY = pivotDstY;
        for (int i = 0; i < 4; ++i) {
            const double rx = pivotDstX + corners[i][0] * ca - corners[i][1] * sa;
            const double ry = pivotDstY + corners[i][0] * sa + corners[i][1] * ca;
            if (i == 0 || rx < minX) minX = rx;
            if (i == 0 || rx > maxX) maxX = rx;
            if (i == 0 || ry < minY) minY = ry;
            if (i == 0 || ry > maxY) maxY = ry;
        }
        int x0 = std::max(static_cast<int>(std::floor(minX)), cl.left);
        int y0 = std::max(static_cast<int>(std::floor(minY)), cl.top);
        int x1 = std::min(static_cast<int>(std::ceil(maxX)), cl.right);
        int y1 = std::min(static_cast<int>(std::ceil(maxY)), cl.bottom);
        for (int y = y0; y < y1; ++y) {
            const double dy = (y + 0.5) - pivotDstY;
            uint32_t* drow = dst->rgba.data() + static_cast<size_t>(y) * dst->w;
            for (int x = x0; x < x1; ++x) {
                const double dx = (x + 0.5) - pivotDstX;
                const double ux = dx * ca + dy * sa + rcx;
                const double uy = -dx * sa + dy * ca + rcy;
                if (ux < 0.0 || ux >= static_cast<double>(dw) ||
                    uy < 0.0 || uy >= static_cast<double>(dh)) continue;
                const int sx = sr.left + static_cast<int>(std::floor(ux * scaleX));
                const int sy = sr.top + static_cast<int>(std::floor(uy * scaleY));
                if (sx < sr.left || sx >= sr.right || sy < sr.top || sy >= sr.bottom) continue;
                if (sx < 0 || sx >= src->w || sy < 0 || sy >= src->h) continue;
                uint32_t px = src->rgba[static_cast<size_t>(sy) * src->w + sx];
                if (useKey && (px & 0x00FFFFFFu) == key) continue;
                drow[x] = (opacity >= 255u) ? (px | 0xFF000000u) : blendPixel(drow[x], px, opacity);
            }
        }
    }
    w32_ret(ctx, 5, kGdOk);
}

/* ==================== CGapiDisplay (13 methods) ==================== */

void imp_gd204_0CGapiDisplay_QAE_XZ(CpuContext* ctx) { w32_ret(ctx, 0, ctx->ecx); }
void imp_gd204_1CGapiDisplay_UAE_XZ(CpuContext* ctx) { w32_ret(ctx, 0, 0u); }

void imp_gd204_OpenDisplay_CGapiDisplay_QAEJKPAUHWND_KKKKKK_Z(CpuContext* ctx) {
    uint32_t w = w32_arg(ctx, 2);
    uint32_t h = w32_arg(ctx, 3);
    int bw = (w > 0 && w <= 2048) ? static_cast<int>(w) : kScreenWidth;
    int bh = (h > 0 && h <= 2048) ? static_cast<int>(h) : kScreenHeight;
    auto bb = gapi().getSurface(kBackBufferHandle);
    if (bb) bb->allocate(bw, bh);
    w32_ret(ctx, 8, kGdOk);
}

void imp_gd204_CloseDisplay_CGapiDisplay_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, kGdOk); }
void imp_gd204_SetDisplayMode_CGapiDisplay_QAEJK_Z(CpuContext* ctx) { w32_ret(ctx, 1, kGdOk); }

void imp_gd204_GetBackBuffer_CGapiDisplay_QAEJPAVCGapiSurface_Z(CpuContext* ctx) {
    uint32_t surfObjVa = w32_arg(ctx, 0);
    if (surfObjVa != 0) {
        uint32_t prev = getObjHandle(ctx, surfObjVa);
        gapi().destroySurfaceHandle(prev);
        setObjHandle(ctx, surfObjVa, kBackBufferHandle);
    }
    w32_ret(ctx, 1, kGdOk);
}

void imp_gd204_Flip_CGapiDisplay_QAEJXZ(CpuContext* ctx) {
    auto bb = gapi().getSurface(kBackBufferHandle);
    if (bb && bb->w > 0 && bb->h > 0) {
        GapiState& st = gapi();
        FlipCallback cbCopy;
        uint64_t seq = 0;
        {
            std::lock_guard<std::mutex> lk(st.frameMu);
            st.frontW = bb->w;
            st.frontH = bb->h;
            st.frontRgba = bb->rgba;
            seq = st.frameSeq.fetch_add(1, std::memory_order_release) + 1;
            cbCopy = st.flipCb;
        }
        if (cbCopy) cbCopy(bb->rgba.data(), bb->w, bb->h, seq);
    }
    w32_ret(ctx, 0, kGdOk);
}

void imp_gd204_GetHWStatus_CGapiDisplay_QAEJPAK_Z(CpuContext* ctx) {
    uint32_t outVa = w32_arg(ctx, 0);
    if (outVa) mem_wr32(ctx->mem, outVa, 0u);
    w32_ret(ctx, 1, kGdOk);
}

void imp_gd204_RestoreAllVideoSurfaces_CGapiDisplay_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, kGdOk); }
void imp_gd204_SurfacesAreLost_CGapiDisplay_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, 0u); }
void imp_gd204_SuspendDisplay_CGapiDisplay_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, kGdOk); }
void imp_gd204_ResumeDisplay_CGapiDisplay_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, kGdOk); }
void imp_gd204_DeviceToLogical_CGapiDisplay_QAEJPAUtagPOINT_Z(CpuContext* ctx) { w32_ret(ctx, 1, kGdOk); }

/* ==================== CGapiTimer (4 methods) ==================== */

void imp_gd204_0CGapiTimer_QAE_XZ(CpuContext* ctx) { w32_ret(ctx, 0, ctx->ecx); }
void imp_gd204_1CGapiTimer_UAE_XZ(CpuContext* ctx) { w32_ret(ctx, 0, 0u); }

void imp_gd204_StartTimer_CGapiTimer_QAEJK_Z(CpuContext* ctx) {
    uint32_t fps = w32_arg(ctx, 0);
    if (fps == 0 || fps > 120) fps = 60;
    std::lock_guard<std::mutex> lk(gapi().timerMu);
    gapi().targetFps = fps;
    gapi().nextFrameTime = std::chrono::steady_clock::now();
    w32_ret(ctx, 1, kGdOk);
}

void imp_gd204_WaitForNextFrame_CGapiTimer_QAEJXZ(CpuContext* ctx) {
    std::chrono::steady_clock::time_point target;
    {
        std::lock_guard<std::mutex> lk(gapi().timerMu);
        const auto step = std::chrono::microseconds(1000000u / std::max(1u, gapi().targetFps));
        const auto now = std::chrono::steady_clock::now();
        gapi().nextFrameTime += step;
        if (gapi().nextFrameTime < now) gapi().nextFrameTime = now;
        target = gapi().nextFrameTime;
    }
    std::this_thread::sleep_until(target);
    w32_ret(ctx, 0, kGdOk);
}

/* ==================== CGapiInput (5 methods) ==================== */

void imp_gd204_0CGapiInput_QAE_XZ(CpuContext* ctx) { w32_ret(ctx, 0, ctx->ecx); }
void imp_gd204_1CGapiInput_UAE_XZ(CpuContext* ctx) { w32_ret(ctx, 0, 0u); }
void imp_gd204_OpenInput_CGapiInput_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, kGdOk); }
void imp_gd204_CloseInput_CGapiInput_QAEJXZ(CpuContext* ctx) { w32_ret(ctx, 0, kGdOk); }

void imp_gd204_GetKeyList_CGapiInput_QAEJPAU_GDKEYLIST_Z(CpuContext* ctx) {
    uint32_t listVa = w32_arg(ctx, 0);
    if (listVa) {
        // Fill standard arrow/action VK codes into _GDKEYLIST (36 bytes = 9 uint32s)
        std::memset(ctx->mem + listVa, 0, 36);
        mem_wr32(ctx->mem, listVa + 0, 0x26u);  // VK_UP
        mem_wr32(ctx->mem, listVa + 4, 0x28u);  // VK_DOWN
        mem_wr32(ctx->mem, listVa + 8, 0x25u);  // VK_LEFT
        mem_wr32(ctx->mem, listVa + 12, 0x27u); // VK_RIGHT
        mem_wr32(ctx->mem, listVa + 16, 0x20u); // VK_SPACE
        mem_wr32(ctx->mem, listVa + 20, 0x0Du); // VK_RETURN
        mem_wr32(ctx->mem, listVa + 24, 0x1Bu); // VK_ESCAPE
    }
    w32_ret(ctx, 1, kGdOk);
}

}  // extern "C"
