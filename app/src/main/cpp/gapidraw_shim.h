#ifndef TW2_GAPIDRAW_SHIM_H
#define TW2_GAPIDRAW_SHIM_H

#include <cstdint>
#include <functional>
#include <vector>

namespace tw2 {

constexpr int kScreenWidth = 800;
constexpr int kScreenHeight = 600;

struct FrameSnapshot {
    int width = kScreenWidth;
    int height = kScreenHeight;
    uint64_t seq = 0;
    std::vector<uint32_t> rgba;  // Little-endian RGBA8888 (GL_RGBA / GL_UNSIGNED_BYTE)
};

// Called by Android EGL render thread to grab the newest flipped 800x600 RGBA frame.
// Returns true if a newer frame than `lastSeq` was copied into `out`.
bool gapiCopyFrontBuffer(FrameSnapshot& out, uint64_t lastSeq);

// Optional host test callback fired on every CGapiDisplay::Flip().
using FlipCallback = std::function<void(const uint32_t* rgba, int w, int h, uint64_t frameNum)>;
void gapiSetFlipCallback(FlipCallback cb);

// Total frames flipped since startup.
uint64_t gapiFrameCount();

}  // namespace tw2

#endif  // TW2_GAPIDRAW_SHIM_H
