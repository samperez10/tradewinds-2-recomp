#ifndef TW2_BASS_SHIM_H
#define TW2_BASS_SHIM_H

#include <cstdint>

namespace tw2 {

// Pause/resume Android audio output during Activity background/foreground transitions.
void bassSetPaused(bool paused);

// Diagnostics: counts of decoded samples and streams.
uint32_t bassDecodedSamples();
uint32_t bassDecodedStreams();

// Mix stereo float frames (L, R interleaved) for automated E2E audio verification.
void bassMixTestFrames(float* outStereo, uint32_t frameCount);

}  // namespace tw2

#endif  // TW2_BASS_SHIM_H
