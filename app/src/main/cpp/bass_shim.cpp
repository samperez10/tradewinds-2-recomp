// Native C++17 implementations of all 12 BASS.dll (2.1) audio imports used by
// Tradewinds2.exe, backed by vendored stb_vorbis.c + miniaudio.h.

#include "bass_shim.h"
#include "guest_arena.h"
#include "recomp_runtime.h"
#include "win32_vfs.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
#include <android/log.h>
#define BASS_LOGI(...) __android_log_print(ANDROID_LOG_INFO, "tw2-bass", __VA_ARGS__)
#define BASS_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "tw2-bass", __VA_ARGS__)
#else
#define BASS_LOGI(...) ((void)0)
#define BASS_LOGE(...) std::fprintf(stderr, "[tw2-bass] " __VA_ARGS__), std::fprintf(stderr, "\n")
#endif

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wtype-limits"
#include "stb_vorbis.c"
#ifndef TW2_HOST_BUILD
#define MINIAUDIO_IMPLEMENTATION
#define MA_NO_DECODING
#define MA_NO_ENCODING
#define MA_NO_WAV
#define MA_NO_FLAC
#define MA_NO_MP3
#define MA_NO_RESOURCE_MANAGER
#define MA_NO_NODE_GRAPH
#define MA_NO_ENGINE
#define MA_NO_GENERATION
#include "miniaudio.h"
#endif
#pragma GCC diagnostic pop

using namespace tw2;

namespace {

constexpr uint32_t kBassActiveStopped = 0u;
constexpr uint32_t kBassActivePlaying = 1u;
constexpr uint32_t kBassSampleLoop    = 4u;

struct DecodedSample {
    std::vector<int16_t> pcmStereo;  // interleaved L, R
    int sampleRate = 44100;
};

struct ActiveVoice {
    bool isStream = false;
    bool playing = false;
    bool loop = false;
    float volume = 1.0f;
    float pan = 0.0f;  // -1.0 (left) .. +1.0 (right)

    // Sample playback
    std::shared_ptr<DecodedSample> sample;
    double samplePos = 0.0;  // frame index

    // Stream playback (owns OGG buffer + stb_vorbis decoder + resampler chunk buffer)
    std::vector<uint8_t> oggData;
    stb_vorbis* vorbis = nullptr;
    int streamRate = 44100;
    int streamChans = 2;
    std::vector<float> streamStereo;  // interleaved stereo chunk
    size_t streamFrames = 0;          // valid stereo frames in streamStereo
    double streamPos = 0.0;           // fractional read position within streamStereo

    ~ActiveVoice() {
        if (vorbis) {
            stb_vorbis_close(vorbis);
            vorbis = nullptr;
        }
    }
};

bool refillStreamChunk(ActiveVoice& v) {
    if (!v.vorbis) return false;
    constexpr int kChunkFrames = 1024;
    const int ch = (v.streamChans == 1) ? 1 : 2;
    size_t writeStart = 0;
    float carryL = 0.0f, carryR = 0.0f;
    if (v.streamFrames > 0) {
        const size_t last = v.streamFrames - 1;
        carryL = v.streamStereo[last * 2 + 0];
        carryR = v.streamStereo[last * 2 + 1];
        v.streamPos -= static_cast<double>(last);
        if (v.streamPos < 0.0) v.streamPos = 0.0;
        writeStart = 1;
    } else {
        v.streamPos = 0.0;
    }

    float raw[kChunkFrames * 2];
    int got = stb_vorbis_get_samples_float_interleaved(v.vorbis, ch, raw, kChunkFrames * ch);
    if (got <= 0 && v.loop) {
        stb_vorbis_seek_start(v.vorbis);
        got = stb_vorbis_get_samples_float_interleaved(v.vorbis, ch, raw, kChunkFrames * ch);
    }
    if (got <= 0) {
        v.streamFrames = 0;
        return false;
    }

    const size_t total = writeStart + static_cast<size_t>(got);
    if (v.streamStereo.size() < total * 2u) {
        v.streamStereo.resize(total * 2u);
    }
    if (writeStart == 1) {
        v.streamStereo[0] = carryL;
        v.streamStereo[1] = carryR;
    }
    if (ch == 1) {
        for (int i = 0; i < got; ++i) {
            const float s = raw[i];
            v.streamStereo[(writeStart + i) * 2 + 0] = s;
            v.streamStereo[(writeStart + i) * 2 + 1] = s;
        }
    } else {
        for (int i = 0; i < got; ++i) {
            v.streamStereo[(writeStart + i) * 2 + 0] = raw[i * 2 + 0];
            v.streamStereo[(writeStart + i) * 2 + 1] = raw[i * 2 + 1];
        }
    }
    v.streamFrames = total;
    return true;
}

struct BassEngine {
    std::mutex mu;
    bool initialized = false;
    std::atomic<bool> paused{false};
    uint32_t outRate = 48000u;
    uint32_t lastErr = 0u;
    uint32_t nextHandle = 0x5000u;

    std::unordered_map<uint32_t, std::shared_ptr<DecodedSample>> samples;
    std::unordered_map<uint32_t, std::shared_ptr<ActiveVoice>> voices;

    std::atomic<uint32_t> statSamples{0};
    std::atomic<uint32_t> statStreams{0};

#ifndef TW2_HOST_BUILD
    std::mutex deviceMu;
    ma_device device{};
    bool deviceStarted = false;
#endif

    uint32_t allocHandleLocked() { return nextHandle++; }

    void mixFrames(float* out, uint32_t frameCount) {
        std::memset(out, 0, static_cast<size_t>(frameCount) * 2u * sizeof(float));
        if (paused.load(std::memory_order_relaxed)) return;

        std::lock_guard<std::mutex> lk(mu);
        const double invOutRate = 1.0 / static_cast<double>(std::max<uint32_t>(8000u, outRate));

        for (auto& kv : voices) {
            auto& v = kv.second;
            if (!v || !v->playing) continue;
            const float gainL = v->volume * (v->pan > 0.0f ? (1.0f - v->pan) : 1.0f);
            const float gainR = v->volume * (v->pan < 0.0f ? (1.0f + v->pan) : 1.0f);

            if (!v->isStream && v->sample && !v->sample->pcmStereo.empty()) {
                const auto& pcm = v->sample->pcmStereo;
                const size_t totalFrames = pcm.size() / 2u;
                const double step = static_cast<double>(v->sample->sampleRate) * invOutRate;
                for (uint32_t i = 0; i < frameCount; ++i) {
                    size_t idx0 = static_cast<size_t>(v->samplePos);
                    if (idx0 >= totalFrames) {
                        if (v->loop && totalFrames > 0) {
                            v->samplePos = std::fmod(v->samplePos, static_cast<double>(totalFrames));
                            idx0 = static_cast<size_t>(v->samplePos);
                        } else {
                            v->playing = false;
                            break;
                        }
                    }
                    const size_t idx1 = std::min(idx0 + 1u, totalFrames - 1u);
                    const float frac = static_cast<float>(v->samplePos - static_cast<double>(idx0));
                    const float l0 = pcm[idx0 * 2 + 0] * (1.0f / 32768.0f);
                    const float r0 = pcm[idx0 * 2 + 1] * (1.0f / 32768.0f);
                    const float l1 = pcm[idx1 * 2 + 0] * (1.0f / 32768.0f);
                    const float r1 = pcm[idx1 * 2 + 1] * (1.0f / 32768.0f);
                    out[i * 2 + 0] += (l0 + (l1 - l0) * frac) * gainL;
                    out[i * 2 + 1] += (r0 + (r1 - r0) * frac) * gainR;
                    v->samplePos += step;
                }
            } else if (v->isStream && v->vorbis) {
                const double step = static_cast<double>(v->streamRate) * invOutRate;
                for (uint32_t i = 0; i < frameCount; ++i) {
                    while (static_cast<size_t>(v->streamPos) + 1u >= v->streamFrames) {
                        if (!refillStreamChunk(*v)) {
                            v->playing = false;
                            break;
                        }
                    }
                    if (!v->playing) break;
                    const size_t idx0 = static_cast<size_t>(v->streamPos);
                    const size_t idx1 = std::min(idx0 + 1u, v->streamFrames - 1u);
                    const float frac = static_cast<float>(v->streamPos - static_cast<double>(idx0));
                    const float l0 = v->streamStereo[idx0 * 2 + 0];
                    const float r0 = v->streamStereo[idx0 * 2 + 1];
                    const float l1 = v->streamStereo[idx1 * 2 + 0];
                    const float r1 = v->streamStereo[idx1 * 2 + 1];
                    out[i * 2 + 0] += (l0 + (l1 - l0) * frac) * gainL;
                    out[i * 2 + 1] += (r0 + (r1 - r0) * frac) * gainR;
                    v->streamPos += step;
                }
            }
        }

        for (uint32_t i = 0; i < frameCount * 2u; ++i) {
            if (out[i] > 1.0f) out[i] = 1.0f;
            else if (out[i] < -1.0f) out[i] = -1.0f;
        }
    }
};

BassEngine& bass() {
    static BassEngine eng;
    return eng;
}

#ifndef TW2_HOST_BUILD
void maDataCallback(ma_device* /*pDevice*/, void* pOutput, const void* /*pInput*/, ma_uint32 frameCount) {
    bass().mixFrames(static_cast<float*>(pOutput), static_cast<uint32_t>(frameCount));
}
#endif

// Invoke BASS 2.1 callback: DWORD CALLBACK StreamFileProc(DWORD action, DWORD param1, DWORD param2, DWORD user)
uint32_t invokeBassFileProc(CpuContext* ctx, uint32_t procVa, uint32_t action,
                            uint32_t param1, uint32_t param2, uint32_t userVa) {
    const uint32_t savedEcx = ctx->ecx;
    const uint32_t savedEdx = ctx->edx;
    push32(ctx, userVa);
    push32(ctx, param2);
    push32(ctx, param1);
    push32(ctx, action);
    push32(ctx, 0xDEAD0004u);
    tw2_dispatch(ctx, procVa);
    const uint32_t res = ctx->eax;
    ctx->ecx = savedEcx;
    ctx->edx = savedEdx;
    return res;
}

std::shared_ptr<DecodedSample> decodeAudioMemory(const uint8_t* data, size_t len) {
    if (!data || len < 16) return nullptr;
    auto out = std::make_shared<DecodedSample>();

    // Ogg Vorbis ("OggS")
    if (std::memcmp(data, "OggS", 4) == 0) {
        int chans = 0, rate = 0;
        short* decoded = nullptr;
        int samples = stb_vorbis_decode_memory(data, static_cast<int>(len), &chans, &rate, &decoded);
        if (samples > 0 && decoded) {
            out->sampleRate = (rate > 0) ? rate : 44100;
            out->pcmStereo.resize(static_cast<size_t>(samples) * 2u);
            if (chans == 1) {
                for (int i = 0; i < samples; ++i) {
                    out->pcmStereo[i * 2 + 0] = decoded[i];
                    out->pcmStereo[i * 2 + 1] = decoded[i];
                }
            } else {
                for (int i = 0; i < samples; ++i) {
                    out->pcmStereo[i * 2 + 0] = decoded[i * chans + 0];
                    out->pcmStereo[i * 2 + 1] = decoded[i * chans + 1];
                }
            }
            std::free(decoded);
            return out;
        }
        if (decoded) std::free(decoded);
        return nullptr;
    }

    // Simple PCM WAV fallback ("RIFF....WAVE")
    if (len >= 44 && std::memcmp(data, "RIFF", 4) == 0 && std::memcmp(data + 8, "WAVE", 4) == 0) {
        uint16_t chans = 1, bits = 16;
        uint32_t rate = 44100;
        size_t pos = 12;
        while (pos + 8 <= len) {
            uint32_t csz = 0;
            std::memcpy(&csz, data + pos + 4, 4);
            if (pos + 8 + csz > len) break;
            if (std::memcmp(data + pos, "fmt ", 4) == 0 && csz >= 16) {
                std::memcpy(&chans, data + pos + 10, 2);
                std::memcpy(&rate, data + pos + 12, 4);
                std::memcpy(&bits, data + pos + 22, 2);
            } else if (std::memcmp(data + pos, "data", 4) == 0) {
                const uint8_t* d = data + pos + 8;
                out->sampleRate = static_cast<int>(rate);
                if (bits == 16 && chans >= 1) {
                    size_t frames = csz / (2u * chans);
                    out->pcmStereo.resize(frames * 2u);
                    for (size_t i = 0; i < frames; ++i) {
                        int16_t l = 0, r = 0;
                        std::memcpy(&l, d + i * 2u * chans, 2);
                        r = (chans >= 2) ? (std::memcpy(&r, d + i * 2u * chans + 2, 2), r) : l;
                        out->pcmStereo[i * 2 + 0] = l;
                        out->pcmStereo[i * 2 + 1] = r;
                    }
                    return out;
                }
            }
            pos += 8 + csz + (csz & 1u);
        }
    }
    return nullptr;
}

}  // namespace

namespace tw2 {

void bassSetPaused(bool paused) {
    bass().paused.store(paused, std::memory_order_relaxed);
}

uint32_t bassDecodedSamples() { return bass().statSamples.load(std::memory_order_relaxed); }
uint32_t bassDecodedStreams() { return bass().statStreams.load(std::memory_order_relaxed); }

void bassMixTestFrames(float* outStereo, uint32_t frameCount) {
    if (!outStereo || frameCount == 0) return;
    bass().mixFrames(outStereo, frameCount);
}

}  // namespace tw2

extern "C" {

// BASS 2.1 signature (verified at 0x458ea3):
// BOOL BASS_Init(int device, DWORD freq, DWORD flags, HWND win)  -> 4 stdcall args!
void imp_BASS_BASS_Init(CpuContext* ctx) {
    uint32_t freq = w32_arg(ctx, 1);
    BassEngine& eng = bass();
    uint32_t rate = (freq >= 8000u && freq <= 96000u) ? freq : 44100u;
    {
        std::lock_guard<std::mutex> lk(eng.mu);
        eng.outRate = rate;
        eng.initialized = true;
        eng.lastErr = 0u;
    }
#ifndef TW2_HOST_BUILD
    // Never hold eng.mu across ma_device_start: Android's audio thread invokes
    // maDataCallback -> mixFrames -> locks eng.mu immediately on startup.
    std::lock_guard<std::mutex> dlk(eng.deviceMu);
    if (!eng.deviceStarted) {
        ma_device_config cfg = ma_device_config_init(ma_device_type_playback);
        cfg.playback.format = ma_format_f32;
        cfg.playback.channels = 2;
        cfg.sampleRate = 0;  // Use Android native hardware rate (typically 48000 Hz)
        cfg.dataCallback = maDataCallback;
        ma_result r = ma_device_init(nullptr, &cfg, &eng.device);
        if (r == MA_SUCCESS) {
            if (eng.device.sampleRate >= 8000u && eng.device.sampleRate <= 192000u) {
                std::lock_guard<std::mutex> lk(eng.mu);
                eng.outRate = eng.device.sampleRate;
            }
            ma_result rs = ma_device_start(&eng.device);
            if (rs == MA_SUCCESS) {
                eng.deviceStarted = true;
                BASS_LOGI("Audio started: backend=%s rate=%u Hz",
                          ma_get_backend_name(eng.device.pContext->backend),
                          eng.device.sampleRate);
            } else {
                BASS_LOGE("ma_device_start failed: %d", static_cast<int>(rs));
                ma_device_uninit(&eng.device);
            }
        } else {
            BASS_LOGE("ma_device_init failed: %d", static_cast<int>(r));
        }
    }
#endif
    w32_ret(ctx, 4, 1u);
}

void imp_BASS_BASS_Free(CpuContext* ctx) {
    BassEngine& eng = bass();
#ifndef TW2_HOST_BUILD
    {
        std::lock_guard<std::mutex> dlk(eng.deviceMu);
        if (eng.deviceStarted) {
            ma_device_uninit(&eng.device);
            eng.deviceStarted = false;
        }
    }
#endif
    std::lock_guard<std::mutex> lk(eng.mu);
    eng.voices.clear();
    eng.samples.clear();
    eng.initialized = false;
    w32_ret(ctx, 0, 1u);
}

void imp_BASS_BASS_ErrorGetCode(CpuContext* ctx) {
    std::lock_guard<std::mutex> lk(bass().mu);
    w32_ret(ctx, 0, bass().lastErr);
}

// HSAMPLE BASS_SampleLoad(BOOL mem, const void* file, DWORD offset, DWORD length, DWORD max, DWORD flags)
void imp_BASS_BASS_SampleLoad(CpuContext* ctx) {
    bool isMem = w32_arg(ctx, 0) != 0;
    uint32_t fileVa = w32_arg(ctx, 1);
    uint32_t offset = w32_arg(ctx, 2);
    uint32_t length = w32_arg(ctx, 3);

    std::vector<uint8_t> buf;
    const uint8_t* rawPtr = nullptr;
    size_t rawLen = 0;

    if (isMem) {
        if (fileVa != 0 && length > 0) {
            rawPtr = ctx->mem + fileVa + offset;
            rawLen = length;
        }
    } else if (fileVa != 0) {
        std::string path = w32_read_cstr(ctx->mem, fileVa);
        uint32_t err = 0;
        uint32_t fh = win32Runtime().openFile(path, 0x80000000u, 3u, err);
        if (fh != kInvalidHandle) {
            bool ok = false;
            uint32_t fsz = win32Runtime().seekFile(fh, 0, 2u, ok);
            if (ok && fsz > 0 && fsz < 32u * 1024u * 1024u) {
                win32Runtime().seekFile(fh, 0, 0u, ok);
                buf.resize(fsz);
                uint32_t got = 0;
                win32Runtime().readFile(fh, buf.data(), fsz, got);
                rawPtr = buf.data();
                rawLen = got;
            }
            win32Runtime().closeHandle(fh);
        }
    }

    auto sample = decodeAudioMemory(rawPtr, rawLen);
    if (!sample) {
        std::lock_guard<std::mutex> lk(bass().mu);
        bass().lastErr = 2u;  // BASS_ERROR_FILEOPEN
        w32_ret(ctx, 6, 0u);
        return;
    }

    bass().statSamples.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(bass().mu);
    uint32_t h = bass().allocHandleLocked();
    bass().samples[h] = std::move(sample);
    bass().lastErr = 0u;
    w32_ret(ctx, 6, h);
}

// HCHANNEL BASS_SampleGetChannel(HSAMPLE handle, BOOL onlynew)
void imp_BASS_BASS_SampleGetChannel(CpuContext* ctx) {
    uint32_t hSample = w32_arg(ctx, 0);
    std::lock_guard<std::mutex> lk(bass().mu);
    // Prune completed one-shot SFX voices so the map never grows unboundedly.
    for (auto it = bass().voices.begin(); it != bass().voices.end(); ) {
        if (it->second && !it->second->isStream && !it->second->playing && it->second->samplePos > 0.0) {
            it = bass().voices.erase(it);
        } else {
            ++it;
        }
    }
    auto it = bass().samples.find(hSample);
    if (it == bass().samples.end()) {
        w32_ret(ctx, 2, 0u);
        return;
    }
    auto voice = std::make_shared<ActiveVoice>();
    voice->isStream = false;
    voice->sample = it->second;
    uint32_t ch = bass().allocHandleLocked();
    bass().voices[ch] = std::move(voice);
    w32_ret(ctx, 2, ch);
}

void imp_BASS_BASS_SampleFree(CpuContext* ctx) {
    uint32_t hSample = w32_arg(ctx, 0);
    std::lock_guard<std::mutex> lk(bass().mu);
    bass().samples.erase(hSample);
    w32_ret(ctx, 1, 1u);
}

// HSTREAM BASS_StreamCreateFileUser(BOOL buffered, DWORD flags, STREAMFILEPROC* proc, DWORD user)
void imp_BASS_BASS_StreamCreateFileUser(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t procVa = w32_arg(ctx, 2);
    uint32_t userVa = w32_arg(ctx, 3);
    if (procVa == 0) { w32_ret(ctx, 4, 0u); return; }

    // Pre-read full OGG stream synchronously on the game thread so the audio callback
    // never re-enters lifted guest code.
    // Verified BASS 2.1 StreamFileProc (0x458de0): 0=CLOSE, 1=READ, 2=QUERY, 3=LEN, 4=SEEK.
    uint32_t totalLen = invokeBassFileProc(ctx, procVa, 3u /*BASS_FILE_LEN*/, 0, 0, userVa);
    if (totalLen == 0 || totalLen > 32u * 1024u * 1024u) {
        w32_ret(ctx, 4, 0u);
        return;
    }

    constexpr uint32_t kChunk = 65536u;
    uint32_t scratchVa = guestArena().alloc(kChunk, false);
    if (scratchVa == 0) { w32_ret(ctx, 4, 0u); return; }

    std::vector<uint8_t> ogg;
    ogg.reserve(totalLen);
    while (ogg.size() < totalLen) {
        uint32_t want = std::min<uint32_t>(kChunk, totalLen - static_cast<uint32_t>(ogg.size()));
        uint32_t got = invokeBassFileProc(ctx, procVa, 1u /*BASS_FILE_READ*/, want, scratchVa, userVa);
        if (got == 0) break;
        ogg.insert(ogg.end(), ctx->mem + scratchVa, ctx->mem + scratchVa + got);
    }
    guestArena().free(scratchVa);
    (void)invokeBassFileProc(ctx, procVa, 0u /*BASS_FILE_CLOSE*/, 0, 0, userVa);

    int err = 0;
    stb_vorbis* v = stb_vorbis_open_memory(ogg.data(), static_cast<int>(ogg.size()), &err, nullptr);
    if (!v) {
        std::lock_guard<std::mutex> lk(bass().mu);
        bass().lastErr = 41u;  // BASS_ERROR_FILEFORM
        w32_ret(ctx, 4, 0u);
        return;
    }

    stb_vorbis_info info = stb_vorbis_get_info(v);
    auto voice = std::make_shared<ActiveVoice>();
    voice->isStream = true;
    voice->loop = (flags & kBassSampleLoop) != 0;
    voice->oggData = std::move(ogg);
    voice->vorbis = v;
    voice->streamRate = info.sample_rate > 0 ? static_cast<int>(info.sample_rate) : 44100;
    voice->streamChans = info.channels > 0 ? info.channels : 2;

    bass().statStreams.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(bass().mu);
    uint32_t h = bass().allocHandleLocked();
    bass().voices[h] = std::move(voice);
    bass().lastErr = 0u;
    w32_ret(ctx, 4, h);
}

void imp_BASS_BASS_StreamFree(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    std::lock_guard<std::mutex> lk(bass().mu);
    bass().voices.erase(h);
    w32_ret(ctx, 1, 1u);
}

void imp_BASS_BASS_ChannelPlay(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    bool restart = w32_arg(ctx, 1) != 0;
    std::lock_guard<std::mutex> lk(bass().mu);
    auto it = bass().voices.find(h);
    if (it == bass().voices.end()) { w32_ret(ctx, 2, 0u); return; }
    auto& v = it->second;
    if (restart) {
        if (v->isStream && v->vorbis) {
            stb_vorbis_seek_start(v->vorbis);
            v->streamFrames = 0;
            v->streamPos = 0.0;
        } else {
            v->samplePos = 0.0;
        }
    }
    v->playing = true;
    w32_ret(ctx, 2, 1u);
}

void imp_BASS_BASS_ChannelStop(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    std::lock_guard<std::mutex> lk(bass().mu);
    auto it = bass().voices.find(h);
    if (it != bass().voices.end()) it->second->playing = false;
    w32_ret(ctx, 1, 1u);
}

void imp_BASS_BASS_ChannelIsActive(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    std::lock_guard<std::mutex> lk(bass().mu);
    auto it = bass().voices.find(h);
    uint32_t active = (it != bass().voices.end() && it->second->playing)
                          ? kBassActivePlaying
                          : kBassActiveStopped;
    w32_ret(ctx, 1, active);
}

// BOOL BASS_ChannelSetAttributes(DWORD handle, int freq, int volume, int pan)
void imp_BASS_BASS_ChannelSetAttributes(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    int32_t vol = static_cast<int32_t>(w32_arg(ctx, 2));
    int32_t pan = static_cast<int32_t>(w32_arg(ctx, 3));
    std::lock_guard<std::mutex> lk(bass().mu);
    auto it = bass().voices.find(h);
    if (it != bass().voices.end()) {
        if (vol >= 0) {
            it->second->volume = std::max(0.0f, std::min(1.0f, static_cast<float>(vol) / 100.0f));
        }
        if (pan >= -100 && pan <= 100) {
            it->second->pan = static_cast<float>(pan) / 100.0f;
        }
    }
    w32_ret(ctx, 4, 1u);
}

}  // extern "C"
