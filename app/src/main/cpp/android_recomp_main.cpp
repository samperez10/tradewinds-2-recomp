// Milestone 5: Android NativeActivity shell for statically recompiled Tradewinds 2.
// Boots Tradewinds2.exe in a 4 GB GuestArena, presents the 800x600 GapiDraw36
// backbuffer via GLES2 (always-on edge-to-edge fullscreen), maps touch to Win32
// mouse messages (with double-tap), and provides an on-screen touch keyboard +
// RMB/ESC HUD buttons.

#include "bass_shim.h"
#include "gapidraw_shim.h"
#include "guest_arena.h"
#include "recomp_decls.h"
#include "recomp_runtime.h"
#include "win32_vfs.h"

#include <android_native_app_glue.h>
#include <android/asset_manager.h>
#include <android/input.h>
#include <android/keycodes.h>
#include <android/log.h>
#include <android/looper.h>
#include <android/native_activity.h>
#include <android/window.h>

#include <EGL/egl.h>
#include <GLES2/gl2.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

#define LOG_TAG "tw2"

namespace {

std::mutex g_logMu;
int g_bootLogFd = -1;

void bootLogWrite(int prio, const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n >= static_cast<int>(sizeof(buf) - 2)) n = static_cast<int>(sizeof(buf) - 2);
    buf[n] = '\0';
    __android_log_print(prio, LOG_TAG, "%s", buf);
    buf[n] = '\n';
    std::lock_guard<std::mutex> lk(g_logMu);
    if (g_bootLogFd >= 0) {
        (void)write(g_bootLogFd, buf, static_cast<size_t>(n + 1));
    }
}

#define LOGI(...) bootLogWrite(ANDROID_LOG_INFO, __VA_ARGS__)
#define LOGE(...) bootLogWrite(ANDROID_LOG_ERROR, __VA_ARGS__)

void writeHexFd(int fd, uint64_t v) {
    char out[18];
    out[0] = '0';
    out[1] = 'x';
    const char* hex = "0123456789abcdef";
    for (int i = 0; i < 16; ++i) {
        out[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xFu];
    }
    (void)write(fd, out, 18);
}

void crashSignalHandler(int sig, siginfo_t* info, void* uctx) {
    const int fd = g_bootLogFd;
    if (fd >= 0) {
        const char hdr[] = "CRASH SIGNAL=";
        (void)write(fd, hdr, sizeof(hdr) - 1);
        writeHexFd(fd, static_cast<uint64_t>(sig));
        if (info) {
            const char a[] = " addr=";
            (void)write(fd, a, sizeof(a) - 1);
            writeHexFd(fd, reinterpret_cast<uintptr_t>(info->si_addr));
        }
#if defined(__aarch64__)
        if (uctx) {
            const auto* uc = static_cast<const ucontext_t*>(uctx);
            const char p[] = " pc=";
            (void)write(fd, p, sizeof(p) - 1);
            writeHexFd(fd, static_cast<uint64_t>(uc->uc_mcontext.pc));
        }
#endif
        (void)write(fd, "\n", 1);
    }
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, nullptr);
    raise(sig);
}

void installCrashHandlers() {
    struct sigaction sa {};
    sa.sa_sigaction = crashSignalHandler;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigemptyset(&sa.sa_mask);
    const int sigs[] = {SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE};
    for (int s : sigs) {
        sigaction(s, &sa, nullptr);
    }
}

void mkdirRecursive(const std::string& dir) {
    if (dir.empty()) return;
    struct stat st {};
    if (stat(dir.c_str(), &st) == 0) return;
    size_t pos = 0;
    while ((pos = dir.find('/', pos + 1)) != std::string::npos) {
        mkdir(dir.substr(0, pos).c_str(), 0770);
    }
    mkdir(dir.c_str(), 0770);
}

void initBootLog(ANativeActivity* activity) {
    const char* ext = activity ? activity->externalDataPath : nullptr;
    const char* intl = activity ? activity->internalDataPath : nullptr;
    std::string dir = ext ? std::string(ext) : (intl ? std::string(intl) : "");
    if (dir.empty()) return;
    mkdirRecursive(dir);
    std::string path = dir + "/boot.log";
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0664);
    if (fd >= 0) {
        std::lock_guard<std::mutex> lk(g_logMu);
        if (g_bootLogFd >= 0) close(g_bootLogFd);
        g_bootLogFd = fd;
    }
    installCrashHandlers();
}

constexpr uint32_t kWmKeyDown       = 0x0100u;
constexpr uint32_t kWmKeyUp         = 0x0101u;
constexpr uint32_t kWmMouseMove     = 0x0200u;
constexpr uint32_t kWmLButtonDown   = 0x0201u;
constexpr uint32_t kWmLButtonUp     = 0x0202u;
constexpr uint32_t kWmLButtonDblClk = 0x0203u;
constexpr uint32_t kWmRButtonDown   = 0x0204u;
constexpr uint32_t kWmRButtonUp     = 0x0205u;
constexpr uint32_t kWmQuit          = 0x0012u;

const char* kVertSrc =
    "attribute vec2 a_pos;\n"
    "attribute vec2 a_uv;\n"
    "varying vec2 v_uv;\n"
    "void main() {\n"
    "  v_uv = a_uv;\n"
    "  gl_Position = vec4(a_pos, 0.0, 1.0);\n"
    "}\n";

const char* kFragSrc =
    "precision mediump float;\n"
    "varying vec2 v_uv;\n"
    "uniform sampler2D u_tex;\n"
    "void main() {\n"
    "  gl_FragColor = texture2D(u_tex, v_uv);\n"
    "}\n";

const char* kSolidFragSrc =
    "precision mediump float;\n"
    "uniform vec4 u_color;\n"
    "void main() {\n"
    "  gl_FragColor = u_color;\n"
    "}\n";

// Minimal 5x7 uppercase/digit bitmap font for HUD buttons & touch keyboard
struct Glyph5x7 {
    char ch;
    uint8_t rows[7];
};

const Glyph5x7 kFont[] = {
    {'A', {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11}}, {'B', {0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E}},
    {'C', {0x0E,0x11,0x10,0x10,0x10,0x11,0x0E}}, {'D', {0x1C,0x12,0x11,0x11,0x11,0x12,0x1C}},
    {'E', {0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F}}, {'F', {0x1F,0x10,0x10,0x1E,0x10,0x10,0x10}},
    {'G', {0x0E,0x11,0x10,0x17,0x11,0x11,0x0F}}, {'H', {0x11,0x11,0x11,0x1F,0x11,0x11,0x11}},
    {'I', {0x0E,0x04,0x04,0x04,0x04,0x04,0x0E}}, {'J', {0x07,0x02,0x02,0x02,0x12,0x12,0x0C}},
    {'K', {0x11,0x12,0x14,0x18,0x14,0x12,0x11}}, {'L', {0x10,0x10,0x10,0x10,0x10,0x10,0x1F}},
    {'M', {0x11,0x1B,0x15,0x15,0x11,0x11,0x11}}, {'N', {0x11,0x19,0x15,0x13,0x11,0x11,0x11}},
    {'O', {0x0E,0x11,0x11,0x11,0x11,0x11,0x0E}}, {'P', {0x1E,0x11,0x11,0x1E,0x10,0x10,0x10}},
    {'Q', {0x0E,0x11,0x11,0x11,0x15,0x12,0x0D}}, {'R', {0x1E,0x11,0x11,0x1E,0x14,0x12,0x11}},
    {'S', {0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E}}, {'T', {0x1F,0x04,0x04,0x04,0x04,0x04,0x04}},
    {'U', {0x11,0x11,0x11,0x11,0x11,0x11,0x0E}}, {'V', {0x11,0x11,0x11,0x11,0x11,0x0A,0x04}},
    {'W', {0x11,0x11,0x11,0x15,0x15,0x1B,0x11}}, {'X', {0x11,0x11,0x0A,0x04,0x0A,0x11,0x11}},
    {'Y', {0x11,0x11,0x0A,0x04,0x04,0x04,0x04}}, {'Z', {0x1F,0x01,0x02,0x04,0x08,0x10,0x1F}},
    {'0', {0x0E,0x11,0x13,0x15,0x19,0x11,0x0E}}, {'1', {0x04,0x0C,0x04,0x04,0x04,0x04,0x0E}},
    {'2', {0x0E,0x11,0x01,0x02,0x04,0x08,0x1F}}, {'3', {0x1E,0x01,0x01,0x0E,0x01,0x01,0x1E}},
    {'4', {0x02,0x06,0x0A,0x12,0x1F,0x02,0x02}}, {'5', {0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E}},
    {'6', {0x06,0x08,0x10,0x1E,0x11,0x11,0x0E}}, {'7', {0x1F,0x01,0x02,0x04,0x08,0x08,0x08}},
    {'8', {0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E}}, {'9', {0x0E,0x11,0x11,0x0F,0x01,0x02,0x0C}},
    {'<', {0x02,0x04,0x08,0x10,0x08,0x04,0x02}}, {' ', {0x00,0x00,0x00,0x00,0x00,0x00,0x00}},
};

struct TouchKey {
    float x0, y0, x1, y1;  // Normalized 0..1 screen coords (top-left origin)
    const char* label;
    uint32_t vk;
};

struct RecompApp {
    android_app* state = nullptr;

    EGLDisplay display = EGL_NO_DISPLAY;
    EGLSurface surface = EGL_NO_SURFACE;
    EGLContext context = EGL_NO_CONTEXT;
    int winW = 0;
    int winH = 0;

    // Always-on edge-to-edge fullscreen viewport in screen pixels (top-left origin)
    int vpX = 0, vpY = 0, vpW = 800, vpH = 600;

    GLuint texProg = 0;
    GLint texAttrPos = -1, texAttrUv = -1, texUniTex = -1;
    GLuint solidProg = 0;
    GLint solidAttrPos = -1, solidUniColor = -1;
    GLuint frameTex = 0;
    GLuint hudTex = 0;

    tw2::FrameSnapshot snap;
    uint64_t uploadedSeq = 0;

    bool rightClickMode = false;
    bool kbVisible = false;
    bool hudDirty = true;
    bool pointerDown = false;
    bool pointerWasRight = false;

    uint32_t lastTapMs = 0;
    int lastTapX = -1000;
    int lastTapY = -1000;

    std::vector<TouchKey> kbKeys;
    std::thread gameThread;
    std::atomic<bool> gameStarted{false};
};

void buildKeyboardLayout(RecompApp& app) {
    app.kbKeys.clear();
    const char* rows[3] = {"1234567890", "QWERTYUIOP", "ASDFGHJKL"};
    const float topY = 0.56f;
    const float rowH = 0.10f;
    for (int r = 0; r < 3; ++r) {
        const size_t n = std::strlen(rows[r]);
        const float margin = 0.06f;
        const float kw = (1.0f - 2.0f * margin) / static_cast<float>(n);
        for (size_t c = 0; c < n; ++c) {
            TouchKey k{};
            k.x0 = margin + c * kw + 0.004f;
            k.x1 = margin + (c + 1) * kw - 0.004f;
            k.y0 = topY + r * rowH + 0.006f;
            k.y1 = topY + (r + 1) * rowH - 0.006f;
            static char lbls[32][2];
            static int li = 0;
            int idx = li++ % 32;
            lbls[idx][0] = rows[r][c];
            lbls[idx][1] = '\0';
            k.label = lbls[idx];
            k.vk = static_cast<uint32_t>(rows[r][c]);
            app.kbKeys.push_back(k);
        }
    }
    // Bottom row: Z..M + SPACE + BKSP + OK(ENTER)
    const char* row4 = "ZXCVBNM";
    const float y0 = topY + 3.0f * rowH + 0.006f;
    const float y1 = topY + 4.0f * rowH - 0.006f;
    float x = 0.06f;
    const float kw = 0.072f;
    for (size_t c = 0; c < 7; ++c) {
        static char lbl4[8][2];
        lbl4[c][0] = row4[c];
        lbl4[c][1] = '\0';
        app.kbKeys.push_back({x + 0.003f, y0, x + kw - 0.003f, y1, lbl4[c], static_cast<uint32_t>(row4[c])});
        x += kw;
    }
    app.kbKeys.push_back({x + 0.004f, y0, x + 0.13f, y1, "SPC", 0x20u});
    x += 0.135f;
    app.kbKeys.push_back({x + 0.004f, y0, x + 0.11f, y1, "<", 0x08u});
    x += 0.115f;
    app.kbKeys.push_back({x + 0.004f, y0, 0.94f, y1, "OK", 0x0Du});
}

void drawTextToRgba(uint32_t* buf, int bw, int bh, int x, int y, const char* txt, uint32_t col, int scale) {
    int cx = x;
    for (const char* p = txt; *p; ++p) {
        char ch = static_cast<char>(std::toupper(static_cast<unsigned char>(*p)));
        const Glyph5x7* g = nullptr;
        for (const auto& entry : kFont) {
            if (entry.ch == ch) { g = &entry; break; }
        }
        if (g) {
            for (int row = 0; row < 7; ++row) {
                for (int colBit = 0; colBit < 5; ++colBit) {
                    if ((g->rows[row] & (1u << (4 - colBit))) == 0) continue;
                    for (int sy = 0; sy < scale; ++sy) {
                        for (int sx = 0; sx < scale; ++sx) {
                            int px = cx + colBit * scale + sx;
                            int py = y + row * scale + sy;
                            if (px >= 0 && py >= 0 && px < bw && py < bh) {
                                buf[py * bw + px] = col;
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * scale;
    }
}

void fillBoxRgba(uint32_t* buf, int bw, int bh, int x0, int y0, int x1, int y1, uint32_t fill, uint32_t border) {
    x0 = std::max(0, std::min(bw, x0));
    x1 = std::max(0, std::min(bw, x1));
    y0 = std::max(0, std::min(bh, y0));
    y1 = std::max(0, std::min(bh, y1));
    for (int y = y0; y < y1; ++y) {
        for (int x = x0; x < x1; ++x) {
            bool edge = (x == x0 || x == x1 - 1 || y == y0 || y == y1 - 1);
            buf[y * bw + x] = edge ? border : fill;
        }
    }
}

GLuint compileShader(GLenum type, const char* src) {
    GLuint sh = glCreateShader(type);
    glShaderSource(sh, 1, &src, nullptr);
    glCompileShader(sh);
    GLint ok = GL_FALSE;
    glGetShaderiv(sh, GL_COMPILE_STATUS, &ok);
    if (ok != GL_TRUE) {
        char log[512] = {0};
        glGetShaderInfoLog(sh, sizeof(log) - 1, nullptr, log);
        LOGE("compileShader failed: %s", log);
        glDeleteShader(sh);
        return 0;
    }
    return sh;
}

GLuint linkProgram(const char* vsSrc, const char* fsSrc) {
    GLuint vs = compileShader(GL_VERTEX_SHADER, vsSrc);
    GLuint fs = compileShader(GL_FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return 0;
    GLuint p = glCreateProgram();
    glAttachShader(p, vs);
    glAttachShader(p, fs);
    glLinkProgram(p);
    GLint linked = GL_FALSE;
    glGetProgramiv(p, GL_LINK_STATUS, &linked);
    glDeleteShader(vs);
    glDeleteShader(fs);
    if (linked != GL_TRUE) {
        char log[512] = {0};
        glGetProgramInfoLog(p, sizeof(log) - 1, nullptr, log);
        LOGE("linkProgram failed: %s", log);
        glDeleteProgram(p);
        return 0;
    }
    return p;
}

void computeViewport(RecompApp& app) {
    if (app.winW <= 0 || app.winH <= 0) return;
    // Always fill the entire screen edge-to-edge (no black bars).
    app.vpX = 0;
    app.vpY = 0;
    app.vpW = app.winW;
    app.vpH = app.winH;
}

void rebuildHudTexture(RecompApp& app) {
    constexpr int hw = 640, hh = 360;
    std::vector<uint32_t> rgba(hw * hh, 0x00000000u);

    auto drawBtn = [&](float nx0, float ny0, float nx1, float ny1, const char* lbl, bool active) {
        int x0 = static_cast<int>(nx0 * hw), y0 = static_cast<int>(ny0 * hh);
        int x1 = static_cast<int>(nx1 * hw), y1 = static_cast<int>(ny1 * hh);
        uint32_t fill = active ? 0xD02080E0u : 0xB0202834u;
        uint32_t bdr  = active ? 0xFF80D0FFu : 0xD08899AAu;
        fillBoxRgba(rgba.data(), hw, hh, x0, y0, x1, y1, fill, bdr);
        int tw = static_cast<int>(std::strlen(lbl)) * 12;
        int tx = x0 + (x1 - x0 - tw) / 2;
        int ty = y0 + (y1 - y0 - 14) / 2;
        drawTextToRgba(rgba.data(), hw, hh, tx, ty, lbl, 0xFFFFFFFFu, 2);
    };

    // Right-edge compact HUD buttons: RMB, KB, ESC
    drawBtn(0.915f, 0.05f, 0.992f, 0.17f, "RMB", app.rightClickMode);
    drawBtn(0.915f, 0.20f, 0.992f, 0.32f, "KB", app.kbVisible);
    drawBtn(0.915f, 0.35f, 0.992f, 0.47f, "ESC", false);

    if (app.kbVisible) {
        fillBoxRgba(rgba.data(), hw, hh, 30, static_cast<int>(0.54f * hh),
                    hw - 30, hh - 4, 0xCC101620u, 0xFF6080A0u);
        for (const auto& k : app.kbKeys) {
            drawBtn(k.x0, k.y0, k.x1, k.y1, k.label, false);
        }
    }

    glBindTexture(GL_TEXTURE_2D, app.hudTex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, hw, hh, 0, GL_RGBA, GL_UNSIGNED_BYTE, rgba.data());
    app.hudDirty = false;
}

bool initGl(RecompApp& app) {
    app.display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (app.display == EGL_NO_DISPLAY) {
        LOGE("eglGetDisplay failed");
        return false;
    }
    if (!eglInitialize(app.display, nullptr, nullptr)) {
        LOGE("eglInitialize failed");
        return false;
    }

    const EGLint cfgAttribsRgba[] = {
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    const EGLint cfgAttribsRgb[] = {
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
        EGL_NONE
    };
    const EGLint cfgAttribsMin[] = {
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
        EGL_NONE
    };
    EGLConfig cfg = nullptr;
    EGLint num = 0;
    if ((!eglChooseConfig(app.display, cfgAttribsRgba, &cfg, 1, &num) || num == 0) &&
        (!eglChooseConfig(app.display, cfgAttribsRgb, &cfg, 1, &num) || num == 0) &&
        (!eglChooseConfig(app.display, cfgAttribsMin, &cfg, 1, &num) || num == 0)) {
        LOGE("eglChooseConfig failed (all fallbacks)");
        return false;
    }

    app.surface = eglCreateWindowSurface(app.display, cfg, app.state->window, nullptr);
    const EGLint ctxAttribs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    app.context = eglCreateContext(app.display, cfg, EGL_NO_CONTEXT, ctxAttribs);
    if (app.surface == EGL_NO_SURFACE || app.context == EGL_NO_CONTEXT) {
        LOGE("eglCreateWindowSurface/Context failed");
        return false;
    }
    if (!eglMakeCurrent(app.display, app.surface, app.surface, app.context)) {
        LOGE("eglMakeCurrent failed");
        return false;
    }
    eglSwapInterval(app.display, 1);

    eglQuerySurface(app.display, app.surface, EGL_WIDTH, &app.winW);
    eglQuerySurface(app.display, app.surface, EGL_HEIGHT, &app.winH);
    computeViewport(app);
    LOGI("initGl OK: surface=%dx%d", app.winW, app.winH);

    app.texProg = linkProgram(kVertSrc, kFragSrc);
    app.texAttrPos = glGetAttribLocation(app.texProg, "a_pos");
    app.texAttrUv = glGetAttribLocation(app.texProg, "a_uv");
    app.texUniTex = glGetUniformLocation(app.texProg, "u_tex");

    app.solidProg = linkProgram(kVertSrc, kSolidFragSrc);
    app.solidAttrPos = glGetAttribLocation(app.solidProg, "a_pos");
    app.solidUniColor = glGetUniformLocation(app.solidProg, "u_color");

    glGenTextures(1, &app.frameTex);
    glBindTexture(GL_TEXTURE_2D, app.frameTex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    std::vector<uint32_t> blank(tw2::kScreenWidth * tw2::kScreenHeight, 0xFF000000u);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, tw2::kScreenWidth, tw2::kScreenHeight, 0,
                 GL_RGBA, GL_UNSIGNED_BYTE, blank.data());

    glGenTextures(1, &app.hudTex);
    glBindTexture(GL_TEXTURE_2D, app.hudTex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    app.hudDirty = true;
    app.uploadedSeq = 0;

    return true;
}

void destroyGl(RecompApp& app) {
    if (app.display != EGL_NO_DISPLAY) {
        eglMakeCurrent(app.display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        if (app.context != EGL_NO_CONTEXT) eglDestroyContext(app.display, app.context);
        if (app.surface != EGL_NO_SURFACE) eglDestroySurface(app.display, app.surface);
        eglTerminate(app.display);
    }
    app.display = EGL_NO_DISPLAY;
    app.surface = EGL_NO_SURFACE;
    app.context = EGL_NO_CONTEXT;
    app.frameTex = 0;
    app.hudTex = 0;
    app.texProg = 0;
    app.solidProg = 0;
}

void drawTexturedQuad(const RecompApp& app, GLuint tex, float x0, float y0, float x1, float y1) {
    const float verts[16] = {
        x0, y1, 0.0f, 1.0f,
        x1, y1, 1.0f, 1.0f,
        x0, y0, 0.0f, 0.0f,
        x1, y0, 1.0f, 0.0f,
    };
    glUseProgram(app.texProg);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, tex);
    glUniform1i(app.texUniTex, 0);
    glEnableVertexAttribArray(static_cast<GLuint>(app.texAttrPos));
    glEnableVertexAttribArray(static_cast<GLuint>(app.texAttrUv));
    glVertexAttribPointer(static_cast<GLuint>(app.texAttrPos), 2, GL_FLOAT, GL_FALSE, 16, verts);
    glVertexAttribPointer(static_cast<GLuint>(app.texAttrUv), 2, GL_FLOAT, GL_FALSE, 16, verts + 2);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
}

void renderFrame(RecompApp& app) {
    if (app.display == EGL_NO_DISPLAY || app.surface == EGL_NO_SURFACE) return;

    EGLint curW = 0, curH = 0;
    eglQuerySurface(app.display, app.surface, EGL_WIDTH, &curW);
    eglQuerySurface(app.display, app.surface, EGL_HEIGHT, &curH);
    if (curW > 0 && curH > 0 && (curW != app.winW || curH != app.winH)) {
        app.winW = curW;
        app.winH = curH;
        computeViewport(app);
        LOGI("Surface resized to %dx%d", app.winW, app.winH);
    }
    if (app.winW <= 0 || app.winH <= 0) return;

    if (tw2::gapiCopyFrontBuffer(app.snap, app.uploadedSeq) && !app.snap.rgba.empty()) {
        if (app.uploadedSeq == 0) {
            LOGI("First game frame uploaded: seq=%llu (%dx%d)",
                 static_cast<unsigned long long>(app.snap.seq), app.snap.width, app.snap.height);
        }
        glBindTexture(GL_TEXTURE_2D, app.frameTex);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, app.snap.width, app.snap.height,
                        GL_RGBA, GL_UNSIGNED_BYTE, app.snap.rgba.data());
        app.uploadedSeq = app.snap.seq;
    }
    if (app.hudDirty) rebuildHudTexture(app);

    glViewport(0, 0, app.winW, app.winH);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glDisable(GL_BLEND);

    // Edge-to-edge fullscreen game quad
    drawTexturedQuad(app, app.frameTex, -1.0f, 1.0f, 1.0f, -1.0f);

    // Alpha-blended HUD & virtual keyboard overlay
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    drawTexturedQuad(app, app.hudTex, -1.0f, 1.0f, 1.0f, -1.0f);

    eglSwapBuffers(app.display, app.surface);
}

void postKey(uint32_t vk) {
    uint32_t hwnd = tw2::win32Runtime().findWindow("GameFactoryApp", "");
    if (hwnd == 0) hwnd = 0x00010001u;
    tw2::Win32Msg down{hwnd, kWmKeyDown, vk, 1u, tw2::Win32Runtime::tickCountMs(), 0, 0};
    tw2::Win32Msg up{hwnd, kWmKeyUp, vk, 0xC0000001u, tw2::Win32Runtime::tickCountMs(), 0, 0};
    tw2::win32Runtime().postMessage(down);
    tw2::win32Runtime().postMessage(up);
}

void postMouse(uint32_t msg, int lx, int ly, uint32_t wParam) {
    lx = std::max(0, std::min(tw2::kScreenWidth - 1, lx));
    ly = std::max(0, std::min(tw2::kScreenHeight - 1, ly));
    tw2::win32Runtime().setCursorPos(lx, ly);
    uint32_t hwnd = tw2::win32Runtime().findWindow("GameFactoryApp", "");
    if (hwnd == 0) hwnd = 0x00010001u;
    uint32_t lParam = (static_cast<uint32_t>(ly) << 16) | (static_cast<uint32_t>(lx) & 0xFFFFu);
    tw2::Win32Msg m{hwnd, msg, wParam, lParam, tw2::Win32Runtime::tickCountMs(), lx, ly};
    tw2::win32Runtime().postMessage(m);
}

bool startGuestEngine(RecompApp& app) {
    if (app.gameStarted.exchange(true)) return true;

    const char* ext = app.state->activity->externalDataPath;
    const char* intl = app.state->activity->internalDataPath;
    const std::string dataDir = (ext ? std::string(ext) : (intl ? std::string(intl) : "")) + "/tw2";
    const std::string saveDir = (intl ? std::string(intl) : (ext ? std::string(ext) : "")) + "/tw2_save";
    mkdirRecursive(dataDir);
    mkdirRecursive(saveDir);
    LOGI("startGuestEngine: dataDir=%s saveDir=%s", dataDir.c_str(), saveDir.c_str());

    if (!tw2::guestArena().init()) {
        LOGE("GuestArena::init failed");
        return false;
    }
    LOGI("GuestArena initialized (4 GB reserved)");

    // Preload APK assets/tw2/* once into zero-copy shared cache, then load Tradewinds2.exe.
    bool loadedPe = false;
    AAssetManager* mgr = app.state->activity->assetManager;
    if (mgr != nullptr) {
        tw2::win32Runtime().setAssetManager(mgr);
        if (auto exeBuf = tw2::win32Runtime().findCachedAsset("Tradewinds2.exe")) {
            loadedPe = tw2::guestArena().loadPeFromBytes(exeBuf->data(), exeBuf->size());
            LOGI("Loaded Tradewinds2.exe from cached APK asset (%zu bytes) -> %d",
                 exeBuf->size(), loadedPe ? 1 : 0);
        }
    }
    if (!loadedPe) {
        loadedPe = tw2::guestArena().loadPeFromFile(dataDir + "/Tradewinds2.exe");
    }
    if (!loadedPe) {
        LOGE("Tradewinds2.exe not found in APK assets or %s", dataDir.c_str());
        return false;
    }

    tw2::win32Runtime().configurePaths(dataDir, saveDir);

    app.gameThread = std::thread([]() {
        uint32_t stackTop = 0, tebVa = 0;
        if (!tw2::guestArena().allocThreadSlot(stackTop, tebVa)) {
            LOGE("allocThreadSlot failed");
            return;
        }
        CpuContext ctx{};
        ctx.mem = tw2::guestArena().base();
        ctx.esp = stackTop;
        ctx.fs0 = 0xFFFFFFFFu;
        ctx.teb_self = tebVa;
        ctx.fpu_cw = 0x027Fu;
        LOGI("Launching Tradewinds2.exe at real OEP 0x0045CABE");
        push32(&ctx, 0xDEAD0001u);
        sub_45cabe(&ctx);
        LOGI("Tradewinds2.exe exited cleanly (eax=0x%08x)", ctx.eax);
    });
    return true;
}

void handleCmd(android_app* state, int32_t cmd) {
    auto* app = static_cast<RecompApp*>(state->userData);
    switch (cmd) {
        case APP_CMD_INIT_WINDOW:
            if (state->window != nullptr) {
                ANativeActivity_setWindowFlags(
                    state->activity, AWINDOW_FLAG_FULLSCREEN | AWINDOW_FLAG_KEEP_SCREEN_ON, 0);
                if (initGl(*app)) {
                    startGuestEngine(*app);
                }
            }
            break;
        case APP_CMD_WINDOW_RESIZED:
        case APP_CMD_CONFIG_CHANGED:
            if (app->display != EGL_NO_DISPLAY && app->surface != EGL_NO_SURFACE) {
                eglQuerySurface(app->display, app->surface, EGL_WIDTH, &app->winW);
                eglQuerySurface(app->display, app->surface, EGL_HEIGHT, &app->winH);
                computeViewport(*app);
            }
            break;
        case APP_CMD_TERM_WINDOW:
            destroyGl(*app);
            break;
        case APP_CMD_RESUME:
        case APP_CMD_GAINED_FOCUS:
            ANativeActivity_setWindowFlags(
                state->activity, AWINDOW_FLAG_FULLSCREEN | AWINDOW_FLAG_KEEP_SCREEN_ON, 0);
            tw2::bassSetPaused(false);
            break;
        case APP_CMD_LOST_FOCUS:
        case APP_CMD_PAUSE:
            tw2::bassSetPaused(true);
            break;
        case APP_CMD_DESTROY: {
            tw2::Win32Msg q{};
            q.message = kWmQuit;
            tw2::win32Runtime().postMessage(q);
            break;
        }
        default:
            break;
    }
}

int32_t handleInput(android_app* state, AInputEvent* event) {
    auto* app = static_cast<RecompApp*>(state->userData);
    const int32_t type = AInputEvent_getType(event);

    if (type == AINPUT_EVENT_TYPE_KEY) {
        const int32_t act = AKeyEvent_getAction(event);
        const int32_t code = AKeyEvent_getKeyCode(event);
        if (code == AKEYCODE_BACK && act == AKEY_EVENT_ACTION_UP) {
            if (app->kbVisible) {
                app->kbVisible = false;
                app->hudDirty = true;
            } else {
                postKey(0x1Bu);  // VK_ESCAPE
            }
            return 1;
        }
        return 0;
    }

    if (type != AINPUT_EVENT_TYPE_MOTION || app->winW <= 0 || app->winH <= 0) return 0;

    const int32_t action = AMotionEvent_getAction(event) & AMOTION_EVENT_ACTION_MASK;
    const float sx = AMotionEvent_getX(event, 0);
    const float sy = AMotionEvent_getY(event, 0);
    const float nx = sx / static_cast<float>(app->winW);
    const float ny = sy / static_cast<float>(app->winH);

    // Check HUD buttons on touch down
    if (action == AMOTION_EVENT_ACTION_DOWN) {
        if (nx >= 0.915f && nx <= 0.992f) {
            if (ny >= 0.05f && ny <= 0.17f) {
                app->rightClickMode = !app->rightClickMode;
                app->hudDirty = true;
                return 1;
            }
            if (ny >= 0.20f && ny <= 0.32f) {
                app->kbVisible = !app->kbVisible;
                app->hudDirty = true;
                return 1;
            }
            if (ny >= 0.35f && ny <= 0.47f) {
                postKey(0x1Bu);  // VK_ESCAPE
                return 1;
            }
        }
        if (app->kbVisible && ny >= 0.54f) {
            for (const auto& k : app->kbKeys) {
                if (nx >= k.x0 && nx <= k.x1 && ny >= k.y0 && ny <= k.y1) {
                    postKey(k.vk);
                    if (k.vk == 0x0Du) {
                        app->kbVisible = false;
                        app->hudDirty = true;
                    }
                    return 1;
                }
            }
            return 1;
        }
    }

    // Map touch to 800x600 logical game coordinates
    const int lx = static_cast<int>((sx - app->vpX) * tw2::kScreenWidth / std::max(1, app->vpW));
    const int ly = static_cast<int>((sy - app->vpY) * tw2::kScreenHeight / std::max(1, app->vpH));

    if (action == AMOTION_EVENT_ACTION_DOWN) {
        app->pointerDown = true;
        app->pointerWasRight = app->rightClickMode;
        const uint32_t nowMs = tw2::Win32Runtime::tickCountMs();
        const bool isDblClick = !app->pointerWasRight &&
                                (nowMs - app->lastTapMs <= 320u) &&
                                (std::abs(lx - app->lastTapX) <= 32) &&
                                (std::abs(ly - app->lastTapY) <= 32);
        app->lastTapMs = nowMs;
        app->lastTapX = lx;
        app->lastTapY = ly;

        postMouse(kWmMouseMove, lx, ly, 0u);
        postMouse(app->pointerWasRight ? kWmRButtonDown : kWmLButtonDown,
                  lx, ly, app->pointerWasRight ? 2u : 1u);
        if (isDblClick) {
            postMouse(kWmLButtonDblClk, lx, ly, 1u);
            app->lastTapMs = 0;  // avoid triple-tap re-triggering immediately
        }
        return 1;
    }
    if (action == AMOTION_EVENT_ACTION_MOVE && app->pointerDown) {
        postMouse(kWmMouseMove, lx, ly, app->pointerWasRight ? 2u : 1u);
        return 1;
    }
    if ((action == AMOTION_EVENT_ACTION_UP || action == AMOTION_EVENT_ACTION_CANCEL) && app->pointerDown) {
        app->pointerDown = false;
        postMouse(kWmMouseMove, lx, ly, 0u);
        postMouse(app->pointerWasRight ? kWmRButtonUp : kWmLButtonUp, lx, ly, 0u);
        if (app->pointerWasRight) {
            app->rightClickMode = false;  // one-shot RMB tap
            app->hudDirty = true;
        }
        return 1;
    }
    return 0;
}

}  // namespace

void android_main(android_app* state) {
    initBootLog(state->activity);
    LOGI("android_main entered");
    RecompApp app;
    app.state = state;
    buildKeyboardLayout(app);
    state->userData = &app;
    state->onAppCmd = handleCmd;
    state->onInputEvent = handleInput;

    while (true) {
        int events = 0;
        android_poll_source* source = nullptr;
        // Block only while no EGL surface is active; once initGl() creates the display,
        // re-evaluate timeout live so queued events drain with timeout=0 and renderFrame() runs!
        while (ALooper_pollOnce((app.display != EGL_NO_DISPLAY) ? 0 : -1,
                                nullptr, &events,
                                reinterpret_cast<void**>(&source)) >= 0) {
            if (source != nullptr) source->process(state, source);
            if (state->destroyRequested != 0) break;
        }
        if (state->destroyRequested != 0) break;
        if (app.display != EGL_NO_DISPLAY) {
            renderFrame(app);
        }
    }

    tw2::Win32Msg q{};
    q.message = kWmQuit;
    tw2::win32Runtime().postMessage(q);
    if (app.gameThread.joinable()) app.gameThread.detach();
    destroyGl(app);
}
