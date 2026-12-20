// NativeActivity shell for the Tradewinds 2 engine port.
//
// Milestone 1: prove the pipeline on device. It locates the player's own copy
// of the game data, parses every "*.data" pack, decodes real sprites out of
// them, renders them in a paged grid and writes a diagnostics report next to
// the data. No game data ships inside the APK.

#include <android_native_app_glue.h>
#include <android/asset_manager.h>
#include <android/input.h>
#include <android/keycodes.h>
#include <android/log.h>
#include <android/looper.h>
#include <android/native_activity.h>

#include <EGL/egl.h>
#include <GLES2/gl2.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "pack.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-function"
#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#pragma GCC diagnostic pop

#define LOG_TAG "tw2"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#ifndef TW2_HAS_RECOMP

namespace {

constexpr int kPageSize = 24;
constexpr int kMaxTextureDim = 2048;

const char* kVertexShader =
        "attribute vec2 a_pos;\n"
        "attribute vec2 a_uv;\n"
        "varying vec2 v_uv;\n"
        "void main() {\n"
        "  v_uv = a_uv;\n"
        "  gl_Position = vec4(a_pos, 0.0, 1.0);\n"
        "}\n";

const char* kFragmentShader =
        "precision mediump float;\n"
        "varying vec2 v_uv;\n"
        "uniform sampler2D u_tex;\n"
        "void main() {\n"
        "  vec4 c = texture2D(u_tex, v_uv);\n"
        "  if (c.a < 0.05) discard;\n"
        "  gl_FragColor = c;\n"
        "}\n";

struct ImageRef {
    int pack = 0;
    size_t entry = 0;
};

struct Sprite {
    GLuint tex = 0;
    int w = 0;
    int h = 0;
};

struct App {
    android_app* state = nullptr;

    std::string dataDir;
    std::string reportPath;
    std::string dataSource;
    std::vector<tw2::Pack> packs;
    std::vector<ImageRef> images;

    EGLDisplay display = EGL_NO_DISPLAY;
    EGLSurface surface = EGL_NO_SURFACE;
    EGLContext context = EGL_NO_CONTEXT;
    int width = 0;
    int height = 0;

    GLuint program = 0;
    GLuint vbo = 0;
    GLint attrPos = -1;
    GLint attrUv = -1;
    GLint uniTex = -1;

    int page = 0;
    int decoded = 0;
    int rejected = 0;
    std::vector<Sprite> sprites;
    bool dirty = true;
};

int pageCount(const App& app) {
    if (app.images.empty()) return 1;
    return static_cast<int>((app.images.size() + kPageSize - 1) / kPageSize);
}

GLuint compileShader(GLenum type, const char* src) {
    GLuint shader = glCreateShader(type);
    glShaderSource(shader, 1, &src, nullptr);
    glCompileShader(shader);
    GLint ok = GL_FALSE;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (ok != GL_TRUE) {
        char log[512] = {0};
        glGetShaderInfoLog(shader, sizeof(log) - 1, nullptr, log);
        LOGE("shader compile failed: %s", log);
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

bool initGl(App& app) {
    app.display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (app.display == EGL_NO_DISPLAY) {
        LOGE("eglGetDisplay failed");
        return false;
    }
    if (!eglInitialize(app.display, nullptr, nullptr)) {
        LOGE("eglInitialize failed");
        return false;
    }

    const EGLint configAttribs[] = {EGL_RENDERABLE_TYPE,
                                    EGL_OPENGL_ES2_BIT,
                                    EGL_SURFACE_TYPE,
                                    EGL_WINDOW_BIT,
                                    EGL_RED_SIZE,
                                    8,
                                    EGL_GREEN_SIZE,
                                    8,
                                    EGL_BLUE_SIZE,
                                    8,
                                    EGL_DEPTH_SIZE,
                                    0,
                                    EGL_NONE};
    EGLConfig config = nullptr;
    EGLint configCount = 0;
    if (!eglChooseConfig(app.display, configAttribs, &config, 1, &configCount) || configCount < 1) {
        LOGE("no matching EGL config");
        return false;
    }

    app.surface = eglCreateWindowSurface(app.display, config, app.state->window, nullptr);
    if (app.surface == EGL_NO_SURFACE) {
        LOGE("eglCreateWindowSurface failed");
        return false;
    }

    const EGLint contextAttribs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    app.context = eglCreateContext(app.display, config, EGL_NO_CONTEXT, contextAttribs);
    if (app.context == EGL_NO_CONTEXT) {
        LOGE("eglCreateContext failed");
        return false;
    }
    if (!eglMakeCurrent(app.display, app.surface, app.surface, app.context)) {
        LOGE("eglMakeCurrent failed");
        return false;
    }

    eglQuerySurface(app.display, app.surface, EGL_WIDTH, &app.width);
    eglQuerySurface(app.display, app.surface, EGL_HEIGHT, &app.height);
    LOGI("surface %dx%d", app.width, app.height);

    const GLuint vs = compileShader(GL_VERTEX_SHADER, kVertexShader);
    const GLuint fs = compileShader(GL_FRAGMENT_SHADER, kFragmentShader);
    if (vs == 0 || fs == 0) return false;

    app.program = glCreateProgram();
    glAttachShader(app.program, vs);
    glAttachShader(app.program, fs);
    glLinkProgram(app.program);
    GLint linked = GL_FALSE;
    glGetProgramiv(app.program, GL_LINK_STATUS, &linked);
    glDeleteShader(vs);
    glDeleteShader(fs);
    if (linked != GL_TRUE) {
        LOGE("program link failed");
        return false;
    }

    app.attrPos = glGetAttribLocation(app.program, "a_pos");
    app.attrUv = glGetAttribLocation(app.program, "a_uv");
    app.uniTex = glGetUniformLocation(app.program, "u_tex");
    glGenBuffers(1, &app.vbo);
    return true;
}

void releaseSprites(App& app) {
    for (Sprite& s : app.sprites) {
        if (s.tex != 0) glDeleteTextures(1, &s.tex);
    }
    app.sprites.clear();
}

void destroyGl(App& app) {
    releaseSprites(app);
    if (app.vbo != 0) {
        glDeleteBuffers(1, &app.vbo);
        app.vbo = 0;
    }
    if (app.program != 0) {
        glDeleteProgram(app.program);
        app.program = 0;
    }
    if (app.display != EGL_NO_DISPLAY) {
        eglMakeCurrent(app.display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        if (app.context != EGL_NO_CONTEXT) eglDestroyContext(app.display, app.context);
        if (app.surface != EGL_NO_SURFACE) eglDestroySurface(app.display, app.surface);
        eglTerminate(app.display);
    }
    app.display = EGL_NO_DISPLAY;
    app.surface = EGL_NO_SURFACE;
    app.context = EGL_NO_CONTEXT;
}

void loadPage(App& app) {
    releaseSprites(app);
    if (app.images.empty()) return;

    const int start = app.page * kPageSize;
    const int end = std::min<int>(static_cast<int>(app.images.size()), start + kPageSize);
    for (int i = start; i < end; ++i) {
        const ImageRef& ref = app.images[i];
        const tw2::PackEntry& entry = app.packs[ref.pack].entries()[ref.entry];
        int w = 0, h = 0, channels = 0;
        unsigned char* pixels = stbi_load_from_memory(
                app.packs[ref.pack].bytes(entry), static_cast<int>(entry.size), &w, &h, &channels, 4);
        if (pixels == nullptr) {
            ++app.rejected;
            LOGE("decode failed: %s (%s)", entry.name.c_str(), stbi_failure_reason());
            continue;
        }
        if (w > kMaxTextureDim || h > kMaxTextureDim) {
            stbi_image_free(pixels);
            ++app.rejected;
            LOGI("skipped oversized %s %dx%d", entry.name.c_str(), w, h);
            continue;
        }
        Sprite s;
        s.w = w;
        s.h = h;
        glGenTextures(1, &s.tex);
        glBindTexture(GL_TEXTURE_2D, s.tex);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        stbi_image_free(pixels);
        app.sprites.push_back(s);
        ++app.decoded;
    }
    LOGI("page %d: %zu sprites", app.page, app.sprites.size());
}

void pushQuad(float x, float y, float w, float h, float* out) {
    const float x1 = 2.0f * x - 1.0f;
    const float y1 = 1.0f - 2.0f * y;
    const float x2 = 2.0f * (x + w) - 1.0f;
    const float y2 = 1.0f - 2.0f * (y + h);
    const float verts[24] = {x1, y1, 0, 0, x2, y1, 1, 0, x1, y2, 0, 1,
                             x2, y1, 1, 0, x2, y2, 1, 1, x1, y2, 0, 1};
    for (int i = 0; i < 24; ++i) out[i] = verts[i];
}

void drawFrame(App& app) {
    if (app.display == EGL_NO_DISPLAY || app.surface == EGL_NO_SURFACE) return;

    glViewport(0, 0, app.width, app.height);
    glClearColor(0.05f, 0.07f, 0.12f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    if (!app.sprites.empty()) {
        glUseProgram(app.program);
        glActiveTexture(GL_TEXTURE0);
        glUniform1i(app.uniTex, 0);
        glBindBuffer(GL_ARRAY_BUFFER, app.vbo);
        glEnableVertexAttribArray(app.attrPos);
        glEnableVertexAttribArray(app.attrUv);
        glVertexAttribPointer(app.attrPos, 2, GL_FLOAT, GL_FALSE, 16, static_cast<void*>(nullptr));
        glVertexAttribPointer(app.attrUv, 2, GL_FLOAT, GL_FALSE, 16,
                              reinterpret_cast<void*>(8));
        glEnable(GL_BLEND);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

        const int count = static_cast<int>(app.sprites.size());
        const int cols = static_cast<int>(std::ceil(std::sqrt(static_cast<float>(count))));
        const int rows = (count + cols - 1) / cols;
        const float cellW = 1.0f / cols;
        const float cellH = 1.0f / rows;
        float verts[24];

        for (int i = 0; i < count; ++i) {
            const Sprite& s = app.sprites[i];
            const float aspect = static_cast<float>(s.w) / static_cast<float>(s.h);
            float w = cellW * 0.92f;
            float h = cellH * 0.92f;
            if (w / h > aspect) {
                w = h * aspect;
            } else {
                h = w / aspect;
            }
            const int col = i % cols;
            const int row = i / cols;
            const float x = col * cellW + (cellW - w) * 0.5f;
            const float y = row * cellH + (cellH - h) * 0.5f;

            pushQuad(x, y, w, h, verts);
            glBufferData(GL_ARRAY_BUFFER, sizeof(verts), verts, GL_DYNAMIC_DRAW);
            glBindTexture(GL_TEXTURE_2D, s.tex);
            glDrawArrays(GL_TRIANGLES, 0, 6);
        }
        glDisable(GL_BLEND);
    }

    eglSwapBuffers(app.display, app.surface);
}

void writeReport(App& app) {
    std::string out = "Tradewinds 2 port, pack diagnostics\n";
    out += "source: " + app.dataSource + "\n";
    out += "data dir: " + app.dataDir + "\n\n";
    out += tw2::buildReport(app.packs);
    char line[256];
    std::snprintf(line, sizeof(line), "\nimages: %zu  pages: %d  decoded: %d  rejected: %d\n",
                  app.images.size(), pageCount(app), app.decoded, app.rejected);
    out += line;

    FILE* f = std::fopen(app.reportPath.c_str(), "wb");
    if (f == nullptr) {
        LOGE("cannot write %s", app.reportPath.c_str());
        return;
    }
    std::fwrite(out.data(), 1, out.size(), f);
    std::fclose(f);
    LOGI("report written to %s", app.reportPath.c_str());
    LOGI("%s", out.c_str());
}

void collectImages(App& app) {
    app.images.clear();
    for (int p = 0; p < static_cast<int>(app.packs.size()); ++p) {
        const auto& entries = app.packs[p].entries();
        for (size_t i = 0; i < entries.size(); ++i) {
            const std::string& name = entries[i].name;
            const size_t dot = name.find_last_of('.');
            if (dot == std::string::npos) continue;
            std::string ext = name.substr(dot + 1);
            for (char& c : ext) c = static_cast<char>(std::tolower(c));
            if (ext == "png" || ext == "jpg" || ext == "jpeg") app.images.push_back({p, i});
        }
    }
}

// Packs packaged into the APK under assets/tw2/. Assets are stored with
// noCompress, so getBuffer hands back a direct pointer into the APK mapping;
// compressed assets fall back to a read.
bool loadBundledPacks(App& app) {
    AAssetManager* manager = app.state->activity->assetManager;
    if (manager == nullptr) return false;

    AAssetDir* dir = AAssetManager_openDir(manager, "tw2");
    if (dir == nullptr) return false;

    std::vector<std::string> names;
    while (const char* entry = AAssetDir_getNextFileName(dir)) {
        const std::string name = entry;
        if (name.size() > 5 && name.compare(name.size() - 5, 5, ".data") == 0) {
            names.push_back("tw2/" + name);
        }
    }
    AAssetDir_close(dir);
    if (names.empty()) return false;
    std::sort(names.begin(), names.end());

    app.dataSource = "bundled assets (" + std::to_string(names.size()) + " pack(s))";
    app.packs.resize(names.size());
    bool anyLoaded = false;
    for (size_t i = 0; i < names.size(); ++i) {
        AAsset* asset = AAssetManager_open(manager, names[i].c_str(), AASSET_MODE_BUFFER);
        if (asset == nullptr) {
            LOGE("cannot open asset %s", names[i].c_str());
            continue;
        }
        const off64_t length = AAsset_getLength64(asset);
        const void* buffer = AAsset_getBuffer(asset);
        bool ok = false;
        if (buffer != nullptr && length > 0) {
            ok = app.packs[i].loadFromMemory(buffer, static_cast<size_t>(length), names[i]);
        } else if (length > 0) {
            std::vector<uint8_t> copy(static_cast<size_t>(length));
            if (AAsset_read(asset, copy.data(), copy.size()) == static_cast<int>(copy.size())) {
                ok = app.packs[i].loadFromMemory(copy.data(), copy.size(), names[i]);
            }
        }
        AAsset_close(asset);
        if (!ok) LOGE("%s: %s", names[i].c_str(), app.packs[i].error().c_str());
        anyLoaded = anyLoaded || ok;
    }
    if (anyLoaded) {
        LOGI("loaded bundled packs: %s", app.dataSource.c_str());
        return true;
    }
    app.packs.clear();
    return false;
}

void loadGameData(App& app) {
    const char* external = app.state->activity->externalDataPath;
    const char* internal = app.state->activity->internalDataPath;
    const std::string base = external != nullptr ? external : (internal != nullptr ? internal : "");
    app.dataDir = base + "/tw2";
    app.reportPath = base + "/report.txt";
    mkdir(app.dataDir.c_str(), 0770);

    if (loadBundledPacks(app)) {
        collectImages(app);
        return;
    }

    app.dataSource = "external files";
    const std::vector<std::string> paths = tw2::listPacks(app.dataDir);
    LOGI("found %zu pack(s) in %s", paths.size(), app.dataDir.c_str());
    app.packs.resize(paths.size());
    for (size_t i = 0; i < paths.size(); ++i) {
        app.packs[i].load(paths[i]);
        if (!app.packs[i].error().empty()) {
            LOGE("%s: %s", paths[i].c_str(), app.packs[i].error().c_str());
        }
    }
    collectImages(app);
}

void handleCommand(android_app* state, int32_t command) {
    App* app = static_cast<App*>(state->userData);
    switch (command) {
        case APP_CMD_INIT_WINDOW:
            if (state->window != nullptr && initGl(*app)) {
                loadPage(*app);
                app->dirty = true;
            }
            break;
        case APP_CMD_TERM_WINDOW:
            destroyGl(*app);
            break;
        case APP_CMD_WINDOW_REDRAW_NEEDED:
            app->dirty = true;
            break;
        default:
            break;
    }
}

int32_t handleInput(android_app* state, AInputEvent* event) {
    App* app = static_cast<App*>(state->userData);
    if (AInputEvent_getType(event) == AINPUT_EVENT_TYPE_KEY) {
        const int32_t action = AKeyEvent_getAction(event);
        const int32_t code = AKeyEvent_getKeyCode(event);
        if (action == AKEY_EVENT_ACTION_UP && code == AKEYCODE_BACK) {
            ANativeActivity_finish(state->activity);
            return 1;
        }
        return 0;
    }
    if (AInputEvent_getType(event) != AINPUT_EVENT_TYPE_MOTION) return 0;
    if (AMotionEvent_getAction(event) != AMOTION_EVENT_ACTION_UP) return 0;

    const int pages = pageCount(*app);
    if (pages > 1) {
        app->page = (app->page + 1) % pages;
        if (app->display != EGL_NO_DISPLAY) loadPage(*app);
        app->dirty = true;
    }
    return 1;
}

}  // namespace

void android_main(android_app* state) {
    App app;
    app.state = state;
    state->userData = &app;
    state->onAppCmd = handleCommand;
    state->onInputEvent = handleInput;

    loadGameData(app);
    writeReport(app);

    while (true) {
        int events = 0;
        android_poll_source* source = nullptr;
        const int timeout = app.dirty ? 0 : -1;
        while (ALooper_pollOnce(timeout, nullptr, &events, reinterpret_cast<void**>(&source)) >= 0) {
            if (source != nullptr) source->process(state, source);
            if (state->destroyRequested != 0) break;
        }
        if (state->destroyRequested != 0) break;
        if (app.dirty) {
            app.dirty = false;
            drawFrame(app);
        }
    }

    destroyGl(app);
}

#endif  // !TW2_HAS_RECOMP
