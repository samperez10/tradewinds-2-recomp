#ifndef TW2_WIN32_VFS_H
#define TW2_WIN32_VFS_H

#include "recomp_runtime.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
#include <android/asset_manager.h>
#endif

namespace tw2 {

constexpr uint32_t kInvalidHandle = 0xFFFFFFFFu;
constexpr uint32_t kStdInputHandle  = 0x00000001u;
constexpr uint32_t kStdOutputHandle = 0x00000002u;
constexpr uint32_t kStdErrorHandle  = 0x00000003u;

struct ThreadExitSignal {
    uint32_t code = 0;
};

[[noreturn]] void win32ExitCurrentThread(uint32_t code);

struct FindItem {
    std::string name;
    uint64_t size = 0;
    bool isDir = false;
};

struct Win32File {
    FILE* fp = nullptr;
    std::shared_ptr<const std::vector<uint8_t>> memBuf;  // Shared zero-copy APK asset buffer
    size_t memPos = 0;
    bool isMem = false;
    bool writable = false;
    std::string path;
    ~Win32File() {
        if (fp) {
            std::fclose(fp);
            fp = nullptr;
        }
    }
};

struct Win32Find {
    std::vector<FindItem> items;
    size_t index = 0;
};

struct Win32Event {
    bool manualReset = false;
    bool signaled = false;
    std::string name;
};

struct Win32Thread {
    std::thread th;
    uint32_t tid = 0;
    bool suspended = false;
    bool finished = false;
    uint32_t exitCode = 0;
    ~Win32Thread() {
        if (th.joinable()) th.detach();
    }
};

struct Win32Msg {
    uint32_t hwnd = 0;
    uint32_t message = 0;
    uint32_t wParam = 0;
    uint32_t lParam = 0;
    uint32_t time = 0;
    int32_t ptX = 0;
    int32_t ptY = 0;
};

struct Win32Window {
    uint32_t hwnd = 0;
    uint32_t wndProcVa = 0;
    uint32_t style = 0;
    uint32_t exStyle = 0;
    uint32_t userData = 0;
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = 800;
    int32_t h = 600;
    std::string className;
    std::string title;
};

enum class HandleKind { None, File, Find, Event, Thread };

struct HandleEntry {
    HandleKind kind = HandleKind::None;
    std::shared_ptr<Win32File> file;
    std::shared_ptr<Win32Find> find;
    std::shared_ptr<Win32Event> event;
    std::shared_ptr<Win32Thread> thread;
};

class Win32Runtime {
public:
    void configurePaths(const std::string& dataDir, const std::string& saveDir);
    void preloadAsset(const std::string& name, const uint8_t* data, size_t size);
    std::shared_ptr<const std::vector<uint8_t>> findCachedAsset(const std::string& relPath) const;
#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
    void setAssetManager(AAssetManager* mgr);
#endif

    // Normalize a guest Windows path to a relative sandbox filename/subpath.
    std::string normalizePath(const std::string& winPath) const;

    // File operations
    uint32_t openFile(const std::string& winPath, uint32_t desiredAccess, uint32_t creationDisposition,
                      uint32_t& outLastError);
    bool readFile(uint32_t h, uint8_t* dst, uint32_t toRead, uint32_t& outRead);
    bool writeFile(uint32_t h, const uint8_t* src, uint32_t toWrite, uint32_t& outWritten);
    uint32_t seekFile(uint32_t h, int32_t dist, uint32_t moveMethod, bool& ok);
    bool setEndOfFile(uint32_t h);
    bool flushFile(uint32_t h);
    uint32_t getFileType(uint32_t h);

    // Directory search
    uint32_t findFirstFile(const std::string& pattern, FindItem& firstOut);
    bool findNextFile(uint32_t h, FindItem& nextOut);

    // Events & Threads
    uint32_t createEvent(bool manualReset, bool initialState, const std::string& name);
    bool setEvent(uint32_t h);
    bool resetEvent(uint32_t h);
    uint32_t createThread(uint32_t startVa, uint32_t param, bool suspended, uint32_t& outTid);
    uint32_t resumeThread(uint32_t h);
    uint32_t waitForSingleObject(uint32_t h, uint32_t timeoutMs);
    uint32_t msgWaitForMultipleObjects(const std::vector<uint32_t>& handles, uint32_t timeoutMs);
    bool closeHandle(uint32_t h);

    // Critical sections keyed by guest CRITICAL_SECTION* VA
    void enterCriticalSection(uint32_t csVa);
    void leaveCriticalSection(uint32_t csVa);
    void deleteCriticalSection(uint32_t csVa);

    // TLS slots (global allocation bitmap; values stored thread_local)
    uint32_t tlsAlloc();
    bool tlsFree(uint32_t idx);
    uint32_t tlsGet(uint32_t idx);
    bool tlsSet(uint32_t idx, uint32_t val);

    // Window & Message Queue
    uint32_t registerClass(const std::string& name, uint32_t wndProcVa);
    uint32_t findClassWndProc(const std::string& name) const;
    uint32_t createWindow(const std::string& className, const std::string& title,
                          uint32_t style, uint32_t exStyle, int32_t x, int32_t y,
                          int32_t w, int32_t h, uint32_t wndProcVa);
    Win32Window* getWindow(uint32_t hwnd);
    uint32_t findWindow(const std::string& className, const std::string& title);
    bool destroyWindow(uint32_t hwnd);

    void postMessage(const Win32Msg& msg);
    bool peekMessage(Win32Msg& out, bool remove);
    bool hasPendingMessages() const;

    // Cursor position in logical 800x600 coordinates
    void setCursorPos(int32_t x, int32_t y) {
        cursorX_.store(x, std::memory_order_relaxed);
        cursorY_.store(y, std::memory_order_relaxed);
    }
    int32_t cursorX() const { return cursorX_.load(std::memory_order_relaxed); }
    int32_t cursorY() const { return cursorY_.load(std::memory_order_relaxed); }

    std::string currentDir() const {
        std::lock_guard<std::mutex> lk(vfsMu_);
        return currentDir_;
    }
    void setCurrentDir(const std::string& d) {
        std::lock_guard<std::mutex> lk(vfsMu_);
        currentDir_ = d;
    }

    // Current thread numeric ID
    static uint32_t currentThreadId();

    // Monotonic milliseconds since startup
    static uint32_t tickCountMs();

private:
    uint32_t allocHandleLocked(HandleEntry entry);
    bool isHandleSignaledLocked(uint32_t h, bool consumeAutoReset);
    std::string resolveExistingHostFile(const std::string& dir, const std::string& relPath) const;

    struct CachedAsset {
        std::string origName;
        std::shared_ptr<const std::vector<uint8_t>> data;
    };

    mutable std::mutex vfsMu_;
    std::string dataDir_;
    std::string saveDir_;
    std::string currentDir_ = "C:\\TW2";
    std::unordered_map<std::string, CachedAsset> assetCache_;
#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
    AAssetManager* assetMgr_ = nullptr;
#endif

    mutable std::mutex syncMu_;
    std::condition_variable syncCv_;
    uint32_t nextHandle_ = 0x1000u;
    uint32_t nextTid_ = 2u;
    std::unordered_map<uint32_t, HandleEntry> handles_;
    std::deque<Win32Msg> msgQueue_;

    std::mutex csMapMu_;
    std::unordered_map<uint32_t, std::shared_ptr<std::recursive_mutex>> csMap_;

    std::mutex tlsMu_;
    std::vector<bool> tlsUsed_ = std::vector<bool>(128, false);

    mutable std::mutex wndMu_;
    uint32_t nextHwnd_ = 0x00010001u;
    std::unordered_map<std::string, uint32_t> classes_;
    std::unordered_map<uint32_t, Win32Window> windows_;

    std::atomic<int32_t> cursorX_{400};
    std::atomic<int32_t> cursorY_{300};
};

Win32Runtime& win32Runtime();

}  // namespace tw2

#endif  // TW2_WIN32_VFS_H
