#include "win32_vfs.h"
#include "guest_arena.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <csetjmp>
#include <cstring>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

namespace tw2 {

namespace {

thread_local uint32_t g_tlsValues[128] = {0};
thread_local uint32_t g_thisThreadId = 1u;
thread_local jmp_buf g_threadExitJmp;
thread_local bool g_threadExitArmed = false;
thread_local uint32_t g_threadExitCode = 0u;

std::string toLower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool wildcardMatchCI(const std::string& pat, const std::string& str) {
    const std::string p = toLower(pat);
    const std::string s = toLower(str);
    size_t pi = 0, si = 0, starIdx = std::string::npos, matchIdx = 0;
    while (si < s.size()) {
        if (pi < p.size() && (p[pi] == '?' || p[pi] == s[si])) {
            ++pi;
            ++si;
        } else if (pi < p.size() && p[pi] == '*') {
            starIdx = pi++;
            matchIdx = si;
        } else if (starIdx != std::string::npos) {
            pi = starIdx + 1;
            si = ++matchIdx;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

void ensureDirExists(const std::string& dir) {
    if (dir.empty()) return;
    struct stat st {};
    if (stat(dir.c_str(), &st) == 0) return;
    size_t pos = 0;
    while ((pos = dir.find('/', pos + 1)) != std::string::npos) {
        mkdir(dir.substr(0, pos).c_str(), 0755);
    }
    mkdir(dir.c_str(), 0755);
}

}  // namespace

Win32Runtime& win32Runtime() {
    static Win32Runtime instance;
    return instance;
}

void Win32Runtime::configurePaths(const std::string& dataDir, const std::string& saveDir) {
    std::lock_guard<std::mutex> lk(vfsMu_);
    dataDir_ = dataDir;
    saveDir_ = saveDir;
    ensureDirExists(saveDir_);
}

void Win32Runtime::preloadAsset(const std::string& name, const uint8_t* data, size_t size) {
    if (name.empty() || (!data && size > 0)) return;
    std::string norm = normalizePath(name);
    if (norm.empty()) return;
    auto buf = std::make_shared<std::vector<uint8_t>>(data, data + size);
    std::lock_guard<std::mutex> lk(vfsMu_);
    assetCache_[toLower(norm)] = CachedAsset{norm, std::move(buf)};
}

std::shared_ptr<const std::vector<uint8_t>> Win32Runtime::findCachedAsset(const std::string& relPath) const {
    const std::string key = toLower(relPath);
    std::lock_guard<std::mutex> lk(vfsMu_);
    auto it = assetCache_.find(key);
    return (it == assetCache_.end()) ? nullptr : it->second.data;
}

#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
void Win32Runtime::setAssetManager(AAssetManager* mgr) {
    {
        std::lock_guard<std::mutex> lk(vfsMu_);
        assetMgr_ = mgr;
    }
    if (!mgr) return;
    AAssetDir* ad = AAssetManager_openDir(mgr, "tw2");
    if (!ad) return;
    while (const char* fn = AAssetDir_getNextFileName(ad)) {
        std::string nm = fn;
        AAsset* a = AAssetManager_open(mgr, ("tw2/" + nm).c_str(), AASSET_MODE_BUFFER);
        if (a) {
            const off_t sz = AAsset_getLength(a);
            const void* buf = AAsset_getBuffer(a);
            if (buf && sz >= 0) {
                preloadAsset(nm, static_cast<const uint8_t*>(buf), static_cast<size_t>(sz));
            }
            AAsset_close(a);
        }
    }
    AAssetDir_close(ad);
}
#endif

std::string Win32Runtime::normalizePath(const std::string& winPath) const {
    std::string p = winPath;
    for (char& c : p) {
        if (c == '\\') c = '/';
    }
    // Strip leading drive letter like "C:/"
    if (p.size() >= 2 && p[1] == ':') {
        p = p.substr(2);
    }
    // Strip leading "/TW2/" or "TW2/" or "./" or "/"
    while (!p.empty() && p[0] == '/') p.erase(0, 1);
    if (toLower(p.substr(0, 4)) == "tw2/") p = p.substr(4);
    while (p.size() >= 2 && p[0] == '.' && p[1] == '/') p = p.substr(2);
    return p;
}

std::string Win32Runtime::resolveExistingHostFile(const std::string& dir,
                                                  const std::string& relPath) const {
    if (dir.empty() || relPath.empty()) return "";
    const std::string direct = dir + "/" + relPath;
    struct stat st {};
    if (stat(direct.c_str(), &st) == 0 && S_ISREG(st.st_mode)) return direct;

    // Case-insensitive lookup in directory (flat or subdirectory)
    const size_t slash = relPath.find_last_of('/');
    const std::string subDir = (slash == std::string::npos) ? dir : (dir + "/" + relPath.substr(0, slash));
    const std::string baseName = (slash == std::string::npos) ? relPath : relPath.substr(slash + 1);
    const std::string baseLower = toLower(baseName);

    DIR* d = opendir(subDir.c_str());
    if (!d) return "";
    while (dirent* ent = readdir(d)) {
        if (toLower(ent->d_name) == baseLower) {
            std::string found = subDir + "/" + ent->d_name;
            closedir(d);
            return found;
        }
    }
    closedir(d);
    return "";
}

uint32_t Win32Runtime::allocHandleLocked(HandleEntry entry) {
    uint32_t h = nextHandle_;
    nextHandle_ += 4u;
    handles_[h] = std::move(entry);
    return h;
}

uint32_t Win32Runtime::openFile(const std::string& winPath, uint32_t desiredAccess,
                                uint32_t creationDisposition, uint32_t& outLastError) {
    outLastError = 0;
    std::string rel = normalizePath(winPath);
    if (rel.empty()) {
        outLastError = 2;  // ERROR_FILE_NOT_FOUND
        return kInvalidHandle;
    }

    constexpr uint32_t kGenericWrite = 0x40000000u;
    constexpr uint32_t kCreateNew = 1u;
    constexpr uint32_t kCreateAlways = 2u;
    constexpr uint32_t kOpenExisting = 3u;
    constexpr uint32_t kTruncateExisting = 5u;

    const bool wantWrite = (desiredAccess & kGenericWrite) != 0 ||
                           creationDisposition == kCreateNew ||
                           creationDisposition == kCreateAlways ||
                           creationDisposition == kTruncateExisting;

    std::string dataDir, saveDir;
    {
        std::lock_guard<std::mutex> lk(vfsMu_);
        dataDir = dataDir_;
        saveDir = saveDir_;
    }

    auto wf = std::make_shared<Win32File>();
    wf->writable = wantWrite;

    if (wantWrite) {
        if (saveDir.empty()) {
            outLastError = 5;  // ERROR_ACCESS_DENIED
            return kInvalidHandle;
        }
        std::string target = resolveExistingHostFile(saveDir, rel);
        if (target.empty()) target = saveDir + "/" + rel;
        // Ensure parent subdirectories exist
        const size_t slash = target.find_last_of('/');
        if (slash != std::string::npos) ensureDirExists(target.substr(0, slash));

        const char* mode = "r+b";
        if (creationDisposition == kCreateAlways || creationDisposition == kTruncateExisting ||
            creationDisposition == kCreateNew) {
            mode = "w+b";
        } else {
            struct stat st {};
            if (stat(target.c_str(), &st) != 0) {
                if (creationDisposition == kOpenExisting) {
                    // Copy from read-only layer (host dataDir or cached APK asset) on first RW open
                    std::string roPath = resolveExistingHostFile(dataDir, rel);
                    if (!roPath.empty()) {
                        FILE* src = std::fopen(roPath.c_str(), "rb");
                        FILE* dst = std::fopen(target.c_str(), "wb");
                        if (src && dst) {
                            char buf[8192];
                            size_t n = 0;
                            while ((n = std::fread(buf, 1, sizeof(buf), src)) > 0) {
                                std::fwrite(buf, 1, n, dst);
                            }
                        }
                        if (src) std::fclose(src);
                        if (dst) std::fclose(dst);
                        mode = "r+b";
                    } else if (auto cached = findCachedAsset(rel)) {
                        FILE* dst = std::fopen(target.c_str(), "wb");
                        if (dst && !cached->empty()) {
                            std::fwrite(cached->data(), 1, cached->size(), dst);
                        }
                        if (dst) std::fclose(dst);
                        mode = "r+b";
                    } else {
                        outLastError = 2;
                        return kInvalidHandle;
                    }
                } else {
                    mode = "w+b";  // OPEN_ALWAYS creates if missing
                }
            }
        }
        wf->fp = std::fopen(target.c_str(), mode);
        if (!wf->fp) {
            outLastError = 2;
            return kInvalidHandle;
        }
        wf->path = target;
    } else {
        // Read-only: 1) saveDir, 2) dataDir, 3) Android APK assets/tw2/
        std::string found = resolveExistingHostFile(saveDir, rel);
        if (found.empty()) found = resolveExistingHostFile(dataDir, rel);
        if (!found.empty()) {
            wf->fp = std::fopen(found.c_str(), "rb");
            if (!wf->fp) {
                outLastError = 2;
                return kInvalidHandle;
            }
            wf->path = found;
        } else {
            // Case-insensitive zero-copy lookup in preloaded APK asset cache
            if (auto cached = findCachedAsset(rel)) {
                wf->isMem = true;
                wf->memBuf = std::move(cached);
                wf->path = "asset:" + rel;
            } else {
                outLastError = 2;  // ERROR_FILE_NOT_FOUND
                return kInvalidHandle;
            }
        }
    }

    std::lock_guard<std::mutex> lk(syncMu_);
    HandleEntry e;
    e.kind = HandleKind::File;
    e.file = std::move(wf);
    return allocHandleLocked(std::move(e));
}

bool Win32Runtime::readFile(uint32_t h, uint8_t* dst, uint32_t toRead, uint32_t& outRead) {
    outRead = 0;
    std::shared_ptr<Win32File> wf;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::File) return false;
        wf = it->second.file;
    }
    if (wf->isMem) {
        if (!wf->memBuf || wf->memPos >= wf->memBuf->size()) return true;
        const size_t avail = wf->memBuf->size() - wf->memPos;
        const size_t n = std::min<size_t>(avail, toRead);
        std::memcpy(dst, wf->memBuf->data() + wf->memPos, n);
        wf->memPos += n;
        outRead = static_cast<uint32_t>(n);
        return true;
    }
    if (!wf->fp) return false;
    outRead = static_cast<uint32_t>(std::fread(dst, 1, toRead, wf->fp));
    return true;
}

bool Win32Runtime::writeFile(uint32_t h, const uint8_t* src, uint32_t toWrite, uint32_t& outWritten) {
    outWritten = 0;
    if (h == kStdOutputHandle || h == kStdErrorHandle) {
        std::fwrite(src, 1, toWrite, h == kStdOutputHandle ? stdout : stderr);
        outWritten = toWrite;
        return true;
    }
    std::shared_ptr<Win32File> wf;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::File) return false;
        wf = it->second.file;
    }
    if (!wf->fp || !wf->writable) return false;
    outWritten = static_cast<uint32_t>(std::fwrite(src, 1, toWrite, wf->fp));
    return true;
}

uint32_t Win32Runtime::seekFile(uint32_t h, int32_t dist, uint32_t moveMethod, bool& ok) {
    ok = false;
    std::shared_ptr<Win32File> wf;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::File) return 0xFFFFFFFFu;
        wf = it->second.file;
    }
    if (wf->isMem) {
        if (!wf->memBuf) return 0xFFFFFFFFu;
        int64_t base = 0;
        if (moveMethod == 1) base = static_cast<int64_t>(wf->memPos);
        else if (moveMethod == 2) base = static_cast<int64_t>(wf->memBuf->size());
        int64_t target = base + dist;
        if (target < 0) return 0xFFFFFFFFu;
        wf->memPos = static_cast<size_t>(target);
        ok = true;
        return static_cast<uint32_t>(wf->memPos);
    }
    if (!wf->fp) return 0xFFFFFFFFu;
    int whence = SEEK_SET;
    if (moveMethod == 1) whence = SEEK_CUR;
    else if (moveMethod == 2) whence = SEEK_END;
    if (std::fseek(wf->fp, dist, whence) != 0) return 0xFFFFFFFFu;
    long pos = std::ftell(wf->fp);
    if (pos < 0) return 0xFFFFFFFFu;
    ok = true;
    return static_cast<uint32_t>(pos);
}

bool Win32Runtime::setEndOfFile(uint32_t h) {
    std::shared_ptr<Win32File> wf;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::File) return false;
        wf = it->second.file;
    }
    if (!wf->fp || !wf->writable) return false;
    std::fflush(wf->fp);
    long pos = std::ftell(wf->fp);
    return pos >= 0 && ftruncate(fileno(wf->fp), pos) == 0;
}

bool Win32Runtime::flushFile(uint32_t h) {
    std::shared_ptr<Win32File> wf;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::File) return true;
        wf = it->second.file;
    }
    if (wf->fp) std::fflush(wf->fp);
    return true;
}

uint32_t Win32Runtime::getFileType(uint32_t h) {
    if (h == kStdInputHandle || h == kStdOutputHandle || h == kStdErrorHandle) return 2u;  // FILE_TYPE_CHAR
    std::lock_guard<std::mutex> lk(syncMu_);
    auto it = handles_.find(h);
    if (it != handles_.end() && it->second.kind == HandleKind::File) return 1u;  // FILE_TYPE_DISK
    return 0u;  // FILE_TYPE_UNKNOWN
}

uint32_t Win32Runtime::findFirstFile(const std::string& pattern, FindItem& firstOut) {
    std::string norm = normalizePath(pattern);
    const size_t slash = norm.find_last_of('/');
    const std::string sub = (slash == std::string::npos) ? "" : norm.substr(0, slash);
    const std::string mask = (slash == std::string::npos) ? norm : norm.substr(slash + 1);

    std::string dataDir, saveDir;
    {
        std::lock_guard<std::mutex> lk(vfsMu_);
        dataDir = dataDir_;
        saveDir = saveDir_;
    }

    std::unordered_map<std::string, FindItem> seen;
    auto scanDir = [&](const std::string& root) {
        if (root.empty()) return;
        const std::string fullDir = sub.empty() ? root : (root + "/" + sub);
        DIR* d = opendir(fullDir.c_str());
        if (!d) return;
        while (dirent* ent = readdir(d)) {
            std::string nm = ent->d_name;
            if (nm == "." || nm == "..") continue;
            if (!wildcardMatchCI(mask, nm)) continue;
            const std::string key = toLower(nm);
            if (seen.count(key)) continue;
            struct stat st {};
            const std::string fp = fullDir + "/" + nm;
            if (stat(fp.c_str(), &st) != 0) continue;
            FindItem item;
            item.name = nm;
            item.size = static_cast<uint64_t>(st.st_size);
            item.isDir = S_ISDIR(st.st_mode);
            seen[key] = std::move(item);
        }
        closedir(d);
    };

    scanDir(saveDir);
    scanDir(dataDir);

    if (sub.empty()) {
        std::lock_guard<std::mutex> lk(vfsMu_);
        for (const auto& kv : assetCache_) {
            const std::string& nm = kv.second.origName;
            if (nm.find('/') != std::string::npos) continue;
            if (!wildcardMatchCI(mask, nm)) continue;
            if (seen.count(kv.first)) continue;
            FindItem item;
            item.name = nm;
            item.size = kv.second.data ? static_cast<uint64_t>(kv.second.data->size()) : 0u;
            item.isDir = false;
            seen[kv.first] = std::move(item);
        }
    }

    if (seen.empty()) return kInvalidHandle;

    auto wf = std::make_shared<Win32Find>();
    wf->items.reserve(seen.size());
    for (auto& kv : seen) wf->items.push_back(std::move(kv.second));
    std::sort(wf->items.begin(), wf->items.end(),
              [](const FindItem& a, const FindItem& b) { return toLower(a.name) < toLower(b.name); });
    firstOut = wf->items[0];
    wf->index = 1;

    std::lock_guard<std::mutex> lk(syncMu_);
    HandleEntry e;
    e.kind = HandleKind::Find;
    e.find = std::move(wf);
    return allocHandleLocked(std::move(e));
}

bool Win32Runtime::findNextFile(uint32_t h, FindItem& nextOut) {
    std::lock_guard<std::mutex> lk(syncMu_);
    auto it = handles_.find(h);
    if (it == handles_.end() || it->second.kind != HandleKind::Find) return false;
    auto& wf = it->second.find;
    if (wf->index >= wf->items.size()) return false;
    nextOut = wf->items[wf->index++];
    return true;
}

uint32_t Win32Runtime::createEvent(bool manualReset, bool initialState, const std::string& name) {
    auto ev = std::make_shared<Win32Event>();
    ev->manualReset = manualReset;
    ev->signaled = initialState;
    ev->name = name;
    std::lock_guard<std::mutex> lk(syncMu_);
    HandleEntry e;
    e.kind = HandleKind::Event;
    e.event = std::move(ev);
    return allocHandleLocked(std::move(e));
}

bool Win32Runtime::setEvent(uint32_t h) {
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::Event) return false;
        it->second.event->signaled = true;
    }
    syncCv_.notify_all();
    return true;
}

bool Win32Runtime::resetEvent(uint32_t h) {
    std::lock_guard<std::mutex> lk(syncMu_);
    auto it = handles_.find(h);
    if (it == handles_.end() || it->second.kind != HandleKind::Event) return false;
    it->second.event->signaled = false;
    return true;
}

uint32_t Win32Runtime::createThread(uint32_t startVa, uint32_t param, bool suspended, uint32_t& outTid) {
    uint32_t stackTop = 0, tebVa = 0;
    if (!guestArena().allocThreadSlot(stackTop, tebVa)) return 0;

    auto wt = std::make_shared<Win32Thread>();
    uint32_t handle = 0;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        wt->tid = nextTid_++;
        wt->suspended = suspended;
        outTid = wt->tid;
        HandleEntry e;
        e.kind = HandleKind::Thread;
        e.thread = wt;
        handle = allocHandleLocked(std::move(e));
    }

    uint8_t* arenaBase = guestArena().base();
    wt->th = std::thread([this, wt, arenaBase, stackTop, tebVa, startVa, param]() {
        g_thisThreadId = wt->tid;
        // Wait if created CREATE_SUSPENDED until ResumeThread clears suspended.
        {
            std::unique_lock<std::mutex> lk(syncMu_);
            syncCv_.wait(lk, [&]() { return !wt->suspended; });
        }
        CpuContext ctx{};
        ctx.mem = arenaBase;
        ctx.esp = stackTop;
        ctx.fs0 = 0xFFFFFFFFu;
        ctx.teb_self = tebVa;
        ctx.fpu_cw = 0x027Fu;

        // __stdcall thread entry: push param, push sentinel return address
        push32(&ctx, param);
        push32(&ctx, 0xDEAD0002u);
        g_threadExitArmed = true;
        g_threadExitCode = 0u;
        if (setjmp(g_threadExitJmp) == 0) {
            tw2_dispatch(&ctx, startVa);
            g_threadExitCode = ctx.eax;
        }
        g_threadExitArmed = false;

        {
            std::lock_guard<std::mutex> lk(syncMu_);
            wt->exitCode = g_threadExitCode;
            wt->finished = true;
        }
        syncCv_.notify_all();
    });

    return handle;
}

uint32_t Win32Runtime::resumeThread(uint32_t h) {
    uint32_t prev = 0;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end() || it->second.kind != HandleKind::Thread) return 0xFFFFFFFFu;
        if (it->second.thread->suspended) {
            prev = 1;
            it->second.thread->suspended = false;
        }
    }
    syncCv_.notify_all();
    return prev;
}

bool Win32Runtime::isHandleSignaledLocked(uint32_t h, bool consumeAutoReset) {
    auto it = handles_.find(h);
    if (it == handles_.end()) return true;
    if (it->second.kind == HandleKind::Event) {
        if (it->second.event->signaled) {
            if (consumeAutoReset && !it->second.event->manualReset) {
                it->second.event->signaled = false;
            }
            return true;
        }
        return false;
    }
    if (it->second.kind == HandleKind::Thread) {
        return it->second.thread->finished;
    }
    return true;
}

uint32_t Win32Runtime::waitForSingleObject(uint32_t h, uint32_t timeoutMs) {
    std::unique_lock<std::mutex> lk(syncMu_);
    auto pred = [&]() { return isHandleSignaledLocked(h, true); };
    if (pred()) return 0u;  // WAIT_OBJECT_0
    if (timeoutMs == 0) return 0x00000102u;  // WAIT_TIMEOUT
    if (timeoutMs == 0xFFFFFFFFu) {
        syncCv_.wait(lk, pred);
        return 0u;
    }
    if (syncCv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), pred)) return 0u;
    return 0x00000102u;
}

uint32_t Win32Runtime::msgWaitForMultipleObjects(const std::vector<uint32_t>& handles,
                                                 uint32_t timeoutMs) {
    std::unique_lock<std::mutex> lk(syncMu_);
    uint32_t result = 0x00000102u;
    auto check = [&]() -> bool {
        for (size_t i = 0; i < handles.size(); ++i) {
            if (isHandleSignaledLocked(handles[i], true)) {
                result = static_cast<uint32_t>(i);
                return true;
            }
        }
        if (!msgQueue_.empty()) {
            result = static_cast<uint32_t>(handles.size());
            return true;
        }
        return false;
    };
    if (check()) return result;
    if (timeoutMs == 0) return 0x00000102u;
    if (timeoutMs == 0xFFFFFFFFu) {
        syncCv_.wait(lk, check);
        return result;
    }
    syncCv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), check);
    return result;
}

bool Win32Runtime::closeHandle(uint32_t h) {
    if (h == 0 || h == kInvalidHandle) return false;
    std::shared_ptr<Win32Thread> joinThread;
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        auto it = handles_.find(h);
        if (it == handles_.end()) return false;
        if (it->second.kind == HandleKind::Thread) joinThread = it->second.thread;
        handles_.erase(it);
    }
    if (joinThread && joinThread->th.joinable() && joinThread->finished) {
        joinThread->th.join();
    }
    return true;
}

void Win32Runtime::enterCriticalSection(uint32_t csVa) {
    std::shared_ptr<std::recursive_mutex> mtx;
    {
        std::lock_guard<std::mutex> lk(csMapMu_);
        auto& slot = csMap_[csVa];
        if (!slot) slot = std::make_shared<std::recursive_mutex>();
        mtx = slot;
    }
    mtx->lock();
}

void Win32Runtime::leaveCriticalSection(uint32_t csVa) {
    std::shared_ptr<std::recursive_mutex> mtx;
    {
        std::lock_guard<std::mutex> lk(csMapMu_);
        auto it = csMap_.find(csVa);
        if (it != csMap_.end()) mtx = it->second;
    }
    if (mtx) mtx->unlock();
}

void Win32Runtime::deleteCriticalSection(uint32_t csVa) {
    std::lock_guard<std::mutex> lk(csMapMu_);
    csMap_.erase(csVa);
}

uint32_t Win32Runtime::tlsAlloc() {
    std::lock_guard<std::mutex> lk(tlsMu_);
    for (uint32_t i = 0; i < tlsUsed_.size(); ++i) {
        if (!tlsUsed_[i]) {
            tlsUsed_[i] = true;
            g_tlsValues[i] = 0;
            return i;
        }
    }
    return 0xFFFFFFFFu;
}

bool Win32Runtime::tlsFree(uint32_t idx) {
    std::lock_guard<std::mutex> lk(tlsMu_);
    if (idx >= tlsUsed_.size()) return false;
    tlsUsed_[idx] = false;
    return true;
}

uint32_t Win32Runtime::tlsGet(uint32_t idx) {
    if (idx >= 128u) return 0;
    return g_tlsValues[idx];
}

bool Win32Runtime::tlsSet(uint32_t idx, uint32_t val) {
    if (idx >= 128u) return false;
    g_tlsValues[idx] = val;
    return true;
}

uint32_t Win32Runtime::registerClass(const std::string& name, uint32_t wndProcVa) {
    std::lock_guard<std::mutex> lk(wndMu_);
    classes_[toLower(name)] = wndProcVa;
    return 0xC001u;
}

uint32_t Win32Runtime::findClassWndProc(const std::string& name) const {
    std::lock_guard<std::mutex> lk(wndMu_);
    auto it = classes_.find(toLower(name));
    return (it == classes_.end()) ? 0u : it->second;
}

uint32_t Win32Runtime::createWindow(const std::string& className, const std::string& title,
                                    uint32_t style, uint32_t exStyle, int32_t x, int32_t y,
                                    int32_t w, int32_t h, uint32_t wndProcVa) {
    std::lock_guard<std::mutex> lk(wndMu_);
    Win32Window win;
    win.hwnd = nextHwnd_++;
    win.wndProcVa = wndProcVa;
    win.style = style;
    win.exStyle = exStyle;
    win.x = (x == static_cast<int32_t>(0x80000000u)) ? 0 : x;
    win.y = (y == static_cast<int32_t>(0x80000000u)) ? 0 : y;
    win.w = (w == static_cast<int32_t>(0x80000000u) || w <= 0) ? 800 : w;
    win.h = (h == static_cast<int32_t>(0x80000000u) || h <= 0) ? 600 : h;
    win.className = className;
    win.title = title;
    const uint32_t hwnd = win.hwnd;
    windows_[hwnd] = std::move(win);
    return hwnd;
}

Win32Window* Win32Runtime::getWindow(uint32_t hwnd) {
    std::lock_guard<std::mutex> lk(wndMu_);
    auto it = windows_.find(hwnd);
    return (it == windows_.end()) ? nullptr : &it->second;
}

uint32_t Win32Runtime::findWindow(const std::string& className, const std::string& title) {
    std::lock_guard<std::mutex> lk(wndMu_);
    const std::string cLow = toLower(className);
    const std::string tLow = toLower(title);
    for (const auto& kv : windows_) {
        if (!cLow.empty() && toLower(kv.second.className) != cLow) continue;
        if (!tLow.empty() && toLower(kv.second.title) != tLow) continue;
        return kv.first;
    }
    return 0u;
}

bool Win32Runtime::destroyWindow(uint32_t hwnd) {
    std::lock_guard<std::mutex> lk(wndMu_);
    return windows_.erase(hwnd) > 0;
}

void Win32Runtime::postMessage(const Win32Msg& msg) {
    {
        std::lock_guard<std::mutex> lk(syncMu_);
        msgQueue_.push_back(msg);
    }
    syncCv_.notify_all();
}

bool Win32Runtime::peekMessage(Win32Msg& out, bool remove) {
    std::lock_guard<std::mutex> lk(syncMu_);
    if (msgQueue_.empty()) return false;
    out = msgQueue_.front();
    if (remove) msgQueue_.pop_front();
    return true;
}

bool Win32Runtime::hasPendingMessages() const {
    std::lock_guard<std::mutex> lk(syncMu_);
    return !msgQueue_.empty();
}

uint32_t Win32Runtime::currentThreadId() { return g_thisThreadId; }

void win32ExitCurrentThread(uint32_t code) {
    if (g_threadExitArmed) {
        g_threadExitCode = code;
        longjmp(g_threadExitJmp, 1);
    }
    std::exit(static_cast<int>(code));
}

uint32_t Win32Runtime::tickCountMs() {
    static const auto start = std::chrono::steady_clock::now();
    const auto now = std::chrono::steady_clock::now();
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count());
}

}  // namespace tw2
