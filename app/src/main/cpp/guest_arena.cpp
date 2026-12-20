#include "guest_arena.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sys/mman.h>

namespace tw2 {

namespace {

constexpr uint32_t kMaxThreadSlots = 16;
constexpr uint32_t kHeapSlabBytes = 4u * 1024u * 1024u;  // 4 MB commit increments

uint16_t rd16(const uint8_t* p) {
    uint16_t v;
    std::memcpy(&v, p, 2);
    return v;
}

uint32_t rd32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

uint32_t pageDown(uint32_t v) { return v & ~0xFFFu; }
uint32_t pageUp(uint32_t v) { return (v + 0xFFFu) & ~0xFFFu; }

size_t bucketSize(size_t req) {
    if (req <= 16) return 16;
    if (req > 65536) return (req + 4095u) & ~size_t(4095u);
    size_t b = 16;
    while (b < req) b <<= 1;
    return b;
}

}  // namespace

GuestArena& guestArena() {
    static GuestArena instance;
    return instance;
}

GuestArena::~GuestArena() {
    if (base_ != nullptr) {
        munmap(base_, 1ULL << 32);
        base_ = nullptr;
    }
}

bool GuestArena::init() {
    std::lock_guard<std::mutex> lk(mu_);
    if (base_ != nullptr) return true;

    void* raw = mmap(nullptr, 1ULL << 32, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) {
        std::perror("GuestArena mmap(4GB)");
        return false;
    }
    base_ = static_cast<uint8_t*>(raw);

    if (mprotect(base_ + kGuestStaticBase, kGuestStaticSize, PROT_READ | PROT_WRITE) != 0) {
        std::perror("GuestArena mprotect static");
        return false;
    }
    std::memset(base_ + kGuestStaticBase, 0, kGuestStaticSize);

    // Pre-populate standard process strings.
    const char cmd[] = "\"C:\\TW2\\Tradewinds2.exe\"";
    cmdLineVa_ = staticCursor_;
    std::memcpy(base_ + staticCursor_, cmd, sizeof(cmd));
    staticCursor_ = (staticCursor_ + sizeof(cmd) + 7u) & ~7u;

    // Double-NUL terminated minimal environment block (ANSI + UTF-16).
    const char envA[] = "PATH=C:\\TW2\0\0";
    envAVa_ = staticCursor_;
    std::memcpy(base_ + staticCursor_, envA, sizeof(envA));
    staticCursor_ = (staticCursor_ + sizeof(envA) + 7u) & ~7u;

    envWVa_ = staticCursor_;
    for (size_t i = 0; i < sizeof(envA); ++i) {
        mem_wr16(base_, staticCursor_ + static_cast<uint32_t>(i * 2),
                 static_cast<uint16_t>(static_cast<unsigned char>(envA[i])));
    }
    staticCursor_ = (staticCursor_ + static_cast<uint32_t>(sizeof(envA) * 2) + 7u) & ~7u;

    return ensureHeapCommittedLocked(kGuestHeapBase + kHeapSlabBytes);
}

bool GuestArena::loadPeFromBytes(const uint8_t* raw, size_t fileSize) {
    if (!base_ && !init()) return false;
    if (fileSize < 0x100 || raw[0] != 'M' || raw[1] != 'Z') {
        std::fprintf(stderr, "GuestArena: bad MZ header\n");
        return false;
    }
    const uint32_t peOff = rd32(raw + 0x3C);
    if (peOff + 0xF8 > fileSize || std::memcmp(raw + peOff, "PE\0\0", 4) != 0) {
        std::fprintf(stderr, "GuestArena: bad PE header\n");
        return false;
    }
    const uint16_t numSections = rd16(raw + peOff + 6);
    const uint16_t optSize = rd16(raw + peOff + 20);
    const uint32_t imageBase = rd32(raw + peOff + 24 + 28);
    const uint32_t sizeOfImage = rd32(raw + peOff + 24 + 56);
    const uint32_t sizeOfHeaders = rd32(raw + peOff + 24 + 60);
    if (imageBase != kGuestImageBase) {
        std::fprintf(stderr, "GuestArena: unexpected ImageBase 0x%08x\n", imageBase);
        return false;
    }

    const uint32_t mappedSize = pageUp(sizeOfImage);
    if (mprotect(base_ + imageBase, mappedSize, PROT_READ | PROT_WRITE) != 0) {
        std::perror("GuestArena mprotect image");
        return false;
    }
    std::memset(base_ + imageBase, 0, mappedSize);
    std::memcpy(base_ + imageBase, raw, std::min<size_t>(sizeOfHeaders, fileSize));

    const uint32_t secOff = peOff + 24 + optSize;
    for (uint16_t i = 0; i < numSections; ++i) {
        const uint8_t* sh = raw + secOff + i * 40;
        const uint32_t vaddr = rd32(sh + 12);
        const uint32_t rawSize = rd32(sh + 16);
        const uint32_t rawPtr = rd32(sh + 20);
        if (rawSize > 0 && rawPtr + rawSize <= fileSize) {
            std::memcpy(base_ + imageBase + vaddr, raw + rawPtr, rawSize);
        }
    }

    // Bind PE Import Address Table slots to their own guest VA so indirect calls
    // through cached IAT pointers (e.g. `mov edi, [IAT]; call edi`) dispatch via tw2_dispatch.
    const uint32_t impRva = rd32(raw + peOff + 24 + 96 + 8);  // IMAGE_DIRECTORY_ENTRY_IMPORT
    if (impRva != 0 && impRva + 20 <= mappedSize) {
        uint32_t descVa = imageBase + impRva;
        for (uint32_t i = 0; i < 64; ++i) {
            const uint32_t origFirstThunk = mem_rd32(base_, descVa + 0);
            const uint32_t nameRva = mem_rd32(base_, descVa + 12);
            const uint32_t firstThunk = mem_rd32(base_, descVa + 16);
            if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;
            if (firstThunk != 0 && firstThunk < mappedSize) {
                uint32_t thunkVa = imageBase + firstThunk;
                while (thunkVa + 4 <= imageBase + mappedSize && mem_rd32(base_, thunkVa) != 0) {
                    mem_wr32(base_, thunkVa, thunkVa);
                    thunkVa += 4;
                }
            }
            descVa += 20;
        }
    }

    // Protect strictly read-only sections (keep writable sections RW).
    for (uint16_t i = 0; i < numSections; ++i) {
        const uint8_t* sh = raw + secOff + i * 40;
        const uint32_t vsize = rd32(sh + 8);
        const uint32_t vaddr = rd32(sh + 12);
        const uint32_t chars = rd32(sh + 36);
        const bool writable = (chars & 0x80000000u) != 0;
        if (!writable) {
            mprotect(base_ + pageDown(imageBase + vaddr), pageUp(vsize), PROT_READ);
        }
    }

    imageSize_ = mappedSize;
    return true;
}

bool GuestArena::loadPeFromFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        std::fprintf(stderr, "GuestArena: cannot open %s\n", path.c_str());
        return false;
    }
    const size_t fileSize = static_cast<size_t>(f.tellg());
    f.seekg(0);
    std::vector<uint8_t> raw(fileSize);
    if (!f.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(fileSize))) {
        std::fprintf(stderr, "GuestArena: short read %s\n", path.c_str());
        return false;
    }
    return loadPeFromBytes(raw.data(), raw.size());
}

bool GuestArena::allocThreadSlot(uint32_t& outStackTop, uint32_t& outTebVa) {
    std::lock_guard<std::mutex> lk(mu_);
    if (nextThreadSlot_ >= kMaxThreadSlots) return false;
    const uint32_t slot = nextThreadSlot_++;

    // Slot 0 uses 0x00100000..0x00200000; slots 1..15 use 0x00200000..0x01100000 (skip 0x00400000 image!)
    uint32_t stackBase = 0;
    if (slot == 0) {
        stackBase = kGuestStackBase;  // 0x00100000
    } else if (slot <= 2) {
        stackBase = kGuestStackBase + slot * kGuestStackStride;  // 0x00200000, 0x00300000
    } else {
        stackBase = 0x00500000u + (slot - 3u) * kGuestStackStride;  // 0x00500000+
    }
    const uint32_t tebVa = kGuestTebBase + slot * kGuestTebStride;

    if (mprotect(base_ + stackBase, kGuestStackStride, PROT_READ | PROT_WRITE) != 0 ||
        mprotect(base_ + tebVa, kGuestTebStride, PROT_READ | PROT_WRITE) != 0) {
        std::perror("GuestArena mprotect thread slot");
        return false;
    }
    std::memset(base_ + tebVa, 0, kGuestTebStride);
    mem_wr32(base_, tebVa + 0x00, 0xFFFFFFFFu);
    mem_wr32(base_, tebVa + 0x04, stackBase + kGuestStackStride);  // StackBase
    mem_wr32(base_, tebVa + 0x08, stackBase);                      // StackLimit
    mem_wr32(base_, tebVa + 0x18, tebVa);                          // Self

    outStackTop = stackBase + kGuestStackStride - 0x1000u;
    outTebVa = tebVa;
    return true;
}

uint32_t GuestArena::allocStaticBytes(const void* data, size_t len, size_t align) {
    std::lock_guard<std::mutex> lk(mu_);
    const uint32_t mask = static_cast<uint32_t>(align - 1u);
    uint32_t va = (staticCursor_ + mask) & ~mask;
    if (va + len > kGuestStaticBase + kGuestStaticSize) return 0;
    if (data && len > 0) std::memcpy(base_ + va, data, len);
    staticCursor_ = va + static_cast<uint32_t>(len);
    return va;
}

uint32_t GuestArena::allocStaticStringA(const std::string& s) {
    return allocStaticBytes(s.c_str(), s.size() + 1, 4);
}

uint32_t GuestArena::allocStaticStringW(const std::string& ascii) {
    std::vector<uint16_t> w(ascii.size() + 1, 0);
    for (size_t i = 0; i < ascii.size(); ++i) {
        w[i] = static_cast<uint16_t>(static_cast<unsigned char>(ascii[i]));
    }
    return allocStaticBytes(w.data(), w.size() * 2, 4);
}

bool GuestArena::ensureHeapCommittedLocked(uint32_t endVa) {
    if (endVa > kGuestHeapLimit) return false;
    if (endVa <= heapCommittedEnd_) return true;
    uint32_t newEnd = heapCommittedEnd_;
    while (newEnd < endVa) newEnd += kHeapSlabBytes;
    if (newEnd > kGuestHeapLimit) newEnd = kGuestHeapLimit;
    if (mprotect(base_ + heapCommittedEnd_, newEnd - heapCommittedEnd_,
                 PROT_READ | PROT_WRITE) != 0) {
        std::perror("GuestArena mprotect heap");
        return false;
    }
    heapCommittedEnd_ = newEnd;
    return true;
}

uint32_t GuestArena::alloc(size_t size, bool zero) {
    std::lock_guard<std::mutex> lk(mu_);
    const size_t bsz = bucketSize(size == 0 ? 1 : size);
    uint32_t ptr = 0;
    auto it = freeBuckets_.find(bsz);
    if (it != freeBuckets_.end() && !it->second.empty()) {
        ptr = it->second.back();
        it->second.pop_back();
    } else {
        uint32_t align = (bsz >= 4096) ? 4096u : 16u;
        uint32_t aligned = (heapCursor_ + align - 1u) & ~(align - 1u);
        if (aligned + bsz > kGuestHeapLimit || aligned + bsz < aligned) return 0;
        if (!ensureHeapCommittedLocked(static_cast<uint32_t>(aligned + bsz))) return 0;
        ptr = aligned;
        heapCursor_ = static_cast<uint32_t>(aligned + bsz);
    }
    allocSizes_[ptr] = bsz;
    if (zero) std::memset(base_ + ptr, 0, bsz);
    return ptr;
}

uint32_t GuestArena::realloc(uint32_t ptr, size_t newSize, bool zero) {
    if (ptr == 0) return alloc(newSize, zero);
    const size_t oldSize = blockSize(ptr);
    if (oldSize >= newSize && oldSize > 0) {
        if (zero && newSize > 0) {
            // Keep existing content up to oldSize
        }
        return ptr;
    }
    uint32_t next = alloc(newSize, zero);
    if (next == 0) return 0;
    if (oldSize > 0) {
        std::memcpy(base_ + next, base_ + ptr, std::min(oldSize, newSize));
    }
    free(ptr);
    return next;
}

bool GuestArena::free(uint32_t ptr) {
    if (ptr == 0) return true;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = allocSizes_.find(ptr);
    if (it == allocSizes_.end()) return false;
    const size_t bsz = it->second;
    allocSizes_.erase(it);
    freeBuckets_[bsz].push_back(ptr);
    return true;
}

size_t GuestArena::blockSize(uint32_t ptr) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = allocSizes_.find(ptr);
    return (it == allocSizes_.end()) ? 0 : it->second;
}

uint32_t GuestArena::virtualAlloc(uint32_t desiredAddr, size_t size) {
    const size_t aligned = pageUp(static_cast<uint32_t>(size == 0 ? 4096 : size));
    // If caller commits inside an already-allocated region, succeed in place.
    if (desiredAddr != 0) {
        std::lock_guard<std::mutex> lk(mu_);
        if (desiredAddr >= kGuestHeapBase && desiredAddr + aligned <= heapCommittedEnd_) {
            return pageDown(desiredAddr);
        }
    }
    return alloc(aligned, true);
}

bool GuestArena::virtualFree(uint32_t addr) {
    if (addr == 0) return true;
    return free(addr);
}

bool GuestArena::isReadable(uint32_t addr, size_t len) const {
    if (addr == 0 || addr + len < addr) return false;
    if (addr >= kGuestImageBase && addr + len <= kGuestImageBase + imageSize_) return true;
    if (addr >= kGuestTebBase && addr + len <= kGuestTebBase + kMaxThreadSlots * kGuestTebStride) return true;
    if (addr >= kGuestStackBase && addr + len <= 0x01800000u) return true;
    if (addr >= kGuestStaticBase && addr + len <= kGuestStaticBase + kGuestStaticSize) return true;
    std::lock_guard<std::mutex> lk(mu_);
    if (addr >= kGuestHeapBase && addr + len <= heapCommittedEnd_) return true;
    return false;
}

bool GuestArena::isWritable(uint32_t addr, size_t len) const {
    if (addr == 0 || addr + len < addr) return false;
    if (addr >= kGuestImageBase + 0x71000u && addr + len <= kGuestImageBase + imageSize_) return true;
    if (addr >= kGuestTebBase && addr + len <= kGuestTebBase + kMaxThreadSlots * kGuestTebStride) return true;
    if (addr >= kGuestStackBase && addr + len <= 0x01800000u) return true;
    if (addr >= kGuestStaticBase && addr + len <= kGuestStaticBase + kGuestStaticSize) return true;
    std::lock_guard<std::mutex> lk(mu_);
    if (addr >= kGuestHeapBase && addr + len <= heapCommittedEnd_) return true;
    return false;
}

}  // namespace tw2
