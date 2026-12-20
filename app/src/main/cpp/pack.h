// Reader for the GapiDraw-era "*.data" asset packs shipped with Tradewinds 2.
//
// Layout (little endian):
//   u32 magic            0x0000DCAC
//   u32 entryCount
//   entry[entryCount]:   char name[] (NUL terminated), u32 offset, u32 size
//   payload              entry data, back to back, offsets are absolute
//
// The file is fully self describing: index bytes + payload sizes must add up to
// the file size, which makes a truncated or padded pack easy to detect.

#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace tw2 {

struct PackEntry {
    std::string name;
    uint32_t offset = 0;
    uint32_t size = 0;
};

class Pack {
public:
    bool load(const std::string& path);
    // For packs baked into the APK assets (or any in-memory source).
    bool loadFromMemory(const void* data, size_t size, const std::string& label);

    const std::vector<PackEntry>& entries() const { return entries_; }
    const PackEntry* find(const std::string& name) const;
    const uint8_t* bytes(const PackEntry& e) const { return blob_.data() + e.offset; }

    const std::string& path() const { return path_; }
    const std::string& error() const { return error_; }
    uint64_t fileSize() const { return blob_.size(); }
    uint64_t indexBytes() const { return indexBytes_; }

private:
    bool parseBlob();

    std::string path_;
    std::string error_;
    std::vector<uint8_t> blob_;
    std::vector<PackEntry> entries_;
    uint64_t indexBytes_ = 0;
};

struct PackStats {
    uint32_t entries = 0;
    uint32_t outOfRange = 0;
    uint64_t payload = 0;
    std::vector<std::pair<std::string, uint32_t>> byExtension;  // count, descending
};

PackStats computeStats(const Pack& pack);

// Human readable multi line summary; also written to report.txt on device.
std::string buildReport(const std::vector<Pack>& packs);

// Sorted absolute paths of every "*.data" file in dir. Empty if dir is unreadable.
std::vector<std::string> listPacks(const std::string& dir);

}  // namespace tw2
