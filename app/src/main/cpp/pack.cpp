#include "pack.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <map>

namespace tw2 {

namespace {

uint32_t readU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

std::string lowerExtension(const std::string& name) {
    const size_t dot = name.find_last_of('.');
    if (dot == std::string::npos || dot + 1 >= name.size()) return "";
    std::string ext = name.substr(dot + 1);
    for (char& c : ext) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return ext;
}

constexpr uint32_t kMagic = 0x0000DCACu;
constexpr uint32_t kMaxEntries = 200000u;

}  // namespace

bool Pack::load(const std::string& path) {
    path_ = path;
    blob_.clear();

    FILE* f = std::fopen(path.c_str(), "rb");
    if (f == nullptr) {
        error_ = "cannot open";
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    const long size = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (size < 8) {
        std::fclose(f);
        error_ = "file too small";
        return false;
    }
    blob_.resize(static_cast<size_t>(size));
    const size_t got = std::fread(blob_.data(), 1, blob_.size(), f);
    std::fclose(f);
    if (got != blob_.size()) {
        error_ = "short read";
        blob_.clear();
        return false;
    }
    return parseBlob();
}

bool Pack::loadFromMemory(const void* data, size_t size, const std::string& label) {
    path_ = label;
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    if (bytes == nullptr || size == 0) {
        blob_.clear();
        error_ = "empty buffer";
        return false;
    }
    blob_.assign(bytes, bytes + size);
    return parseBlob();
}

bool Pack::parseBlob() {
    error_.clear();
    entries_.clear();
    indexBytes_ = 0;

    if (readU32(blob_.data()) != kMagic) {
        error_ = "bad magic";
        return false;
    }
    const uint32_t count = readU32(blob_.data() + 4);
    if (count == 0 || count > kMaxEntries) {
        error_ = "implausible entry count";
        return false;
    }

    size_t p = 8;
    entries_.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const size_t nameStart = p;
        while (p < blob_.size() && blob_[p] != 0) ++p;
        if (p >= blob_.size() || p == nameStart) {
            error_ = "truncated or empty entry name";
            return false;
        }
        PackEntry e;
        e.name.assign(reinterpret_cast<const char*>(blob_.data() + nameStart), p - nameStart);
        ++p;
        if (p + 8 > blob_.size()) {
            error_ = "truncated index";
            return false;
        }
        e.offset = readU32(blob_.data() + p);
        e.size = readU32(blob_.data() + p + 4);
        p += 8;
        if (e.offset < p || static_cast<uint64_t>(e.offset) + e.size > blob_.size()) {
            error_ = "entry outside payload: " + e.name;
            return false;
        }
        entries_.push_back(std::move(e));
    }
    indexBytes_ = p;
    return true;
}

const PackEntry* Pack::find(const std::string& name) const {
    for (const PackEntry& e : entries_) {
        if (e.name == name) return &e;
    }
    return nullptr;
}

PackStats computeStats(const Pack& pack) {
    PackStats s;
    s.entries = static_cast<uint32_t>(pack.entries().size());
    std::map<std::string, uint32_t> counts;
    for (const PackEntry& e : pack.entries()) {
        s.payload += e.size;
        if (static_cast<uint64_t>(e.offset) + e.size > pack.fileSize()) ++s.outOfRange;
        counts[lowerExtension(e.name)] += 1;
    }
    s.byExtension.assign(counts.begin(), counts.end());
    std::sort(s.byExtension.begin(), s.byExtension.end(),
              [](const std::pair<std::string, uint32_t>& a,
                 const std::pair<std::string, uint32_t>& b) { return a.second > b.second; });
    return s;
}

std::string buildReport(const std::vector<Pack>& packs) {
    std::string out;
    char line[512];
    for (const Pack& p : packs) {
        const std::string base = p.path().substr(p.path().find_last_of('/') + 1);
        std::snprintf(line, sizeof(line), "%s  %llu bytes  index %llu  ", base.c_str(),
                      static_cast<unsigned long long>(p.fileSize()),
                      static_cast<unsigned long long>(p.indexBytes()));
        out += line;
        if (!p.error().empty()) {
            out += "ERROR: " + p.error() + "\n";
            continue;
        }
        const PackStats s = computeStats(p);
        std::snprintf(line, sizeof(line), "%u entries  payload %llu  out-of-range %u\n",
                      s.entries, static_cast<unsigned long long>(s.payload), s.outOfRange);
        out += line;
        out += "  types:";
        for (size_t i = 0; i < s.byExtension.size() && i < 10; ++i) {
            std::snprintf(line, sizeof(line), " %s=%u", s.byExtension[i].first.c_str(),
                          s.byExtension[i].second);
            out += line;
        }
        out += "\n";
        const uint64_t accounted = p.indexBytes() + s.payload;
        std::snprintf(line, sizeof(line), "  accounted %llu / %llu (%s)\n",
                      static_cast<unsigned long long>(accounted),
                      static_cast<unsigned long long>(p.fileSize()),
                      accounted == p.fileSize() ? "exact" : "GAP");
        out += line;
    }
    if (packs.empty()) out += "no .data packs found\n";
    return out;
}

std::vector<std::string> listPacks(const std::string& dir) {
    std::vector<std::string> out;
    DIR* d = opendir(dir.c_str());
    if (d == nullptr) return out;
    while (dirent* ent = readdir(d)) {
        const std::string name = ent->d_name;
        if (name.size() < 6) continue;
        if (name.compare(name.size() - 5, 5, ".data") != 0) continue;
        out.push_back(dir + "/" + name);
    }
    closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace tw2
