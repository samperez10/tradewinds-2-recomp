// Host side harness: parses every pack in a directory, decodes every image and
// fails if the index and payload sizes do not add up to the file size exactly.
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "pack.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-function"
#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#pragma GCC diagnostic pop

namespace {

std::string extensionOf(const std::string& name) {
    const size_t dot = name.find_last_of('.');
    if (dot == std::string::npos) return "";
    std::string ext = name.substr(dot + 1);
    for (char& c : ext) c = static_cast<char>(std::tolower(c));
    return ext;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: packtest <data-dir>\n");
        return 2;
    }

    const std::vector<std::string> paths = tw2::listPacks(argv[1]);
    if (paths.empty()) {
        std::fprintf(stderr, "no .data packs in %s\n", argv[1]);
        return 1;
    }

    std::vector<tw2::Pack> packs(paths.size());
    int loadErrors = 0;
    for (size_t i = 0; i < paths.size(); ++i) {
        if (!packs[i].load(paths[i])) ++loadErrors;
    }
    std::printf("%s\n", tw2::buildReport(packs).c_str());

    int accountingErrors = 0;
    for (const tw2::Pack& p : packs) {
        if (!p.error().empty()) continue;
        const tw2::PackStats s = tw2::computeStats(p);
        if (p.indexBytes() + s.payload != p.fileSize()) {
            std::fprintf(stderr, "GAP %s: %llu + %llu != %llu\n", p.path().c_str(),
                         static_cast<unsigned long long>(p.indexBytes()),
                         static_cast<unsigned long long>(s.payload),
                         static_cast<unsigned long long>(p.fileSize()));
            ++accountingErrors;
        }
    }

    // Parity check for the bundled-asset path, which parses from memory.
    int memoryMismatch = 0;
    for (size_t i = 0; i < paths.size(); ++i) {
        std::ifstream in(paths[i], std::ios::binary);
        std::vector<char> raw((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
        tw2::Pack mem;
        if (!mem.loadFromMemory(raw.data(), raw.size(), paths[i]) ||
            mem.entries().size() != packs[i].entries().size()) {
            std::fprintf(stderr, "memory parse mismatch: %s (%s)\n", paths[i].c_str(),
                         mem.error().c_str());
            ++memoryMismatch;
        }
    }
    std::printf("memory path: %zu pack(s), %d mismatch(es)\n", paths.size(), memoryMismatch);

    int decoded = 0;
    int failed = 0;
    long long pixels = 0;
    std::string firstNames;
    for (const tw2::Pack& p : packs) {
        if (!p.error().empty()) continue;
        for (const tw2::PackEntry& e : p.entries()) {
            const std::string ext = extensionOf(e.name);
            if (ext != "png" && ext != "jpg" && ext != "jpeg") continue;
            int w = 0, h = 0, channels = 0;
            unsigned char* px = stbi_load_from_memory(p.bytes(e), static_cast<int>(e.size), &w, &h,
                                                      &channels, 4);
            if (px == nullptr) {
                ++failed;
                if (failed <= 5) {
                    std::fprintf(stderr, "decode failed: %s (%s)\n", e.name.c_str(),
                                 stbi_failure_reason());
                }
                continue;
            }
            stbi_image_free(px);
            ++decoded;
            pixels += static_cast<long long>(w) * h;
            if (decoded <= 5) {
                char line[256];
                std::snprintf(line, sizeof(line), "  %s %dx%d\n", e.name.c_str(), w, h);
                firstNames += line;
            }
        }
    }

    std::printf("\ndecoded %d image(s), %d failed, %lld pixels\n%s", decoded, failed, pixels,
                firstNames.c_str());
    const int status = (loadErrors || accountingErrors || memoryMismatch || failed) ? 1 : 0;
    std::printf("%s\n", status == 0 ? "PACK CHECK OK" : "PACK CHECK FAILED");
    return status;
}
