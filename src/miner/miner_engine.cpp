#include "quickpay/miner/miner_engine.hpp"
#include "quickpay/crypto/crypto.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <chrono>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace quickpay {

void split_header_for_mining(const BlockHeader& header,
                             std::string& out_prefix,
                             std::string& out_suffix) {
    BlockHeader sentinel = header;
    sentinel.nonce = 0;
    std::string full = sentinel.canonical_header_json();
    const std::string marker = "\"nonce\":\"0\"";
    size_t pos = full.find(marker);
    if (pos == std::string::npos) {
        throw std::runtime_error("Failed to locate nonce field in canonical header");
    }
    out_prefix = full.substr(0, pos + 9);
    out_suffix = full.substr(pos + 10);
}

MineAttemptResult CpuMinerBackend::mine_batch(const std::string& header_prefix,
                                              const std::string& header_suffix,
                                              const std::string& diff_prefix,
                                              uint64_t start_nonce,
                                              uint64_t batch_size) {
    MineAttemptResult res;
    std::string buf;
    buf.reserve(header_prefix.size() + 24 + header_suffix.size());
    for (uint64_t i = 0; i < batch_size; ++i) {
        uint64_t n = start_nonce + i;
        buf.clear();
        buf.append(header_prefix);
        buf.append(std::to_string(n));
        buf.append(header_suffix);
        std::string h = hash256_hex(buf);
        ++res.hashes_computed;
        if (h.compare(0, diff_prefix.size(), diff_prefix) == 0) {
            res.found = true;
            res.nonce = n;
            res.block_hash = std::move(h);
            return res;
        }
    }
    return res;
}

CudaMinerBackend::CudaMinerBackend(const std::string& dll_path) {
#ifdef _WIN32
    std::vector<std::string> candidates = {dll_path};
    char exe_buf[MAX_PATH] = {0};
    if (GetModuleFileNameA(nullptr, exe_buf, MAX_PATH) > 0) {
        std::filesystem::path exe_dir = std::filesystem::path(exe_buf).parent_path();
        candidates.push_back((exe_dir / dll_path).string());
    }
    HMODULE mod = nullptr;
    for (const auto& c : candidates) {
        mod = LoadLibraryA(c.c_str());
        if (mod) break;
    }
    if (!mod) return;
    lib_handle_ = reinterpret_cast<void*>(mod);
    fn_device_info_ = reinterpret_cast<int (*)(char*, int)>(
        reinterpret_cast<void*>(GetProcAddress(mod, "qp_cuda_device_info")));
    fn_mine_batch_ = reinterpret_cast<int (*)(const char*, uint32_t,
                                              const char*, uint32_t,
                                              const char*, uint32_t,
                                              uint64_t, uint64_t,
                                              uint64_t*, char*)>(
        reinterpret_cast<void*>(GetProcAddress(mod, "qp_cuda_mine_batch")));
    if (!fn_device_info_ || !fn_mine_batch_) return;

    char name_buf[256] = {0};
    int cc = fn_device_info_(name_buf, sizeof(name_buf));
    if (cc <= 0) return;
    device_info_ = std::string(name_buf) + " (SM " + std::to_string(cc / 10) + "." + std::to_string(cc % 10) + ")";
    available_ = true;
#else
    (void)dll_path;
#endif
}

CudaMinerBackend::~CudaMinerBackend() {
#ifdef _WIN32
    if (lib_handle_) {
        FreeLibrary(reinterpret_cast<HMODULE>(lib_handle_));
        lib_handle_ = nullptr;
    }
#endif
}

MineAttemptResult CudaMinerBackend::mine_batch(const std::string& header_prefix,
                                               const std::string& header_suffix,
                                               const std::string& diff_prefix,
                                               uint64_t start_nonce,
                                               uint64_t batch_size) {
    MineAttemptResult res;
    if (!available_) return res;
    uint64_t found_nonce = 0;
    char hash_hex[65] = {0};
    int rc = fn_mine_batch_(
        header_prefix.data(), static_cast<uint32_t>(header_prefix.size()),
        header_suffix.data(), static_cast<uint32_t>(header_suffix.size()),
        diff_prefix.data(), static_cast<uint32_t>(diff_prefix.size()),
        start_nonce, batch_size,
        &found_nonce, hash_hex);
    if (rc < 0) {
        throw std::runtime_error("CUDA kernel execution failed");
    }
    res.hashes_computed = batch_size;
    if (rc == 1) {
        res.found = true;
        res.nonce = found_nonce;
        res.block_hash = std::string(hash_hex, 64);
    }
    return res;
}

std::string format_hashrate(double hashes_per_sec) {
    static const char* UNITS[] = {"H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s"};
    double val = hashes_per_sec;
    int idx = 0;
    while (val >= 1000.0 && idx < 5) {
        val /= 1000.0;
        ++idx;
    }
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2) << val << " " << UNITS[idx];
    return oss.str();
}

Block mine_block_with_backend(IMinerBackend& backend,
                              const Block& template_block,
                              uint64_t batch_size,
                              double* out_hashrate_hs) {
    std::string prefix;
    std::string suffix;
    split_header_for_mining(template_block.header, prefix, suffix);

    auto t0 = std::chrono::steady_clock::now();
    uint64_t total_hashes = 0;
    uint64_t cursor = 0;

    while (true) {
        MineAttemptResult attempt = backend.mine_batch(
            prefix, suffix, template_block.header.difficulty_prefix, cursor, batch_size);
        total_hashes += attempt.hashes_computed;
        if (attempt.found) {
            Block out = template_block;
            out.header.nonce = attempt.nonce;
            out.header.block_hash = out.header.compute_block_hash();
            if (out.header.block_hash.compare(
                    0, out.header.difficulty_prefix.size(), out.header.difficulty_prefix) > 0) {
                throw std::runtime_error(
                    "Backend returned nonce " + std::to_string(attempt.nonce) +
                    " failing CPU parity check (gpu=" + attempt.block_hash +
                    " cpu=" + out.header.block_hash + ")");
            }
            if (out_hashrate_hs) {
                double sec = std::chrono::duration<double>(
                    std::chrono::steady_clock::now() - t0).count();
                *out_hashrate_hs = (sec > 0.0) ? (static_cast<double>(total_hashes) / sec) : 0.0;
            }
            return out;
        }
        cursor += batch_size;
    }
}

}
