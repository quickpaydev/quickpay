#include "quickpay/storage/block_store.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;

namespace quickpay {

BlockStore::BlockStore(std::string data_dir) : data_dir_(std::move(data_dir)) {}

std::string BlockStore::blocks_dir() const {
    return (fs::path(data_dir_) / "blocks").string();
}

std::string BlockStore::index_path() const {
    return (fs::path(data_dir_) / "chain.idx").string();
}

std::string BlockStore::block_path(const std::string& block_hash) const {
    if (!is_valid_hex64_lower(block_hash)) {
        throw std::invalid_argument("Invalid block_hash for BlockStore path");
    }
    return (fs::path(blocks_dir()) / (block_hash + ".qkh")).string();
}

void BlockStore::init() {
    if (data_dir_.empty()) return;
    fs::create_directories(blocks_dir());
}

void BlockStore::save_block_wire(const std::string& block_hash, const std::string& wire_bytes) {
    if (data_dir_.empty()) return;
    init();
    std::string dst = block_path(block_hash);
    std::string tmp = dst + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            throw std::runtime_error("Failed to open block temp file for writing: " + block_hash);
        }
        ofs.write(wire_bytes.data(), static_cast<std::streamsize>(wire_bytes.size()));
        ofs.flush();
        if (!ofs.good()) {
            throw std::runtime_error("Failed while writing block file: " + block_hash);
        }
    }
    fs::rename(tmp, dst);
}

std::string BlockStore::load_block_wire(const std::string& block_hash) const {
    std::ifstream ifs(block_path(block_hash), std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Block file not found: " + block_hash);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool BlockStore::has_block(const std::string& block_hash) const {
    if (data_dir_.empty() || !is_valid_hex64_lower(block_hash)) return false;
    return fs::exists(block_path(block_hash));
}

void BlockStore::save_active_chain(const std::vector<std::string>& block_hashes) {
    if (data_dir_.empty()) return;
    init();
    std::string tmp = index_path() + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::trunc);
        if (!ofs) {
            throw std::runtime_error("Failed to write chain index");
        }
        for (const auto& h : block_hashes) {
            ofs << h << "\n";
        }
        ofs.flush();
    }
    fs::rename(tmp, index_path());
}

void BlockStore::append_active_block(const std::string& block_hash) {
    if (data_dir_.empty()) return;
    init();
    std::ofstream ofs(index_path(), std::ios::app);
    if (!ofs) {
        throw std::runtime_error("Failed to append chain index");
    }
    ofs << block_hash << "\n";
    ofs.flush();
    if (!ofs.good()) {
        throw std::runtime_error("Failed while appending chain index");
    }
}

std::vector<std::string> BlockStore::load_active_chain() const {
    std::vector<std::string> hashes;
    if (data_dir_.empty() || !fs::exists(index_path())) {
        return hashes;
    }
    std::ifstream ifs(index_path());
    std::string line;
    while (std::getline(ifs, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (is_valid_hex64_lower(line)) {
            hashes.push_back(line);
        }
    }
    return hashes;
}

}
