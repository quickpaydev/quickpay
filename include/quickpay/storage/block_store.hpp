#pragma once

#include "quickpay/chain/block.hpp"

#include <string>
#include <vector>

namespace quickpay {

class BlockStore {
public:
    explicit BlockStore(std::string data_dir);

    void init();

    void save_block_wire(const std::string& block_hash, const std::string& wire_bytes);

    std::string load_block_wire(const std::string& block_hash) const;

    bool has_block(const std::string& block_hash) const;

    void save_active_chain(const std::vector<std::string>& block_hashes);

    void append_active_block(const std::string& block_hash);

    std::vector<std::string> load_active_chain() const;

    const std::string& data_dir() const { return data_dir_; }

private:
    std::string data_dir_;
    std::string blocks_dir() const;
    std::string index_path() const;
    std::string block_path(const std::string& block_hash) const;
};

}
