#pragma once

#include "quickpay/chain/block.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace quickpay {

struct ImmatureReward {
    uint64_t unlock_height = 0;
    std::string miner;
    Decimal amount;
};

struct ValidationResult {
    bool valid = false;
    bool is_orphan = false;
    bool reorg_occurred = false;
    int failed_stage = 0;
    std::string reason;
    std::vector<P2PTxQKH> disconnected_txs;
    std::vector<P2PTxQKH> connected_txs;

    static ValidationResult ok(bool reorg = false,
                               std::vector<P2PTxQKH> disc = {},
                               std::vector<P2PTxQKH> conn = {}) {
        return {true, false, reorg, 0, "OK", std::move(disc), std::move(conn)};
    }
    static ValidationResult orphan(std::string msg = "Stored as orphan") {
        return {true, true, false, 0, std::move(msg), {}, {}};
    }
    static ValidationResult fail(int stage, std::string msg) {
        return {false, false, false, stage, std::move(msg), {}, {}};
    }
};

class QuickPayChain {
public:
    explicit QuickPayChain(std::string network_version = "00",
                           size_t max_block_weight = DEFAULT_MAX_BLOCK_WEIGHT,
                           const ISignatureScheme& scheme = default_signature_scheme());

    ValidationResult validate_wire_block(const std::string& wire_bytes) const;
    ValidationResult submit_wire_block(const std::string& wire_bytes);
    ValidationResult load_trusted_wire_block(const std::string& wire_bytes);
    ValidationResult submit_block(const Block& block);

    Block create_genesis(const std::string& miner,
                         const Decimal& coinbase_amount,
                         const std::string& difficulty_prefix = "00",
                         uint64_t timestamp = 1764835200ULL);

    Decimal balance_of(const std::string& qkh_addr) const;
    Decimal immature_balance_of(const std::string& qkh_addr) const;
    uint64_t nonce_of(const std::string& qkh_addr) const;

    size_t height() const { return blocks_.size(); }
    bool empty() const { return blocks_.empty(); }
    const Block& tip() const;
    const std::vector<Block>& blocks() const { return blocks_; }
    std::vector<std::string> active_hashes() const;
    std::optional<Block> get_block_by_hash(const std::string& block_hash) const;
    std::optional<Block> get_block_by_height(uint64_t index) const;
    bool has_block(const std::string& block_hash) const;
    int64_t block_confirmations(const std::string& block_hash) const;
    int64_t tx_confirmations(const std::string& tx_id) const;
    std::optional<P2PTxQKH> get_confirmed_tx(const std::string& tx_id) const;
    size_t orphan_count() const;

    const std::string& network_version() const { return network_version_; }
    const NetworkParams& network_params() const { return net_params_; }
    size_t max_block_weight() const { return max_block_weight_; }

    std::string expected_difficulty_prefix(const std::string& parent_hash = "") const;
    Decimal expected_block_reward(uint64_t height) const;

    void add_checkpoint(uint64_t height, const std::string& block_hash);
    const std::map<uint64_t, std::string>& checkpoints() const { return checkpoints_; }
    ProtocolUpgrade active_protocol_upgrade() const;
    uint32_t active_protocol_version() const;

private:
    struct BlockEntry {
        Block block;
        uint64_t cumulative_work = 0;
    };

    std::string network_version_;
    NetworkParams net_params_;
    size_t max_block_weight_;
    const ISignatureScheme& scheme_;

    std::vector<Block> blocks_;
    std::unordered_map<std::string, BlockEntry> block_index_;
    std::unordered_map<std::string, std::vector<Block>> orphans_by_parent_;
    std::unordered_map<std::string, uint64_t> tx_height_index_;
    std::map<std::string, Decimal> balances_;
    std::map<std::string, uint64_t> nonces_;
    std::vector<ImmatureReward> immature_rewards_;
    std::map<uint64_t, std::string> checkpoints_;

    static uint64_t block_work(const Block& b);

    ValidationResult validate_context_free(const Block& block,
                                           const std::string& seg1_tlv,
                                           const std::string& seg2_json) const;

    static bool apply_block_to_state(const Block& block,
                                     uint64_t coinbase_maturity,
                                     std::map<std::string, Decimal>& balances,
                                     std::map<std::string, uint64_t>& nonces,
                                     std::vector<ImmatureReward>& immature_rewards,
                                     std::string& err);

    void rebuild_tx_height_index();
    ValidationResult try_connect_or_reorg(const Block& block);
    void process_orphans(const std::string& parent_hash, ValidationResult& agg_res);
};

}
