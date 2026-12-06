#include "quickpay/chain/state.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/wire/tlv_wire.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <unordered_set>

namespace quickpay {

QuickPayChain::QuickPayChain(std::string network_version,
                               size_t max_block_weight,
                               const ISignatureScheme& scheme)
    : network_version_(std::move(network_version)),
      net_params_(parse_network_name(network_version_)),
      max_block_weight_(max_block_weight),
      scheme_(scheme) {
    if (network_version_ == "01") {
        checkpoints_[0] = TESTNET_GENESIS_HASH;
        checkpoints_[1000] = "00000010340041f6c34f90c545e20325d1c2309276ba8e01db8ca5916d950f1f";
        checkpoints_[1800] = "0000000218bc74c50ad3e6076fb8d6e5fac57c77af1887744316f64e8e707555";
        checkpoints_[7500] = "000000002130102ba88894a5ce6ebce4ef7b5d589653560df6e0a8eefdc89051";
    }
}

const Block& QuickPayChain::tip() const {
    if (blocks_.empty()) {
        throw std::runtime_error("Chain has no blocks yet");
    }
    return blocks_.back();
}

Decimal QuickPayChain::balance_of(const std::string& qkh_addr) const {
    auto it = balances_.find(qkh_addr);
    return (it == balances_.end()) ? Decimal() : it->second;
}

Decimal QuickPayChain::immature_balance_of(const std::string& qkh_addr) const {
    Decimal total;
    for (const auto& ir : immature_rewards_) {
        if (ir.miner == qkh_addr) {
            total += ir.amount;
        }
    }
    return total;
}

uint64_t QuickPayChain::nonce_of(const std::string& qkh_addr) const {
    auto it = nonces_.find(qkh_addr);
    return (it == nonces_.end()) ? 0ULL : it->second;
}

std::vector<std::string> QuickPayChain::active_hashes() const {
    std::vector<std::string> out;
    out.reserve(blocks_.size());
    for (const auto& b : blocks_) {
        out.push_back(b.header.block_hash);
    }
    return out;
}

std::optional<Block> QuickPayChain::get_block_by_hash(const std::string& block_hash) const {
    auto it = block_index_.find(block_hash);
    if (it == block_index_.end()) return std::nullopt;
    return it->second.block;
}

std::optional<Block> QuickPayChain::get_block_by_height(uint64_t index) const {
    if (index >= blocks_.size()) return std::nullopt;
    return blocks_[index];
}

bool QuickPayChain::has_block(const std::string& block_hash) const {
    return block_index_.find(block_hash) != block_index_.end();
}

int64_t QuickPayChain::block_confirmations(const std::string& block_hash) const {
    auto it = block_index_.find(block_hash);
    if (it == block_index_.end()) return -1;
    uint64_t h = it->second.block.header.index;
    if (h >= blocks_.size() || blocks_[h].header.block_hash != block_hash) {
        return -1;
    }
    return static_cast<int64_t>(blocks_.size() - h);
}

int64_t QuickPayChain::tx_confirmations(const std::string& tx_id) const {
    auto it = tx_height_index_.find(tx_id);
    if (it == tx_height_index_.end()) return 0;
    if (it->second >= blocks_.size()) return 0;
    return static_cast<int64_t>(blocks_.size() - it->second);
}

std::optional<P2PTxQKH> QuickPayChain::get_confirmed_tx(const std::string& tx_id) const {
    auto it = tx_height_index_.find(tx_id);
    if (it == tx_height_index_.end() || it->second >= blocks_.size()) return std::nullopt;
    for (const auto& tx : blocks_[it->second].p2p_txs) {
        if (tx.tx_id() == tx_id) return tx;
    }
    return std::nullopt;
}

size_t QuickPayChain::orphan_count() const {
    size_t count = 0;
    for (const auto& kv : orphans_by_parent_) {
        count += kv.second.size();
    }
    return count;
}

uint64_t QuickPayChain::block_work(const Block& b) {
    std::string padded = b.header.difficulty_prefix;
    if (padded.size() < 12) padded.append(12 - padded.size(), 'f');
    else if (padded.size() > 12) padded.resize(12);
    uint64_t target48 = 0;
    for (char c : padded) {
        uint64_t v = (c >= '0' && c <= '9') ? static_cast<uint64_t>(c - '0')
                                            : static_cast<uint64_t>(c - 'a' + 10);
        target48 = (target48 << 4) | v;
    }
    return std::max<uint64_t>(1ULL, (1ULL << 48) / (target48 + 1ULL));
}

Decimal QuickPayChain::expected_block_reward(uint64_t height) const {
    return compute_block_reward(
        height,
        Decimal::parse(net_params_.default_reward),
        net_params_.halving_interval);
}

void QuickPayChain::add_checkpoint(uint64_t height, const std::string& block_hash) {
    if (!is_valid_hex64_lower(block_hash)) {
        throw std::invalid_argument("Checkpoint block_hash must be 64-char lowercase hex");
    }
    if (height < blocks_.size() && blocks_[height].header.block_hash != block_hash) {
        throw std::runtime_error("Checkpoint conflicts with active chain at height " + std::to_string(height));
    }
    checkpoints_[height] = block_hash;
}

ProtocolUpgrade QuickPayChain::active_protocol_upgrade() const {
    uint64_t h = blocks_.empty() ? 0 : blocks_.back().header.index;
    return active_protocol_at(network_version_, h);
}

uint32_t QuickPayChain::active_protocol_version() const {
    return active_protocol_upgrade().version;
}

std::string QuickPayChain::expected_difficulty_prefix(const std::string& parent_hash) const {
    if (blocks_.empty()) {
        return net_params_.default_diff;
    }
    std::string p_hash = parent_hash.empty() ? blocks_.back().header.block_hash : parent_hash;
    if (p_hash == std::string(64, '0')) {
        return net_params_.default_diff;
    }
    auto it = block_index_.find(p_hash);
    if (it == block_index_.end()) {
        return net_params_.default_diff;
    }

    const Block& parent = it->second.block;
    if (parent.header.index == 0 || blocks_.size() < 2) {
        return net_params_.default_diff;
    }
    const Block& anchor = blocks_[1];

    size_t min_nib = std::clamp<size_t>(net_params_.min_diff_nibbles, 1, 11);
    size_t max_nib = std::clamp<size_t>(net_params_.max_diff_nibbles, min_nib, 11);
    uint64_t base_target = 0x0fffffffffffULL >> ((min_nib - 1) * 4);
    uint64_t min_target = 0x0fffffffffffULL >> ((max_nib - 1) * 4);

    int64_t time_delta = static_cast<int64_t>(parent.header.timestamp) - static_cast<int64_t>(anchor.header.timestamp);
    int64_t ideal_time = static_cast<int64_t>(parent.header.index - 1) * static_cast<int64_t>(net_params_.target_block_time_sec);
    int64_t diff_sec = time_delta - ideal_time;
    int64_t half_life = static_cast<int64_t>(std::max<uint64_t>(1, net_params_.asert_half_life_sec));

    int64_t shifts = diff_sec / half_life;
    int64_t rem = diff_sec % half_life;
    if (rem < 0) {
        rem += half_life;
        --shifts;
    }

    uint64_t frac = (static_cast<uint64_t>(rem) * 65536ULL) / static_cast<uint64_t>(half_life);
    uint64_t x = (frac * 45426ULL) >> 16;
    uint64_t x2 = (x * x) >> 16;
    uint64_t x3 = (x2 * x) >> 16;
    uint64_t x4 = (x3 * x) >> 16;
    uint64_t factor_q16 = 65536ULL + x + (x2 >> 1) + (x3 / 6ULL) + (x4 / 24ULL);

    uint64_t target = (base_target * factor_q16) >> 16;
    if (shifts < 0) {
        uint64_t rshift = static_cast<uint64_t>(-shifts);
        target = (rshift >= 48) ? min_target : (target >> rshift);
    } else if (shifts > 0) {
        uint64_t lshift = static_cast<uint64_t>(shifts);
        target = (lshift >= 48 || target > (base_target >> lshift)) ? base_target : (target << lshift);
    }
    target = std::clamp(target, min_target, base_target);

    static constexpr char HEX[] = "0123456789abcdef";
    std::string out(12, '0');
    for (int i = 11; i >= 0; --i) {
        out[i] = HEX[target & 0x0FULL];
        target >>= 4;
    }
    while (out.size() > min_nib && out.back() == 'f') {
        out.pop_back();
    }
    return out;
}

ValidationResult QuickPayChain::validate_wire_block(const std::string& wire_bytes) const {
    std::string seg1;
    std::string seg2;
    try {
        auto frames = decode_wire_frame(wire_bytes);
        seg1 = std::move(frames.first);
        seg2 = std::move(frames.second);
    } catch (const std::exception& e) {
        return ValidationResult::fail(1, std::string("Wire framing error: ") + e.what());
    }

    Block block;
    try {
        TlvMap tlv = decode_tlv_header(seg1, true);
        block.header = BlockHeader::from_tlv_map(tlv);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, std::string("TLV parsing error: ") + e.what());
    }

    if (!is_valid_network_version_tag(block.header.version)) {
        return ValidationResult::fail(2, "Invalid version Tag 00 (expected '00', '01', or '02')");
    }
    if (block.header.version != network_version_) {
        return ValidationResult::fail(2, "Block network version does not match node network");
    }
    if (block.header.method != "0" && block.header.method != "1") {
        return ValidationResult::fail(2, "Invalid block method Tag 01 (expected '0' or '1')");
    }

    try {
        block.p2p_txs = parse_p2p_txs_json(seg2);
    } catch (const std::exception& e) {
        return ValidationResult::fail(3, std::string("Segment 2 JSON parse error: ") + e.what());
    }

    ValidationResult cf = validate_context_free(block, seg1, seg2);
    if (!cf.valid) return cf;

    if (blocks_.empty()) {
        if (block.header.index != 0) {
            return ValidationResult::fail(6, "Genesis block must have index 0");
        }
        if (block.header.prev_block_hash != std::string(64, '0')) {
            return ValidationResult::fail(6, "Genesis block prev_block_hash must be 64 zeros");
        }
    } else if (block.header.prev_block_hash == blocks_.back().header.block_hash) {
        if (block.header.index != blocks_.back().header.index + 1) {
            return ValidationResult::fail(6, "Block index is not sequential");
        }
        auto trial_bal = balances_;
        auto trial_nonces = nonces_;
        auto trial_imm = immature_rewards_;
        std::string err;
        if (!apply_block_to_state(block, net_params_.coinbase_maturity, trial_bal, trial_nonces, trial_imm, err)) {
            return ValidationResult::fail(6, err);
        }
    }

    return ValidationResult::ok();
}

ValidationResult QuickPayChain::validate_context_free(
    const Block& block,
    const std::string& seg1_tlv,
    const std::string& seg2_json) const {

    if (!is_valid_network_version_tag(block.header.version) ||
        block.header.version != network_version_) {
        return ValidationResult::fail(2, "Invalid or mismatched network version Tag 00");
    }
    if (block.header.method != "0" && block.header.method != "1") {
        return ValidationResult::fail(2, "Invalid block method Tag 01");
    }

    size_t weight = seg1_tlv.size() + 16;
    for (const auto& tx : block.p2p_txs) {
        weight += tx.weight();
    }
    if (weight > max_block_weight_) {
        return ValidationResult::fail(1, "Block weight exceeds max_block_weight");
    }

    if (!is_valid_qkh_address(block.header.miner)) {
        return ValidationResult::fail(3, "Invalid miner QKH address (Tag 11)");
    }
    if (block.header.coinbase_amount.is_negative()) {
        return ValidationResult::fail(3, "Coinbase amount cannot be negative (Tag 12)");
    }
    Decimal max_reward = expected_block_reward(block.header.index);
    if (block.header.coinbase_amount > max_reward) {
        return ValidationResult::fail(3, "Coinbase amount exceeds scheduled block reward (Tag 12)");
    }
    for (const auto& tx : block.p2p_txs) {
        if (!is_valid_qkh_address(tx.from) || !is_valid_qkh_address(tx.to)) {
            return ValidationResult::fail(3, "Invalid QKH address in P2P tx");
        }
        if (!tx.amount.is_positive()) {
            return ValidationResult::fail(3, "P2P tx amount must be > 0");
        }
        if (tx.fee.is_negative()) {
            return ValidationResult::fail(3, "P2P tx fee cannot be negative");
        }
    }

    if (block.header.method == "0") {
        if (!block.p2p_txs.empty() || seg2_json != "[]" || block.header.p2p_tx_count != 0) {
            return ValidationResult::fail(4, "Method '0' requires empty p2p_txs, '[]', and Tag 30 == '0'");
        }
    } else {
        if (block.p2p_txs.empty() || block.header.p2p_tx_count != block.p2p_txs.size()) {
            return ValidationResult::fail(4, "Method '1' requires >= 1 tx and Tag 30 == tx count");
        }
    }

    std::string canonical_seg2 = serialize_p2p_txs_canonical(block.p2p_txs);
    if (seg2_json != canonical_seg2) {
        return ValidationResult::fail(4, "Segment 2 JSON is not in canonical form");
    }
    if (hash256_hex(seg2_json) != block.header.p2p_tx_list_hash) {
        return ValidationResult::fail(4, "Tag 31 P2P TX list hash mismatch");
    }

    if (!is_valid_hex64_lower(block.header.prev_block_hash) ||
        !is_valid_hex64_lower(block.header.merkle_root) ||
        !is_valid_hex64_lower(block.header.p2p_tx_list_hash) ||
        !is_valid_hex64_lower(block.header.block_hash)) {
        return ValidationResult::fail(5, "One or more digest fields are not 64-char lowercase hex");
    }

    Decimal total_fees;
    std::unordered_set<std::string> seen_txids;
    for (const auto& tx : block.p2p_txs) {
        if (network_version_ == "01" && is_pq_pubkey_hex(tx.pubkey) &&
            !is_protocol_active(network_version_, block.header.index, 4)) {
            return ValidationResult::fail(5, "QP-PQ-SHA3 quantum-resistant transactions activate at height 9500");
        }
        if ((network_version_ == "00" || network_version_ == "01") && !tx.is_full_pq_signed() &&
            is_protocol_active(network_version_, block.header.index, 5)) {
            return ValidationResult::fail(5, (network_version_ == "00")
                ? "Legacy non-quantum transactions and QPQR1 payloads rejected on mainnet"
                : "Legacy non-quantum transactions and QPQR1 payloads rejected after height 10000");
        }
        if (!tx.verify_signature(scheme_)) {
            return ValidationResult::fail(5, "P2P transaction signature verification failed");
        }
        if (!tx.script.empty() && !is_valid_hex(tx.script)) {
            return ValidationResult::fail(5, "P2P transaction script must be valid hex");
        }
        try {
            if (derive_qkh_address(hex_to_bytes(tx.pubkey)) != tx.from) {
                return ValidationResult::fail(5, "P2P transaction pubkey does not match 'from' QKH address");
            }
        } catch (...) {
            return ValidationResult::fail(5, "Invalid hex pubkey in P2P transaction");
        }
        if (!seen_txids.insert(tx.tx_id()).second) {
            return ValidationResult::fail(5, "Duplicate P2P transaction ID in block");
        }
        try {
            total_fees += tx.fee;
        } catch (const std::exception&) {
            return ValidationResult::fail(3, "Total transaction fees overflow");
        }
    }

    std::string computed_merkle = compute_commitment_merkle_root(
        block.header.index,
        block.header.miner,
        block.header.coinbase_amount,
        total_fees,
        block.p2p_txs);
    if (computed_merkle != block.header.merkle_root) {
        return ValidationResult::fail(5, "Tag 04 Merkle root mismatch");
    }

    std::string computed_block_hash = block.header.compute_block_hash();
    if (computed_block_hash != block.header.block_hash) {
        return ValidationResult::fail(6, "Tag 63 block hash mismatch");
    }
    const std::string& prefix = block.header.difficulty_prefix;
    if (prefix.empty() || prefix.size() > 64 ||
        !std::all_of(prefix.begin(), prefix.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) {
        return ValidationResult::fail(6, "Invalid difficulty_prefix (Tag 20)");
    }
    if (computed_block_hash.size() < prefix.size() ||
        computed_block_hash.compare(0, prefix.size(), prefix) > 0) {
        return ValidationResult::fail(6, "Block hash does not satisfy difficulty_prefix (Tag 20)");
    }

    return ValidationResult::ok();
}

bool QuickPayChain::apply_block_to_state(const Block& block,
                                         uint64_t coinbase_maturity,
                                         std::map<std::string, Decimal>& balances,
                                         std::map<std::string, uint64_t>& nonces,
                                         std::vector<ImmatureReward>& immature_rewards,
                                         std::string& err) {
    try {
        for (auto it = immature_rewards.begin(); it != immature_rewards.end();) {
            if (block.header.index >= it->unlock_height) {
                balances[it->miner] += it->amount;
                it = immature_rewards.erase(it);
            } else {
                ++it;
            }
        }

        Decimal total_fees;
        for (const auto& tx : block.p2p_txs) {
            uint64_t expected_nonce = nonces[tx.from];
            if (tx.nonce != expected_nonce) {
                err = "Invalid sender account nonce";
                return false;
            }
            Decimal total_debit = tx.amount + tx.fee;
            if (balances[tx.from] < total_debit) {
                err = "Insufficient spendable balance (or coinbase immature)";
                return false;
            }
            balances[tx.from] -= total_debit;
            balances[tx.to] += tx.amount;
            nonces[tx.from] = expected_nonce + 1;
            total_fees += tx.fee;
        }

        Decimal total_reward = block.header.coinbase_amount + total_fees;
        if (coinbase_maturity == 0) {
            balances[block.header.miner] += total_reward;
        } else {
            immature_rewards.push_back({
                block.header.index + coinbase_maturity,
                block.header.miner,
                total_reward
            });
        }
        return true;
    } catch (const std::exception& e) {
        err = std::string("State arithmetic overflow: ") + e.what();
        return false;
    }
}

void QuickPayChain::rebuild_tx_height_index() {
    tx_height_index_.clear();
    for (size_t i = 0; i < blocks_.size(); ++i) {
        for (const auto& tx : blocks_[i].p2p_txs) {
            tx_height_index_[tx.tx_id()] = blocks_[i].header.index;
        }
    }
}

ValidationResult QuickPayChain::submit_wire_block(const std::string& wire_bytes) {
    std::string seg1;
    std::string seg2;
    try {
        auto frames = decode_wire_frame(wire_bytes);
        seg1 = std::move(frames.first);
        seg2 = std::move(frames.second);
    } catch (const std::exception& e) {
        return ValidationResult::fail(1, std::string("Wire framing error: ") + e.what());
    }

    Block block;
    try {
        TlvMap tlv = decode_tlv_header(seg1, true);
        block.header = BlockHeader::from_tlv_map(tlv);
        block.p2p_txs = parse_p2p_txs_json(seg2);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, std::string("Block decode error: ") + e.what());
    }

    ValidationResult cf = validate_context_free(block, seg1, seg2);
    if (!cf.valid) return cf;

    return try_connect_or_reorg(block);
}

ValidationResult QuickPayChain::load_trusted_wire_block(const std::string& wire_bytes) {
    std::string seg1;
    std::string seg2;
    try {
        auto frames = decode_wire_frame(wire_bytes);
        seg1 = std::move(frames.first);
        seg2 = std::move(frames.second);
    } catch (const std::exception& e) {
        return ValidationResult::fail(1, std::string("Wire framing error: ") + e.what());
    }

    Block block;
    try {
        TlvMap tlv = decode_tlv_header(seg1, true);
        block.header = BlockHeader::from_tlv_map(tlv);
        block.p2p_txs = parse_p2p_txs_json(seg2);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, std::string("Block decode error: ") + e.what());
    }

    const std::string expected_prev = blocks_.empty() ? std::string(64, '0') : blocks_.back().header.block_hash;
    if (block.header.index != blocks_.size() || block.header.prev_block_hash != expected_prev) {
        ValidationResult cf = validate_context_free(block, seg1, seg2);
        if (!cf.valid) return cf;
        return try_connect_or_reorg(block);
    }
    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    std::string err;
    if (!apply_block_to_state(block, net_params_.coinbase_maturity, balances_, nonces_, immature_rewards_, err)) {
        return ValidationResult::fail(6, err);
    }
    uint64_t prev_work = blocks_.empty() ? 0ULL : block_index_.at(blocks_.back().header.block_hash).cumulative_work;
    uint64_t new_work = prev_work + block_work(block);
    block_index_[block.header.block_hash] = {block, new_work};
    blocks_.push_back(block);
    for (const auto& tx : block.p2p_txs) {
        tx_height_index_[tx.tx_id()] = block.header.index;
    }
    return ValidationResult::ok(false, {}, block.p2p_txs);
}

ValidationResult QuickPayChain::submit_block(const Block& block) {
    std::string seg1;
    std::string seg2;
    try {
        seg1 = encode_tlv_header(block.header.to_tlv_map(), true);
        seg2 = serialize_p2p_txs_canonical(block.p2p_txs);
    } catch (const std::exception& e) {
        return ValidationResult::fail(2, e.what());
    }

    ValidationResult cf = validate_context_free(block, seg1, seg2);
    if (!cf.valid) return cf;

    return try_connect_or_reorg(block);
}

ValidationResult QuickPayChain::try_connect_or_reorg(const Block& block) {
    if (block_index_.find(block.header.block_hash) != block_index_.end()) {
        return ValidationResult::ok();
    }

    auto cp_it = checkpoints_.find(block.header.index);
    if (cp_it != checkpoints_.end() && cp_it->second != block.header.block_hash) {
        return ValidationResult::fail(6, "Block hash does not match consensus checkpoint at height " + std::to_string(block.header.index));
    }

    if (block.header.index == 0) {
        if (!blocks_.empty()) {
            return ValidationResult::fail(6, "Genesis block already exists");
        }
        if (block.header.prev_block_hash != std::string(64, '0')) {
            return ValidationResult::fail(6, "Genesis block prev_block_hash must be 64 zeros");
        }
        if (block.header.difficulty_prefix != net_params_.default_diff) {
            return ValidationResult::fail(6, "Genesis block difficulty_prefix does not match network target");
        }
        auto trial_bal = balances_;
        auto trial_nonces = nonces_;
        auto trial_imm = immature_rewards_;
        std::string err;
        if (!apply_block_to_state(block, net_params_.coinbase_maturity, trial_bal, trial_nonces, trial_imm, err)) {
            return ValidationResult::fail(6, err);
        }
        uint64_t work = block_work(block);
        block_index_[block.header.block_hash] = {block, work};
        blocks_.push_back(block);
        balances_ = std::move(trial_bal);
        nonces_ = std::move(trial_nonces);
        immature_rewards_ = std::move(trial_imm);
        for (const auto& tx : block.p2p_txs) tx_height_index_[tx.tx_id()] = 0;

        ValidationResult res = ValidationResult::ok(false, {}, block.p2p_txs);
        process_orphans(block.header.block_hash, res);
        return res;
    }

    auto parent_it = block_index_.find(block.header.prev_block_hash);
    if (parent_it == block_index_.end()) {
        auto& bucket = orphans_by_parent_[block.header.prev_block_hash];
        bool already_orphan = std::any_of(bucket.begin(), bucket.end(), [&](const Block& ob) {
            return ob.header.block_hash == block.header.block_hash;
        });
        if (!already_orphan && bucket.size() < 8 && orphan_count() < 256) {
            bucket.push_back(block);
        }
        return ValidationResult::orphan();
    }

    const BlockEntry& parent = parent_it->second;
    if (block.header.index != parent.block.header.index + 1) {
        return ValidationResult::fail(6, "Block index does not equal parent.index + 1");
    }
    if (block.header.timestamp < parent.block.header.timestamp) {
        return ValidationResult::fail(6, "Block timestamp precedes parent timestamp");
    }
    if (parent.block.header.index >= 10) {
        std::vector<uint64_t> recent_ts;
        recent_ts.reserve(11);
        const Block* cur_p = &parent.block;
        for (int k = 0; k < 11 && cur_p != nullptr; ++k) {
            recent_ts.push_back(cur_p->header.timestamp);
            if (cur_p->header.index == 0) break;
            auto pit = block_index_.find(cur_p->header.prev_block_hash);
            cur_p = (pit != block_index_.end()) ? &pit->second.block : nullptr;
        }
        if (recent_ts.size() == 11) {
            std::sort(recent_ts.begin(), recent_ts.end());
            uint64_t mtp = recent_ts[5];
            if (block.header.timestamp <= mtp) {
                return ValidationResult::fail(6, "Block timestamp must exceed Median-Time-Past (MTP-11)");
            }
        }
    }
    uint64_t now_sec = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    if (block.header.timestamp > now_sec + 300ULL) {
        return ValidationResult::fail(6, "Block timestamp too far in the future (>5m)");
    }
    std::string req_diff = expected_difficulty_prefix(block.header.prev_block_hash);
    if (block.header.difficulty_prefix != req_diff) {
        return ValidationResult::fail(6, "Block difficulty_prefix (Tag 20) does not match consensus target '" + req_diff + "'");
    }

    uint64_t new_work = parent.cumulative_work + block_work(block);

    if (!blocks_.empty() && block.header.prev_block_hash == blocks_.back().header.block_hash) {
        auto trial_bal = balances_;
        auto trial_nonces = nonces_;
        auto trial_imm = immature_rewards_;
        std::string err;
        if (!apply_block_to_state(block, net_params_.coinbase_maturity, trial_bal, trial_nonces, trial_imm, err)) {
            return ValidationResult::fail(6, err);
        }
        block_index_[block.header.block_hash] = {block, new_work};
        blocks_.push_back(block);
        balances_ = std::move(trial_bal);
        nonces_ = std::move(trial_nonces);
        immature_rewards_ = std::move(trial_imm);
        for (const auto& tx : block.p2p_txs) tx_height_index_[tx.tx_id()] = block.header.index;

        ValidationResult res = ValidationResult::ok(false, {}, block.p2p_txs);
        process_orphans(block.header.block_hash, res);
        return res;
    }

    uint64_t tip_work = blocks_.empty() ? 0 : block_index_.at(blocks_.back().header.block_hash).cumulative_work;

    if (new_work <= tip_work) {
        block_index_[block.header.block_hash] = {block, new_work};
        ValidationResult res = ValidationResult::ok();
        process_orphans(block.header.block_hash, res);
        return res;
    }

    std::vector<Block> candidate_chain;
    candidate_chain.push_back(block);
    std::string cursor = block.header.prev_block_hash;
    while (true) {
        auto it = block_index_.find(cursor);
        if (it == block_index_.end()) {
            return ValidationResult::fail(6, "Broken ancestry during reorg");
        }
        candidate_chain.push_back(it->second.block);
        if (it->second.block.header.index == 0) break;
        cursor = it->second.block.header.prev_block_hash;
    }
    std::reverse(candidate_chain.begin(), candidate_chain.end());

    std::map<std::string, Decimal> trial_bal;
    std::map<std::string, uint64_t> trial_nonces;
    std::vector<ImmatureReward> trial_imm;
    for (const auto& b : candidate_chain) {
        std::string err;
        if (!apply_block_to_state(b, net_params_.coinbase_maturity, trial_bal, trial_nonces, trial_imm, err)) {
            return ValidationResult::fail(6, "Reorg branch state invalid: " + err);
        }
    }

    block_index_[block.header.block_hash] = {block, new_work};

    size_t common = 0;
    while (common < blocks_.size() && common < candidate_chain.size() &&
           blocks_[common].header.block_hash == candidate_chain[common].header.block_hash) {
        ++common;
    }

    constexpr size_t MAX_REORG_DEPTH = 100;
    if (blocks_.size() > common && (blocks_.size() - common) > MAX_REORG_DEPTH) {
        return ValidationResult::fail(6, "Reorg rejected: exceeds MAX_REORG_DEPTH (100)");
    }

    for (const auto& cp : checkpoints_) {
        if (cp.first < blocks_.size() && cp.first >= common) {
            return ValidationResult::fail(6, "Reorg rejected: cannot reorganize past checkpoint at height " + std::to_string(cp.first));
        }
    }

    std::vector<P2PTxQKH> disc_txs;
    for (size_t i = common; i < blocks_.size(); ++i) {
        disc_txs.insert(disc_txs.end(), blocks_[i].p2p_txs.begin(), blocks_[i].p2p_txs.end());
    }
    std::vector<P2PTxQKH> conn_txs;
    for (size_t i = common; i < candidate_chain.size(); ++i) {
        conn_txs.insert(conn_txs.end(), candidate_chain[i].p2p_txs.begin(), candidate_chain[i].p2p_txs.end());
    }

    blocks_ = std::move(candidate_chain);
    balances_ = std::move(trial_bal);
    nonces_ = std::move(trial_nonces);
    immature_rewards_ = std::move(trial_imm);
    rebuild_tx_height_index();

    ValidationResult res = ValidationResult::ok(true, std::move(disc_txs), std::move(conn_txs));
    process_orphans(block.header.block_hash, res);
    return res;
}

void QuickPayChain::process_orphans(const std::string& parent_hash, ValidationResult& agg_res) {
    auto it = orphans_by_parent_.find(parent_hash);
    if (it == orphans_by_parent_.end()) return;
    std::vector<Block> waiting = std::move(it->second);
    orphans_by_parent_.erase(it);

    for (const auto& ob : waiting) {
        ValidationResult sub = try_connect_or_reorg(ob);
        if (sub.valid && !sub.is_orphan) {
            if (sub.reorg_occurred) agg_res.reorg_occurred = true;
            agg_res.disconnected_txs.insert(
                agg_res.disconnected_txs.end(), sub.disconnected_txs.begin(), sub.disconnected_txs.end());
            agg_res.connected_txs.insert(
                agg_res.connected_txs.end(), sub.connected_txs.begin(), sub.connected_txs.end());
        }
    }
}

Block QuickPayChain::create_genesis(const std::string& miner,
                                    const Decimal& coinbase_amount,
                                    const std::string& difficulty_prefix,
                                    uint64_t timestamp) {
    if (!blocks_.empty()) {
        throw std::runtime_error("Genesis block already exists");
    }
    Block genesis = Block::mine(
        network_version_,
        "0",
        0,
        std::string(64, '0'),
        timestamp,
        miner,
        coinbase_amount,
        difficulty_prefix,
        {},
        scheme_,
        max_block_weight_);
    ValidationResult res = submit_block(genesis);
    if (!res.valid) {
        throw std::runtime_error("Genesis validation failed: " + res.reason);
    }
    return genesis;
}

}
