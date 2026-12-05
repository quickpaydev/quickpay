#include "quickpay/node/mining_pool.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/chain/transaction.hpp"

#include <stdexcept>

namespace quickpay {

MiningPool::MiningPool(QuickPayNode& node, PoolConfig config)
    : node_(node), config_(std::move(config)) {
    if (!is_valid_qkh_address(config_.pool_qkh)) {
        throw std::invalid_argument("Invalid pool_qkh address");
    }
}

void MiningPool::allow_worker(const std::string& worker_qkh) {
    if (!is_valid_qkh_address(worker_qkh)) {
        throw std::invalid_argument("Invalid worker QKH address");
    }
    std::lock_guard<std::mutex> lk(mu_);
    allowed_workers_.insert(worker_qkh);
}

bool MiningPool::is_authorized_unlocked(const std::string& worker_qkh, const std::string& token) const {
    if (!is_valid_qkh_address(worker_qkh)) return false;
    if (config_.mode == PoolMode::Public) return true;
    if (!config_.private_token.empty() && token != config_.private_token) return false;
    if (!allowed_workers_.empty() && allowed_workers_.count(worker_qkh) == 0) return false;
    return true;
}

PoolWorkLease MiningPool::assign_work(const std::string& worker_qkh, const std::string& token) {
    BlockTemplate tmpl = node_.get_block_template();

    Decimal total_fees;
    for (const auto& tx : tmpl.p2p_txs) {
        total_fees += tx.fee;
    }

    Block b;
    b.p2p_txs = tmpl.p2p_txs;
    b.header.version = tmpl.version;
    b.header.method = tmpl.p2p_txs.empty() ? "0" : "1";
    b.header.index = tmpl.index;
    b.header.prev_block_hash = tmpl.prev_block_hash;
    b.header.merkle_root = compute_commitment_merkle_root(
        tmpl.index, config_.pool_qkh, tmpl.coinbase_amount, total_fees, tmpl.p2p_txs);
    b.header.timestamp = tmpl.timestamp;
    b.header.miner = config_.pool_qkh;
    b.header.coinbase_amount = tmpl.coinbase_amount;
    b.header.difficulty_prefix = tmpl.difficulty_prefix;
    b.header.p2p_tx_count = tmpl.p2p_txs.size();
    b.header.p2p_tx_list_hash = hash256_hex(serialize_p2p_txs_canonical(tmpl.p2p_txs));

    std::lock_guard<std::mutex> lk(mu_);
    if (!is_authorized_unlocked(worker_qkh, token)) {
        throw std::runtime_error("Worker not authorized for this pool");
    }

    if (current_prev_hash_ != tmpl.prev_block_hash) {
        current_prev_hash_ = tmpl.prev_block_hash;
        next_nonce_cursor_ = 0;
        active_leases_.clear();
        seen_shares_.clear();
    }

    uint64_t wid = next_work_id_++;
    uint64_t start_n = next_nonce_cursor_;
    uint64_t end_n = start_n + config_.nonce_lease_size - 1;
    next_nonce_cursor_ += config_.nonce_lease_size;

    PoolWorkLease lease;
    lease.work_id = wid;
    lease.worker_qkh = worker_qkh;
    lease.block_template = std::move(b);
    lease.share_diff_prefix = config_.share_diff_prefix;
    lease.nonce_start = start_n;
    lease.nonce_end = end_n;

    active_leases_[wid] = lease;
    return lease;
}

ShareResult MiningPool::submit_share(const std::string& worker_qkh,
                                     uint64_t work_id,
                                     uint64_t nonce,
                                     const std::string& token) {
    Block candidate;
    std::string share_diff;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!is_authorized_unlocked(worker_qkh, token)) {
            return {false, false, "", "Worker unauthorized"};
        }
        auto it = active_leases_.find(work_id);
        if (it == active_leases_.end()) {
            return {false, false, "", "Stale or unknown work_id"};
        }
        const PoolWorkLease& lease = it->second;
        if (lease.worker_qkh != worker_qkh) {
            return {false, false, "", "Work lease belongs to another worker"};
        }
        if (nonce < lease.nonce_start || nonce > lease.nonce_end) {
            return {false, false, "", "Nonce outside assigned lease range"};
        }
        std::string share_key = std::to_string(work_id) + ":" + std::to_string(nonce);
        if (!seen_shares_.insert(share_key).second) {
            return {false, false, "", "Duplicate share"};
        }
        candidate = lease.block_template;
        share_diff = lease.share_diff_prefix;
    }

    candidate.header.nonce = nonce;
    std::string h = candidate.header.compute_block_hash();
    if (h.size() < share_diff.size() || h.compare(0, share_diff.size(), share_diff) != 0) {
        return {false, false, h, "Share does not meet share difficulty"};
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        shares_by_worker_[worker_qkh] += 1;
        total_shares_ += 1;
    }

    const std::string& net_diff = candidate.header.difficulty_prefix;
    if (h.size() >= net_diff.size() && h.compare(0, net_diff.size(), net_diff) == 0) {
        candidate.header.block_hash = h;
        ValidationResult vr = node_.submit_wire_block(candidate.serialize_wire());
        if (vr.valid) {
            std::lock_guard<std::mutex> lk(mu_);
            blocks_found_ += 1;
            return {true, true, h, "Block found and accepted by network"};
        }
        return {true, false, h, "Valid share; block rejected: " + vr.reason};
    }

    return {true, false, h, "Share accepted"};
}

std::map<std::string, Decimal> MiningPool::calculate_payouts(const Decimal& distributable_reward) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::map<std::string, Decimal> payouts;
    if (total_shares_ == 0) return payouts;
    int64_t total_units = distributable_reward.raw();
    for (const auto& kv : shares_by_worker_) {
        int64_t share_units = (total_units * static_cast<int64_t>(kv.second)) / static_cast<int64_t>(total_shares_);
        payouts[kv.first] = Decimal::from_raw(share_units);
    }
    return payouts;
}

PoolStats MiningPool::get_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return {config_.mode, total_shares_, blocks_found_, shares_by_worker_};
}

}
