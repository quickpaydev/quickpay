#include "quickpay/node/mempool.hpp"
#include "quickpay/core/address.hpp"

#include <algorithm>

namespace quickpay {

Mempool::Mempool(size_t max_size, const ISignatureScheme& scheme)
    : max_size_(max_size), scheme_(scheme) {}

bool Mempool::contains(const std::string& tx_id) const {
    return txs_by_id_.find(tx_id) != txs_by_id_.end();
}

std::optional<P2PTxQKH> Mempool::get(const std::string& tx_id) const {
    auto it = txs_by_id_.find(tx_id);
    if (it == txs_by_id_.end()) return std::nullopt;
    return it->second.tx;
}

std::vector<std::string> Mempool::tx_ids() const {
    std::vector<std::string> out;
    out.reserve(txs_by_id_.size());
    for (const auto& kv : txs_by_id_) {
        out.push_back(kv.first);
    }
    return out;
}

uint64_t Mempool::next_nonce_for_sender(const std::string& sender, uint64_t confirmed_nonce) const {
    uint64_t next_n = confirmed_nonce;
    auto it = by_sender_nonce_.find(sender);
    if (it == by_sender_nonce_.end()) return next_n;
    for (const auto& kv : it->second) {
        if (kv.first < next_n) continue;
        if (kv.first == next_n) {
            ++next_n;
        } else {
            break;
        }
    }
    return next_n;
}

void Mempool::clear() {
    txs_by_id_.clear();
    by_sender_nonce_.clear();
}

Decimal Mempool::pending_spend_for_sender(const std::string& sender) const {
    Decimal total;
    auto it = by_sender_nonce_.find(sender);
    if (it == by_sender_nonce_.end()) return total;
    for (const auto& kv : it->second) {
        const auto& tx = txs_by_id_.at(kv.second).tx;
        total += tx.amount + tx.fee;
    }
    return total;
}

MempoolResult Mempool::add_tx(const P2PTxQKH& tx, const QuickPayChain& chain) {
    if (!is_valid_qkh_address(tx.from) || !is_valid_qkh_address(tx.to)) {
        return {false, "", "Invalid QKH address"};
    }
    if (!tx.amount.is_positive()) {
        return {false, "", "Transaction amount must be > 0"};
    }
    if (tx.fee.is_negative()) {
        return {false, "", "Transaction fee cannot be negative"};
    }
    size_t w = tx.weight();
    int64_t min_fee_raw = chain.network_params().min_fee_per_weight * static_cast<int64_t>(w);
    if (tx.fee.raw() < min_fee_raw) {
        return {false, "", "Transaction fee below minimum fee-per-weight relay policy"};
    }
    if (!tx.verify_signature(scheme_)) {
        return {false, "", "Invalid transaction signature"};
    }
    try {
        if (derive_qkh_address(hex_to_bytes(tx.pubkey)) != tx.from) {
            return {false, "", "Transaction pubkey does not match 'from' QKH address"};
        }
    } catch (...) {
        return {false, "", "Invalid transaction pubkey hex"};
    }

    std::string id = tx.tx_id();
    if (contains(id)) {
        return {false, id, "Duplicate transaction already in mempool"};
    }

    uint64_t confirmed_nonce = chain.nonce_of(tx.from);
    if (tx.nonce < confirmed_nonce) {
        return {false, id, "Stale transaction nonce (below confirmed nonce)"};
    }

    double rate = (w > 0) ? static_cast<double>(tx.fee.raw()) / static_cast<double>(w) : 0.0;

    auto& sender_map = by_sender_nonce_[tx.from];
    auto conflict_it = sender_map.find(tx.nonce);
    std::string replaced_id;
    Decimal replaced_spend;
    if (conflict_it != sender_map.end()) {
        const Entry& old_entry = txs_by_id_.at(conflict_it->second);
        if (tx.fee.raw() <= old_entry.tx.fee.raw() || rate < old_entry.fee_rate * 1.10) {
            return {false, id, "Conflicting pending transaction for same sender nonce (RBF requires >=10% fee bump)"};
        }
        replaced_id = conflict_it->second;
        replaced_spend = old_entry.tx.amount + old_entry.tx.fee;
    }

    Decimal confirmed_bal = chain.balance_of(tx.from);
    try {
        Decimal pending_spend = pending_spend_for_sender(tx.from) - replaced_spend;
        Decimal needed = pending_spend + tx.amount + tx.fee;
        if (confirmed_bal < needed) {
            return {false, id, "Insufficient balance for pending + new transaction"};
        }
    } catch (const std::exception&) {
        return {false, id, "Monetary overflow in transaction amount/fee"};
    }

    if (!replaced_id.empty()) {
        txs_by_id_.erase(replaced_id);
    } else if (txs_by_id_.size() >= max_size_) {
        evict_lowest_fee_rate();
    }

    txs_by_id_[id] = Entry{tx, id, w, rate};
    sender_map[tx.nonce] = id;
    return {true, id, "OK"};
}

void Mempool::evict_lowest_fee_rate() {
    if (txs_by_id_.empty()) return;
    auto worst = txs_by_id_.begin();
    for (auto it = txs_by_id_.begin(); it != txs_by_id_.end(); ++it) {
        if (it->second.fee_rate < worst->second.fee_rate) {
            worst = it;
        }
    }
    std::string sender = worst->second.tx.from;
    uint64_t nonce = worst->second.tx.nonce;
    txs_by_id_.erase(worst);

    auto sit = by_sender_nonce_.find(sender);
    if (sit != by_sender_nonce_.end()) {
        sit->second.erase(nonce);
        if (sit->second.empty()) {
            by_sender_nonce_.erase(sit);
        }
    }
}

void Mempool::on_block_connected(const std::vector<P2PTxQKH>& mined_txs, const QuickPayChain& chain) {
    for (const auto& tx : mined_txs) {
        std::string id = tx.tx_id();
        auto it = txs_by_id_.find(id);
        if (it != txs_by_id_.end()) {
            txs_by_id_.erase(it);
        }
        auto sit = by_sender_nonce_.find(tx.from);
        if (sit != by_sender_nonce_.end()) {
            sit->second.erase(tx.nonce);
            if (sit->second.empty()) {
                by_sender_nonce_.erase(sit);
            }
        }
    }

    for (auto sit = by_sender_nonce_.begin(); sit != by_sender_nonce_.end();) {
        uint64_t confirmed = chain.nonce_of(sit->first);
        for (auto nit = sit->second.begin(); nit != sit->second.end();) {
            if (nit->first < confirmed) {
                txs_by_id_.erase(nit->second);
                nit = sit->second.erase(nit);
            } else {
                ++nit;
            }
        }
        if (sit->second.empty()) {
            sit = by_sender_nonce_.erase(sit);
        } else {
            ++sit;
        }
    }
}

void Mempool::requeue_txs(const std::vector<P2PTxQKH>& txs, const QuickPayChain& chain) {
    for (const auto& tx : txs) {
        add_tx(tx, chain);
    }
}

std::vector<P2PTxQKH> Mempool::select_for_block(size_t max_tx_weight_budget,
                                                 const QuickPayChain& chain) const {

    struct Candidate {
        const Entry* entry;
    };
    std::vector<Candidate> ordered;

    struct SenderCursor {
        std::string sender;
        uint64_t next_nonce;
    };
    std::vector<SenderCursor> cursors;
    for (const auto& kv : by_sender_nonce_) {
        cursors.push_back({kv.first, chain.nonce_of(kv.first)});
    }

    size_t used_weight = 0;
    while (true) {
        const Entry* best = nullptr;
        size_t best_cursor_idx = 0;

        for (size_t i = 0; i < cursors.size(); ++i) {
            const auto& sit = by_sender_nonce_.at(cursors[i].sender);
            auto nit = sit.find(cursors[i].next_nonce);
            if (nit == sit.end()) continue;
            const Entry& e = txs_by_id_.at(nit->second);
            if (used_weight + e.weight > max_tx_weight_budget) continue;
            if (!best || e.fee_rate > best->fee_rate) {
                best = &e;
                best_cursor_idx = i;
            }
        }

        if (!best) break;
        ordered.push_back({best});
        used_weight += best->weight;
        cursors[best_cursor_idx].next_nonce += 1;
    }

    std::vector<P2PTxQKH> result;
    result.reserve(ordered.size());
    for (const auto& c : ordered) {
        result.push_back(c.entry->tx);
    }
    return result;
}

int64_t Mempool::estimate_fee_per_weight(int target_blocks, const QuickPayChain& chain) const {
    int clamped_blocks = std::clamp(target_blocks, 1, 10);
    int64_t base_rate = chain.network_params().min_fee_per_weight;

    double max_pool_rate = static_cast<double>(base_rate);
    for (const auto& kv : txs_by_id_) {
        if (kv.second.fee_rate > max_pool_rate) {
            max_pool_rate = kv.second.fee_rate;
        }
    }

    int64_t rate = base_rate;
    if (clamped_blocks == 1) {
        rate = std::max<int64_t>(base_rate * 2, static_cast<int64_t>(max_pool_rate * 1.25));
    } else if (clamped_blocks <= 3) {
        rate = std::max<int64_t>(base_rate * 3 / 2, static_cast<int64_t>(max_pool_rate * 1.1));
    } else if (clamped_blocks <= 6) {
        rate = base_rate * 5 / 4;
    } else {
        rate = base_rate;
    }

    if (max_size_ > 0 && txs_by_id_.size() * 2 > max_size_) {
        rate = (rate * 3) / 2;
    }
    return rate;
}

}
