#pragma once

#include "quickpay/chain/state.hpp"
#include "quickpay/chain/transaction.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace quickpay {

struct MempoolResult {
    bool accepted = false;
    std::string tx_id;
    std::string reason;
};

class Mempool {
public:
    explicit Mempool(size_t max_size = 5000,
                     const ISignatureScheme& scheme = default_signature_scheme());

    MempoolResult add_tx(const P2PTxQKH& tx, const QuickPayChain& chain);

    void on_block_connected(const std::vector<P2PTxQKH>& mined_txs, const QuickPayChain& chain);

    void requeue_txs(const std::vector<P2PTxQKH>& txs, const QuickPayChain& chain);

    std::vector<P2PTxQKH> select_for_block(size_t max_tx_weight_budget,
                                           const QuickPayChain& chain) const;

    int64_t estimate_fee_per_weight(int target_blocks, const QuickPayChain& chain) const;

    bool contains(const std::string& tx_id) const;
    std::optional<P2PTxQKH> get(const std::string& tx_id) const;
    std::vector<std::string> tx_ids() const;
    uint64_t next_nonce_for_sender(const std::string& sender, uint64_t confirmed_nonce) const;
    size_t size() const { return txs_by_id_.size(); }
    void clear();

private:
    struct Entry {
        P2PTxQKH tx;
        std::string tx_id;
        size_t weight = 0;
        double fee_rate = 0.0;
    };

    size_t max_size_;
    const ISignatureScheme& scheme_;

    std::unordered_map<std::string, Entry> txs_by_id_;

    std::unordered_map<std::string, std::map<uint64_t, std::string>> by_sender_nonce_;

    void evict_lowest_fee_rate();
    Decimal pending_spend_for_sender(const std::string& sender) const;
};

}
