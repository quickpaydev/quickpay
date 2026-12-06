#include "quickpay/core/network.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace quickpay {

NetworkParams get_network_params(NetworkType type) {
    switch (type) {
        case NetworkType::Mainnet:
            return {NetworkType::Mainnet, "mainnet", "00", "000", 18400, 18401, "100.00000000", 1111111, 45, 3600, 3, 11, 100, 100};
        case NetworkType::Testnet:
            return {NetworkType::Testnet, "testnet", "01", "00", 28400, 28401, "100.00000000", 1111111, 10, 300, 2, 10, 20, 100};
        case NetworkType::Regtest:
            return {NetworkType::Regtest, "regtest", "02", "0", 38400, 38401, "100.00000000", 1111111, 10, 60, 1, 3, 5, 100};
    }
    throw std::invalid_argument("Unknown NetworkType");
}

NetworkParams parse_network_name(const std::string& name) {
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "mainnet" || lower == "00") return get_network_params(NetworkType::Mainnet);
    if (lower == "testnet" || lower == "01") return get_network_params(NetworkType::Testnet);
    if (lower == "regtest" || lower == "02") return get_network_params(NetworkType::Regtest);
    throw std::invalid_argument("Invalid network name/tag: " + name + " (expected mainnet/testnet/regtest)");
}

bool is_valid_network_version_tag(const std::string& tag) {
    return tag == "00" || tag == "01" || tag == "02";
}

Decimal compute_block_reward(uint64_t height,
                             const Decimal& initial_reward,
                             uint64_t halving_interval) {
    if (halving_interval == 0) return initial_reward;
    uint64_t halvings = height / halving_interval;
    if (halvings >= 64) {
        return Decimal::from_raw(0);
    }
    int64_t raw = initial_reward.raw() >> halvings;
    return Decimal::from_raw(raw);
}

Block build_testnet_genesis_block() {
    Block g;
    g.header.version = "01";
    g.header.method = "0";
    g.header.index = 0;
    g.header.prev_block_hash = std::string(64, '0');
    g.header.merkle_root = "50127f49b1d1946f2f8cb6fa48ce751359fc6975945d6491438e50a78f65a81c";
    g.header.timestamp = TESTNET_GENESIS_TIMESTAMP;
    g.header.miner = TESTNET_GENESIS_BURN_ADDR;
    g.header.coinbase_amount = Decimal::parse("100.00000000");
    g.header.difficulty_prefix = "00";
    g.header.nonce = TESTNET_GENESIS_NONCE;
    g.header.p2p_tx_count = 0;
    g.header.p2p_tx_list_hash = "0e31a2cc556b7e0ff1a850d01f968bcb03677c86c62b13e6e45c808fd19b2bfa";
    g.header.block_hash = TESTNET_GENESIS_HASH;
    return g;
}

const std::vector<ProtocolUpgrade>& network_upgrades(const std::string& version_tag) {
    static const std::vector<ProtocolUpgrade> kTestnetUpgrades = {
        {1, 0, "QKH-TLV-3S Genesis"},
        {2, 1800, "QPQR1-TLV & Ed25519-QP"},
        {3, 7500, "P2P Mesh Peer Discovery & Sync Hardening"},
        {4, 9500, "QP-PQ-SHA3 Quantum Resistance"},
        {5, 10000, "QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement"}
    };
    static const std::vector<ProtocolUpgrade> kMainnetUpgrades = {
        {1, 0, "QKH-TLV-3S Genesis"},
        {2, 0, "QPQR1-TLV & Ed25519-QP"},
        {3, 0, "P2P Mesh Peer Discovery & Sync Hardening"},
        {4, 0, "QP-PQ-SHA3 Quantum Resistance"},
        {5, 0, "QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement"}
    };
    static const std::vector<ProtocolUpgrade> kDefaultUpgrades = {
        {1, 0, "QKH-TLV-3S Genesis"}
    };
    if (version_tag == "00") {
        return kMainnetUpgrades;
    }
    if (version_tag == "01") {
        return kTestnetUpgrades;
    }
    return kDefaultUpgrades;
}

ProtocolUpgrade active_protocol_at(const std::string& version_tag, uint64_t height) {
    const auto& upgrades = network_upgrades(version_tag);
    ProtocolUpgrade active = upgrades.front();
    for (const auto& u : upgrades) {
        if (height >= u.activation_height && u.version >= active.version) {
            active = u;
        }
    }
    return active;
}

bool is_protocol_active(const std::string& version_tag, uint64_t height, uint32_t version) {
    for (const auto& u : network_upgrades(version_tag)) {
        if (u.version == version) {
            return height >= u.activation_height;
        }
    }
    return false;
}

}
