#pragma once

#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

struct P2PTxQKH {
    static constexpr const char* QR_MUTUAL_SCRIPT = "515201";

    std::string from;
    std::string to;
    Decimal amount;
    Decimal fee;
    uint64_t nonce = 0;
    std::string script;
    std::string pubkey;
    std::string sig;

    bool is_qr_mutual() const { return script == QR_MUTUAL_SCRIPT; }

    JsonObject to_signing_json_object() const;
    std::string signing_payload_json() const;
    std::vector<uint8_t> signing_payload_bytes() const;

    JsonObject to_json_object() const;
    JsonObject to_rpc_json_object() const;
    std::string canonical_json() const;
    std::string tx_id() const;

    std::string to_qr_payload() const;
    std::string to_qr_barcode_string() const;
    static P2PTxQKH from_qr_payload(const std::string& qr_payload);

    void sign(const std::vector<uint8_t>& private_key,
              const ISignatureScheme& scheme = default_signature_scheme());

    void counter_sign_recipient(const std::vector<uint8_t>& recipient_privkey,
                                const std::string& recipient_pubkey_hex,
                                const ISignatureScheme& scheme = default_signature_scheme());

    bool verify_signature(const ISignatureScheme& scheme = default_signature_scheme()) const;

    bool is_full_pq_signed() const;

    size_t weight() const;

    static P2PTxQKH from_json(const JsonValue& val);
};

std::string serialize_p2p_txs_canonical(const std::vector<P2PTxQKH>& txs);
std::vector<P2PTxQKH> parse_p2p_txs_json(const std::string& segment2_json);

std::string coinbase_canonical_json(uint64_t height,
                                    const std::string& miner,
                                    const Decimal& coinbase_amount,
                                    const Decimal& total_fees);

}
