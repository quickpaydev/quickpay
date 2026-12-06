#include "quickpay/chain/transaction.hpp"
#include "quickpay/core/address.hpp"

#include <cstdio>
#include <map>
#include <stdexcept>

namespace quickpay {

JsonObject P2PTxQKH::to_signing_json_object() const {
    JsonObject obj;
    obj["amount"] = JsonValue(amount.to_string());
    obj["fee"] = JsonValue(fee.to_string());
    obj["from"] = JsonValue(from);
    obj["nonce"] = JsonValue(nonce);
    obj["pubkey"] = JsonValue(pubkey);
    obj["script"] = JsonValue(script);
    obj["to"] = JsonValue(to);
    return obj;
}

std::string P2PTxQKH::signing_payload_json() const {
    return JsonValue(to_signing_json_object()).dump_canonical();
}

std::vector<uint8_t> P2PTxQKH::signing_payload_bytes() const {
    std::string s = signing_payload_json();
    return std::vector<uint8_t>(s.begin(), s.end());
}

JsonObject P2PTxQKH::to_json_object() const {
    JsonObject obj = to_signing_json_object();
    obj["sig"] = JsonValue(sig);
    return obj;
}

JsonObject P2PTxQKH::to_rpc_json_object() const {
    if (is_qr_mutual()) {
        JsonObject obj;
        obj["payload"] = JsonValue(to_qr_payload());
        obj["sig"] = JsonValue(sig);
        return obj;
    }
    return to_json_object();
}

std::string P2PTxQKH::canonical_json() const {
    return JsonValue(to_json_object()).dump_canonical();
}

std::string P2PTxQKH::tx_id() const {
    return hash256_hex(canonical_json());
}

std::string P2PTxQKH::to_qr_payload() const {
    const bool use_pq_qr = is_pq_pubkey_hex(pubkey) || sig.size() > 999 || pubkey.size() > 999 ||
                           from.size() > 999 || to.size() > 999 || script.size() > 999;
    const size_t len_digits = use_pq_qr ? 5 : 3;
    const size_t max_val = use_pq_qr ? 99999 : 999;
    auto tlv_field = [len_digits, max_val](const std::string& tag, const std::string& val) -> std::string {
        if (val.size() > max_val) {
            throw std::invalid_argument("TLV QR field exceeds max bytes for tag " + tag);
        }
        char len_buf[8];
        if (len_digits == 5) {
            std::snprintf(len_buf, sizeof(len_buf), "%05zu", val.size());
        } else {
            std::snprintf(len_buf, sizeof(len_buf), "%03zu", val.size());
        }
        return tag + std::string(len_buf) + val;
    };

    std::string body;
    body += tlv_field("00", "01");
    body += tlv_field("01", amount.to_string());
    body += tlv_field("02", fee.to_string());
    body += tlv_field("03", from);
    body += tlv_field("04", std::to_string(nonce));
    body += tlv_field("05", pubkey);
    body += tlv_field("06", script);
    body += tlv_field("07", sig);
    body += tlv_field("08", to);

    std::string crc_input = body + (use_pq_qr ? "6300004" : "63004");
    std::string crc = hash256_hex(crc_input).substr(0, 4);
    body += tlv_field("63", crc);
    return std::string(use_pq_qr ? "QPQR-R:" : "QPQR1:") + body;
}

P2PTxQKH P2PTxQKH::from_qr_payload(const std::string& qr_payload) {
    const std::string prefix_v1 = "QPQR1:";
    const std::string prefix_pq = "QPQR-R:";
    bool is_pq_qr = false;
    std::string body;
    if (qr_payload.size() > prefix_pq.size() && qr_payload.compare(0, prefix_pq.size(), prefix_pq) == 0) {
        is_pq_qr = true;
        body = qr_payload.substr(prefix_pq.size());
    } else if (qr_payload.size() > prefix_v1.size() && qr_payload.compare(0, prefix_v1.size(), prefix_v1) == 0) {
        body = qr_payload.substr(prefix_v1.size());
    } else {
        throw std::invalid_argument("Invalid QuickPay QR payload prefix (expected QPQR1: or QPQR-R:)");
    }
    const size_t len_digits = is_pq_qr ? 5 : 3;
    const size_t hdr_len = 2 + len_digits;
    if (body.empty() || body[0] == '{') {
        throw std::invalid_argument("Legacy JSON QPQR1 is deprecated; TLV format required");
    }

    std::map<std::string, std::string> fields;
    size_t pos = 0;
    size_t crc_tag_pos = std::string::npos;
    while (pos < body.size()) {
        if (pos + hdr_len > body.size()) {
            throw std::invalid_argument("Truncated TLV record in QPQR payload");
        }
        std::string tag = body.substr(pos, 2);
        std::string len_str = body.substr(pos + 2, len_digits);
        for (char c : len_str) {
            if (c < '0' || c > '9') {
                throw std::invalid_argument("Invalid TLV length in QPQR payload");
            }
        }
        size_t len = static_cast<size_t>(std::stoul(len_str));
        if (pos + hdr_len + len > body.size()) {
            throw std::invalid_argument("TLV value exceeds QPQR payload bounds");
        }
        if (fields.count(tag)) {
            throw std::invalid_argument("Duplicate TLV tag in QPQR payload: " + tag);
        }
        if (tag == "63") {
            crc_tag_pos = pos;
        }
        fields[tag] = body.substr(pos + hdr_len, len);
        pos += hdr_len + len;
    }

    for (const char* req_tag : {"00", "01", "02", "03", "04", "05", "06", "07", "08", "63"}) {
        if (!fields.count(req_tag)) {
            throw std::invalid_argument(std::string("Missing mandatory TLV tag in QPQR: ") + req_tag);
        }
    }
    if (fields.at("00") != "01") {
        throw std::invalid_argument("Unsupported QPQR TLV version");
    }
    if (crc_tag_pos == std::string::npos || crc_tag_pos + hdr_len + 4 != body.size()) {
        throw std::invalid_argument("Tag 63 checksum must be the final 4-byte TLV field");
    }
    std::string expected_crc = hash256_hex(body.substr(0, crc_tag_pos) + (is_pq_qr ? "6300004" : "63004")).substr(0, 4);
    if (fields.at("63") != expected_crc) {
        throw std::invalid_argument("QPQR TLV checksum (Tag 63) mismatch");
    }

    const std::string& amt_str = fields.at("01");
    const std::string& fee_str = fields.at("02");
    if (!Decimal::is_strict_fixed8(amt_str) || !Decimal::is_strict_fixed8(fee_str)) {
        throw std::invalid_argument("Transaction amount and fee must be strict 8-decimal strings");
    }
    const std::string& nonce_str = fields.at("04");
    if (nonce_str.empty()) {
        throw std::invalid_argument("Empty nonce in QPQR1 TLV");
    }
    for (char c : nonce_str) {
        if (c < '0' || c > '9') {
            throw std::invalid_argument("Invalid nonce in QPQR1 TLV");
        }
    }

    P2PTxQKH tx;
    tx.amount = Decimal::parse(amt_str);
    tx.fee = Decimal::parse(fee_str);
    tx.from = fields.at("03");
    tx.nonce = std::stoull(nonce_str);
    tx.pubkey = fields.at("05");
    tx.script = fields.at("06");
    tx.sig = fields.at("07");
    tx.to = fields.at("08");
    return tx;
}

void P2PTxQKH::sign(const std::vector<uint8_t>& private_key, const ISignatureScheme& scheme) {
    if (is_pq_pubkey_hex(pubkey)) {
        sig = quantum_signature_scheme().sign_with_leaf(
            private_key, signing_payload_bytes(), static_cast<uint32_t>(nonce));
        return;
    }
    sig = scheme.sign(private_key, signing_payload_bytes());
}

void P2PTxQKH::counter_sign_recipient(const std::vector<uint8_t>& recipient_privkey,
                                      const std::string& recipient_pubkey_hex,
                                      const ISignatureScheme& scheme) {
    if (!is_qr_mutual()) {
        throw std::invalid_argument("Transaction is not a 2-party QR mutual payment");
    }
    const bool payer_ok = is_pq_pubkey_hex(pubkey)
        ? quantum_signature_scheme().verify(pubkey, signing_payload_bytes(), sig)
        : scheme.verify(pubkey, signing_payload_bytes(), sig);
    if (!payer_ok) {
        throw std::invalid_argument("Payer signature in QR is invalid");
    }
    try {
        if (derive_qkh_address(hex_to_bytes(recipient_pubkey_hex)) != to) {
            throw std::invalid_argument("Recipient pubkey does not match transaction 'to' address");
        }
    } catch (const std::invalid_argument&) {
        throw;
    } catch (...) {
        throw std::invalid_argument("Invalid recipient pubkey hex");
    }
    std::string a_tx_id = tx_id();
    std::vector<uint8_t> msg(a_tx_id.begin(), a_tx_id.end());
    std::string b_sig = is_pq_pubkey_hex(recipient_pubkey_hex)
        ? quantum_signature_scheme().sign(recipient_privkey, msg)
        : scheme.sign(recipient_privkey, msg);
    sig = sig + recipient_pubkey_hex + b_sig;
}

bool P2PTxQKH::verify_signature(const ISignatureScheme& scheme) const {
    const bool payer_pq = is_pq_pubkey_hex(pubkey);
    if (!is_qr_mutual()) {
        if (payer_pq) {
            return quantum_signature_scheme().verify(pubkey, signing_payload_bytes(), sig);
        }
        return scheme.verify(pubkey, signing_payload_bytes(), sig);
    }
    size_t a_sig_len = payer_pq
        ? QuantumHashSignatureScheme::SIG_HEX_LEN
        : ((scheme.name() == "QP-Ed25519-SHA3") ? 128 : 64);
    if (sig.size() <= a_sig_len + 66) {
        return false;
    }
    std::string a_sig = sig.substr(0, a_sig_len);
    const bool payer_ok = payer_pq
        ? quantum_signature_scheme().verify(pubkey, signing_payload_bytes(), a_sig)
        : scheme.verify(pubkey, signing_payload_bytes(), a_sig);
    if (!payer_ok) {
        return false;
    }

    std::string rest = sig.substr(a_sig_len);
    size_t b_pub_len = 0;
    for (size_t cand : {size_t{66}, size_t{64}, size_t{130}}) {
        if (rest.size() > cand) {
            std::string cand_pub = rest.substr(0, cand);
            std::string cand_sig = rest.substr(cand);
            bool expect_pq = is_pq_pubkey_hex(cand_pub);
            size_t expect_sig_len = expect_pq
                ? QuantumHashSignatureScheme::SIG_HEX_LEN
                : ((scheme.name() == "QP-Ed25519-SHA3") ? 128 : 64);
            if (cand_sig.size() == expect_sig_len) {
                b_pub_len = cand;
                break;
            }
        }
    }
    if (b_pub_len == 0) {
        return false;
    }

    std::string b_pub = rest.substr(0, b_pub_len);
    std::string b_sig = rest.substr(b_pub_len);
    try {
        if (derive_qkh_address(hex_to_bytes(b_pub)) != to) {
            return false;
        }
    } catch (...) {
        return false;
    }

    P2PTxQKH tx_a = *this;
    tx_a.sig = a_sig;
    std::string a_tx_id = tx_a.tx_id();
    std::vector<uint8_t> msg(a_tx_id.begin(), a_tx_id.end());
    if (is_pq_pubkey_hex(b_pub)) {
        return quantum_signature_scheme().verify(b_pub, msg, b_sig);
    }
    return scheme.verify(b_pub, msg, b_sig);
}

bool P2PTxQKH::is_full_pq_signed() const {
    if (!is_pq_pubkey_hex(pubkey)) {
        return false;
    }
    if (!is_qr_mutual()) {
        return true;
    }
    constexpr size_t a_sig_len = QuantumHashSignatureScheme::SIG_HEX_LEN;
    if (sig.size() != a_sig_len + 66 + QuantumHashSignatureScheme::SIG_HEX_LEN) {
        return false;
    }
    return is_pq_pubkey_hex(sig.substr(a_sig_len, 66));
}

size_t P2PTxQKH::weight() const {
    return canonical_json().size() + (sig.empty() ? 0 : 16);
}

P2PTxQKH P2PTxQKH::from_json(const JsonValue& val) {
    if (!val.is_object()) {
        throw std::invalid_argument("P2PTxQKH must be a JSON object");
    }
    const auto& obj = val.as_object();
    if (obj.size() == 2 && obj.count("payload") && obj.count("sig")) {
        const auto& p_val = obj.at("payload");
        const auto& s_val = obj.at("sig");
        if (!p_val.is_string() || !s_val.is_string()) {
            throw std::invalid_argument("Compact QPQR1 JSON fields 'payload' and 'sig' must be strings");
        }
        P2PTxQKH tx = P2PTxQKH::from_qr_payload(p_val.as_string());
        if (!tx.is_qr_mutual()) {
            throw std::invalid_argument("Compact QPQR1 JSON payload requires script 515201");
        }
        if (tx.sig != s_val.as_string()) {
            throw std::invalid_argument("Signature mismatch between QPQR1 payload and sig field");
        }
        return tx;
    }
    if (obj.size() != 8) {
        throw std::invalid_argument("P2PTxQKH must have 8 fields or compact QPQR1 {payload, sig}");
    }

    auto require_str = [&](const char* key) -> const std::string& {
        auto it = obj.find(key);
        if (it == obj.end() || !it->second.is_string()) {
            throw std::invalid_argument(std::string("Missing or non-string field: ") + key);
        }
        return it->second.as_string();
    };

    auto it_nonce = obj.find("nonce");
    if (it_nonce == obj.end() || !it_nonce->second.is_int() || it_nonce->second.as_int() < 0) {
        throw std::invalid_argument("Missing or invalid non-negative integer field: nonce");
    }

    const std::string& amount_str = require_str("amount");
    const std::string& fee_str = require_str("fee");
    if (!Decimal::is_strict_fixed8(amount_str) || !Decimal::is_strict_fixed8(fee_str)) {
        throw std::invalid_argument("Transaction amount and fee must be strict 8-decimal strings");
    }

    P2PTxQKH tx;
    tx.from = require_str("from");
    tx.to = require_str("to");
    tx.amount = Decimal::parse(amount_str);
    tx.fee = Decimal::parse(fee_str);
    tx.nonce = static_cast<uint64_t>(it_nonce->second.as_int());
    tx.script = require_str("script");
    tx.pubkey = require_str("pubkey");
    tx.sig = require_str("sig");
    return tx;
}

std::string serialize_p2p_txs_canonical(const std::vector<P2PTxQKH>& txs) {
    JsonArray arr;
    arr.reserve(txs.size());
    for (const auto& tx : txs) {
        arr.emplace_back(tx.to_json_object());
    }
    return JsonValue(std::move(arr)).dump_canonical();
}

std::vector<P2PTxQKH> parse_p2p_txs_json(const std::string& segment2_json) {
    JsonValue root = JsonValue::parse(segment2_json);
    if (!root.is_array()) {
        throw std::invalid_argument("Segment 2 must be a JSON array");
    }
    std::vector<P2PTxQKH> txs;
    const auto& arr = root.as_array();
    txs.reserve(arr.size());
    for (const auto& elem : arr) {
        txs.push_back(P2PTxQKH::from_json(elem));
    }
    return txs;
}

std::string coinbase_canonical_json(uint64_t height,
                                    const std::string& miner,
                                    const Decimal& coinbase_amount,
                                    const Decimal& total_fees) {
    JsonObject obj;
    obj["coinbase_amount"] = JsonValue(coinbase_amount.to_string());
    obj["height"] = JsonValue(height);
    obj["miner"] = JsonValue(miner);
    obj["total_fees"] = JsonValue(total_fees.to_string());
    return JsonValue(std::move(obj)).dump_canonical();
}

}
