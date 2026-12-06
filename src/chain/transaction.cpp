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

namespace {

const char* kBase45Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

int base45_index(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return 10 + (c - 'A');
    switch (c) {
        case ' ': return 36;
        case '$': return 37;
        case '%': return 38;
        case '*': return 39;
        case '+': return 40;
        case '-': return 41;
        case '.': return 42;
        case '/': return 43;
        case ':': return 44;
        default: return -1;
    }
}

std::string base45_encode(const std::vector<uint8_t>& data) {
    std::string out;
    out.reserve((data.size() / 2) * 3 + 2);
    for (size_t i = 0; i < data.size(); i += 2) {
        if (i + 1 < data.size()) {
            uint32_t v = (static_cast<uint32_t>(data[i]) << 8) | static_cast<uint32_t>(data[i + 1]);
            uint32_t c = v % 45;
            v /= 45;
            uint32_t d = v % 45;
            uint32_t e = v / 45;
            out.push_back(kBase45Alphabet[c]);
            out.push_back(kBase45Alphabet[d]);
            out.push_back(kBase45Alphabet[e]);
        } else {
            uint32_t v = static_cast<uint32_t>(data[i]);
            uint32_t c = v % 45;
            uint32_t d = v / 45;
            out.push_back(kBase45Alphabet[c]);
            out.push_back(kBase45Alphabet[d]);
        }
    }
    return out;
}

std::vector<uint8_t> base45_decode(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve((s.size() / 3) * 2 + 1);
    size_t i = 0;
    while (i < s.size()) {
        size_t rem = s.size() - i;
        if (rem >= 3) {
            int c = base45_index(s[i]);
            int d = base45_index(s[i + 1]);
            int e = base45_index(s[i + 2]);
            if (c < 0 || d < 0 || e < 0) throw std::invalid_argument("Invalid Base45 character");
            uint32_t v = static_cast<uint32_t>(c) + 45U * static_cast<uint32_t>(d) + 2025U * static_cast<uint32_t>(e);
            if (v > 65535U) throw std::invalid_argument("Base45 value overflow");
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
            out.push_back(static_cast<uint8_t>(v & 0xFF));
            i += 3;
        } else if (rem == 2) {
            int c = base45_index(s[i]);
            int d = base45_index(s[i + 1]);
            if (c < 0 || d < 0) throw std::invalid_argument("Invalid Base45 character");
            uint32_t v = static_cast<uint32_t>(c) + 45U * static_cast<uint32_t>(d);
            if (v > 255U) throw std::invalid_argument("Base45 byte overflow");
            out.push_back(static_cast<uint8_t>(v));
            i += 2;
        } else {
            throw std::invalid_argument("Invalid Base45 length");
        }
    }
    return out;
}

} // namespace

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

std::string P2PTxQKH::to_qr_barcode_string() const {
    const bool use_pq_qr = is_pq_pubkey_hex(pubkey) || sig.size() > 999 || pubkey.size() > 999 ||
                           from.size() > 999 || to.size() > 999 || script.size() > 999;
    if (!use_pq_qr) {
        return to_qr_payload();
    }
    std::vector<uint8_t> buf;
    auto push_str = [&](const std::string& s) {
        if (s.size() > 255) throw std::invalid_argument("Field exceeds compact QR limit");
        buf.push_back(static_cast<uint8_t>(s.size()));
        buf.insert(buf.end(), s.begin(), s.end());
    };
    auto push_bytes1 = [&](const std::vector<uint8_t>& b) {
        if (b.size() > 255) throw std::invalid_argument("Bytes field exceeds compact QR limit");
        buf.push_back(static_cast<uint8_t>(b.size()));
        buf.insert(buf.end(), b.begin(), b.end());
    };
    buf.push_back(0x01);
    push_str(from);
    push_str(to);
    push_str(amount.to_string());
    push_str(fee.to_string());
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<uint8_t>((nonce >> (8 * i)) & 0xFF));
    }
    push_bytes1(hex_to_bytes(script));
    push_bytes1(hex_to_bytes(pubkey));
    std::vector<uint8_t> sig_bytes = hex_to_bytes(sig);
    if (sig_bytes.size() > 65535) throw std::invalid_argument("Signature exceeds compact QR limit");
    buf.push_back(static_cast<uint8_t>(sig_bytes.size() & 0xFF));
    buf.push_back(static_cast<uint8_t>((sig_bytes.size() >> 8) & 0xFF));
    buf.insert(buf.end(), sig_bytes.begin(), sig_bytes.end());
    Digest32 h = hash256(buf);
    buf.insert(buf.end(), h.begin(), h.begin() + 4);
    return std::string("QPQR-R:B") + base45_encode(buf);
}

P2PTxQKH P2PTxQKH::from_qr_payload(const std::string& qr_payload) {
    const std::string prefix_pq_bin = "QPQR-R:B";
    if (qr_payload.size() > prefix_pq_bin.size() &&
        qr_payload.compare(0, prefix_pq_bin.size(), prefix_pq_bin) == 0) {
        std::vector<uint8_t> raw = base45_decode(qr_payload.substr(prefix_pq_bin.size()));
        if (raw.size() < 16 || raw[0] != 0x01) {
            throw std::invalid_argument("Invalid compact QPQR-R binary payload");
        }
        Digest32 expected = hash256(raw.data(), raw.size() - 4);
        for (size_t i = 0; i < 4; ++i) {
            if (raw[raw.size() - 4 + i] != expected[i]) {
                throw std::invalid_argument("Compact QPQR-R checksum mismatch");
            }
        }
        size_t pos = 1;
        size_t end = raw.size() - 4;
        auto read_str = [&]() -> std::string {
            if (pos >= end) throw std::invalid_argument("Truncated compact QPQR-R");
            size_t n = raw[pos++];
            if (pos + n > end) throw std::invalid_argument("Truncated compact QPQR-R field");
            std::string s(reinterpret_cast<const char*>(raw.data() + pos), n);
            pos += n;
            return s;
        };
        auto read_bytes1 = [&]() -> std::vector<uint8_t> {
            if (pos >= end) throw std::invalid_argument("Truncated compact QPQR-R");
            size_t n = raw[pos++];
            if (pos + n > end) throw std::invalid_argument("Truncated compact QPQR-R bytes");
            std::vector<uint8_t> b(raw.begin() + static_cast<ptrdiff_t>(pos),
                                   raw.begin() + static_cast<ptrdiff_t>(pos + n));
            pos += n;
            return b;
        };
        P2PTxQKH tx;
        tx.from = read_str();
        tx.to = read_str();
        std::string amt_s = read_str();
        std::string fee_s = read_str();
        if (!Decimal::is_strict_fixed8(amt_s) || !Decimal::is_strict_fixed8(fee_s)) {
            throw std::invalid_argument("Transaction amount and fee must be strict 8-decimal strings");
        }
        tx.amount = Decimal::parse(amt_s);
        tx.fee = Decimal::parse(fee_s);
        if (pos + 8 > end) throw std::invalid_argument("Truncated compact QPQR-R nonce");
        tx.nonce = 0;
        for (int i = 0; i < 8; ++i) {
            tx.nonce |= (static_cast<uint64_t>(raw[pos++]) << (8 * i));
        }
        tx.script = bytes_to_hex(read_bytes1());
        tx.pubkey = bytes_to_hex(read_bytes1());
        if (pos + 2 > end) throw std::invalid_argument("Truncated compact QPQR-R sig length");
        size_t sig_len = static_cast<size_t>(raw[pos]) | (static_cast<size_t>(raw[pos + 1]) << 8);
        pos += 2;
        if (pos + sig_len != end) throw std::invalid_argument("Compact QPQR-R sig length mismatch");
        std::vector<uint8_t> sig_b(raw.begin() + static_cast<ptrdiff_t>(pos),
                                   raw.begin() + static_cast<ptrdiff_t>(pos + sig_len));
        tx.sig = bytes_to_hex(sig_b);
        return tx;
    }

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
