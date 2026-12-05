#include "quickpay/core/address.hpp"
#include "quickpay/crypto/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace quickpay {

const char* const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

namespace {

int base58_index(char c) {
    const char* p = std::strchr(BASE58_ALPHABET, c);
    if (!p) return -1;
    return static_cast<int>(p - BASE58_ALPHABET);
}

}

std::string base58_encode(const std::vector<uint8_t>& data) {
    size_t leading_zeros = 0;
    while (leading_zeros < data.size() && data[leading_zeros] == 0) {
        ++leading_zeros;
    }

    size_t size = (data.size() - leading_zeros) * 138 / 100 + 1;
    std::vector<uint8_t> b58(size, 0);

    for (size_t i = leading_zeros; i < data.size(); ++i) {
        int carry = data[i];
        for (size_t j = b58.size(); j > 0; --j) {
            carry += 256 * b58[j - 1];
            b58[j - 1] = static_cast<uint8_t>(carry % 58);
            carry /= 58;
        }
    }

    auto it = std::find_if(b58.begin(), b58.end(), [](uint8_t v) { return v != 0; });
    std::string out(leading_zeros, '1');
    for (; it != b58.end(); ++it) {
        out.push_back(BASE58_ALPHABET[*it]);
    }
    return out;
}

std::vector<uint8_t> base58_decode(const std::string& encoded) {
    if (encoded.empty()) {
        throw std::invalid_argument("Empty Base58 string");
    }
    size_t leading_ones = 0;
    while (leading_ones < encoded.size() && encoded[leading_ones] == '1') {
        ++leading_ones;
    }

    size_t size = (encoded.size() - leading_ones) * 733 / 1000 + 1;
    std::vector<uint8_t> b256(size, 0);

    for (size_t i = leading_ones; i < encoded.size(); ++i) {
        int val = base58_index(encoded[i]);
        if (val < 0) {
            throw std::invalid_argument("Invalid Base58 character");
        }
        int carry = val;
        for (size_t j = b256.size(); j > 0; --j) {
            carry += 58 * b256[j - 1];
            b256[j - 1] = static_cast<uint8_t>(carry % 256);
            carry /= 256;
        }
    }

    auto it = std::find_if(b256.begin(), b256.end(), [](uint8_t v) { return v != 0; });
    std::vector<uint8_t> out(leading_ones, 0);
    out.insert(out.end(), it, b256.end());
    return out;
}

bool is_valid_qkh_address(const std::string& addr) {
    if (addr.size() < 26 || addr.size() > 64) {
        return false;
    }
    if (addr[0] != 'Q' || addr[1] != 'h') {
        return false;
    }
    for (char c : addr) {
        if (base58_index(c) < 0) {
            return false;
        }
    }
    return true;
}

std::string derive_qkh_address(const std::vector<uint8_t>& pubkey_bytes) {
    if (pubkey_bytes.empty()) {
        throw std::invalid_argument("Public key bytes cannot be empty");
    }
    Digest32 h = hash256(pubkey_bytes);

    std::vector<uint8_t> payload(h.begin(), h.begin() + 20);
    Digest32 csum = hash256(payload);
    payload.insert(payload.end(), csum.begin(), csum.begin() + 4);
    return "Qh" + base58_encode(payload);
}

}
