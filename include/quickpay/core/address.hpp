#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace quickpay {

extern const char* const BASE58_ALPHABET;

std::string base58_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> base58_decode(const std::string& encoded);

bool is_valid_qkh_address(const std::string& addr);

std::string derive_qkh_address(const std::vector<uint8_t>& pubkey_bytes);

}
