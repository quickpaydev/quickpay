#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace quickpay {

using Digest32 = std::array<uint8_t, 32>;
using Digest64 = std::array<uint8_t, 64>;

Digest32 sha3_256(const uint8_t* data, size_t len);
Digest32 sha3_256(const std::vector<uint8_t>& data);
Digest32 sha3_256(const std::string& utf8);

Digest64 sha3_512(const uint8_t* data, size_t len);
Digest64 sha3_512(const std::vector<uint8_t>& data);

Digest32 hash256(const uint8_t* data, size_t len);
Digest32 hash256(const std::vector<uint8_t>& data);
Digest32 hash256(const std::string& utf8);

std::string hash256_hex(const uint8_t* data, size_t len);
std::string hash256_hex(const std::vector<uint8_t>& data);
std::string hash256_hex(const std::string& utf8);

std::string bytes_to_hex(const uint8_t* data, size_t len);
std::string bytes_to_hex(const std::vector<uint8_t>& data);
std::string bytes_to_hex(const Digest32& digest);

std::vector<uint8_t> hex_to_bytes(const std::string& hex);

bool is_valid_hex64_lower(const std::string& s);

bool is_valid_hex(const std::string& s);

class ISignatureScheme {
public:
    virtual ~ISignatureScheme() = default;

    virtual std::string name() const = 0;

    virtual std::string sign(const std::vector<uint8_t>& private_key,
                             const std::vector<uint8_t>& message) const = 0;

    virtual bool verify(const std::string& pubkey_hex,
                        const std::vector<uint8_t>& message,
                        const std::string& sig_hex) const = 0;
};

class PrototypeHashSignatureScheme final : public ISignatureScheme {
public:
    std::string name() const override { return "QP-ProtoHash-v1.1"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

class Secp256k1SignatureHook final : public ISignatureScheme {
public:
    std::string name() const override { return "secp256k1-ECDSA-Hook"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

class Ed25519SignatureScheme final : public ISignatureScheme {
public:
    std::string name() const override { return "QP-Ed25519-SHA3"; }

    std::string sign(const std::vector<uint8_t>& private_key,
                     const std::vector<uint8_t>& message) const override;

    bool verify(const std::string& pubkey_hex,
                const std::vector<uint8_t>& message,
                const std::string& sig_hex) const override;
};

std::vector<uint8_t> derive_ed25519_public_key(const std::vector<uint8_t>& private_key);

const ISignatureScheme& default_signature_scheme();

}
