#include <cuda_runtime.h>
#include <stdint.h>

namespace {

__device__ __forceinline__ uint64_t d_rotl64(uint64_t x, uint32_t n) {
    return (n == 0) ? x : ((x << n) | (x >> (64 - n)));
}

__device__ void d_keccak_f1600(uint64_t state[25]) {
    const uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    const uint32_t RHO[25] = {
        0,  1, 62, 28, 27,
        36, 44,  6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21,  8,
        18,  2, 61, 56, 14,
    };
    const uint32_t PI[25] = {
        0, 10, 20,  5, 15,
        16,  1, 11, 21,  6,
        7, 17,  2, 12, 22,
        23,  8, 18,  3, 13,
        14, 24,  9, 19,  4,
    };
    for (int round = 0; round < 24; ++round) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        uint64_t d[5];
        for (int x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ d_rotl64(c[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; ++i) {
            state[i] ^= d[i % 5];
        }
        uint64_t b[25];
        for (int i = 0; i < 25; ++i) {
            b[PI[i]] = d_rotl64(state[i], RHO[i]);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                int idx = y * 5 + x;
                state[idx] = b[idx] ^ ((~b[y * 5 + (x + 1) % 5]) & b[y * 5 + (x + 2) % 5]);
            }
        }
        state[0] ^= RC[round];
    }
}

__device__ __forceinline__ uint64_t d_load_le64(const uint8_t* p) {
    return static_cast<uint64_t>(p[0]) |
           (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) |
           (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) |
           (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) |
           (static_cast<uint64_t>(p[7]) << 56);
}

__device__ __forceinline__ void d_store_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFU);
    }
}

__device__ void d_sha3_256(const uint8_t* data, uint32_t len, uint8_t out[32]) {
    constexpr uint32_t rate_bytes = 136;
    uint64_t state[25];
    for (int i = 0; i < 25; ++i) state[i] = 0;

    uint32_t offset = 0;
    while (offset + rate_bytes <= len) {
        for (uint32_t i = 0; i < rate_bytes / 8; ++i) {
            state[i] ^= d_load_le64(data + offset + i * 8);
        }
        d_keccak_f1600(state);
        offset += rate_bytes;
    }

    uint8_t block[rate_bytes];
    for (uint32_t i = 0; i < rate_bytes; ++i) block[i] = 0;
    uint32_t rem = len - offset;
    for (uint32_t i = 0; i < rem; ++i) {
        block[i] = data[offset + i];
    }
    block[rem] ^= 0x06;
    block[rate_bytes - 1] ^= 0x80;

    for (uint32_t i = 0; i < rate_bytes / 8; ++i) {
        state[i] ^= d_load_le64(block + i * 8);
    }
    d_keccak_f1600(state);

    for (uint32_t i = 0; i < 4; ++i) {
        d_store_le64(out + i * 8, state[i]);
    }
}

__device__ uint32_t d_u64_to_ascii(uint64_t val, uint8_t* out) {
    if (val == 0) {
        out[0] = '0';
        return 1;
    }
    uint8_t tmp[24];
    uint32_t n = 0;
    while (val > 0) {
        tmp[n++] = static_cast<uint8_t>('0' + (val % 10));
        val /= 10;
    }
    for (uint32_t i = 0; i < n; ++i) {
        out[i] = tmp[n - 1 - i];
    }
    return n;
}

__global__ void qp_hash256_mine_kernel(const uint8_t* __restrict__ d_prefix,
                                         uint32_t prefix_len,
                                         const uint8_t* __restrict__ d_suffix,
                                         uint32_t suffix_len,
                                         const uint8_t* __restrict__ d_target_nibbles,
                                         uint32_t diff_len,
                                         uint64_t start_nonce,
                                         uint64_t batch_size,
                                         int* __restrict__ d_found_flag,
                                         uint64_t* __restrict__ d_found_nonce,
                                         uint8_t* __restrict__ d_found_hash) {
    uint64_t idx = static_cast<uint64_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (idx >= batch_size) return;
    if (*d_found_flag != 0) return;

    uint64_t nonce = start_nonce + idx;
    uint8_t msg[640];
    uint32_t pos = 0;

    for (uint32_t i = 0; i < prefix_len; ++i) msg[pos++] = d_prefix[i];
    pos += d_u64_to_ascii(nonce, msg + pos);
    for (uint32_t i = 0; i < suffix_len; ++i) msg[pos++] = d_suffix[i];

    uint8_t d1[32];
    uint8_t d2[32];
    d_sha3_256(msg, pos, d1);
    d_sha3_256(d1, 32, d2);

    for (uint32_t i = 0; i < diff_len; ++i) {
        uint8_t nib = (i & 1U) == 0 ? ((d2[i >> 1] >> 4) & 0x0FU) : (d2[i >> 1] & 0x0FU);
        if (nib < d_target_nibbles[i]) break;
        if (nib > d_target_nibbles[i]) return;
    }

    if (atomicCAS(d_found_flag, 0, 1) == 0) {
        *d_found_nonce = nonce;
        for (int i = 0; i < 32; ++i) d_found_hash[i] = d2[i];
    }
}

uint8_t hex_char_to_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    return 0xFF;
}

}

extern "C" __declspec(dllexport) int qp_cuda_device_info(char* name_out, int cap) {
    int count = 0;
    if (cudaGetDeviceCount(&count) != cudaSuccess || count <= 0) return -1;
    cudaDeviceProp prop{};
    if (cudaGetDeviceProperties(&prop, 0) != cudaSuccess) return -1;
    int i = 0;
    while (i < cap - 1 && prop.name[i]) {
        name_out[i] = prop.name[i];
        ++i;
    }
    name_out[i] = '\0';
    return prop.major * 10 + prop.minor;
}

extern "C" __declspec(dllexport) int qp_cuda_mine_batch(const char* prefix,
                                                        uint32_t prefix_len,
                                                        const char* suffix,
                                                        uint32_t suffix_len,
                                                        const char* diff_prefix,
                                                        uint32_t diff_len,
                                                        uint64_t start_nonce,
                                                        uint64_t batch_size,
                                                        uint64_t* out_nonce,
                                                        char* out_hash_hex64) {
    if (prefix_len + suffix_len + 24 > 640 || diff_len == 0 || diff_len > 64) {
        return -1;
    }

    uint8_t target_nibbles[64];
    for (uint32_t i = 0; i < diff_len; ++i) {
        uint8_t n = hex_char_to_nibble(diff_prefix[i]);
        if (n == 0xFF) return -1;
        target_nibbles[i] = n;
    }

    uint8_t* d_prefix = nullptr;
    uint8_t* d_suffix = nullptr;
    uint8_t* d_target = nullptr;
    int* d_found_flag = nullptr;
    uint64_t* d_found_nonce = nullptr;
    uint8_t* d_found_hash = nullptr;

    if (cudaMalloc(&d_prefix, prefix_len) != cudaSuccess) return -1;
    if (cudaMalloc(&d_suffix, suffix_len) != cudaSuccess) { cudaFree(d_prefix); return -1; }
    if (cudaMalloc(&d_target, diff_len) != cudaSuccess) { cudaFree(d_prefix); cudaFree(d_suffix); return -1; }
    if (cudaMalloc(&d_found_flag, sizeof(int)) != cudaSuccess) {
        cudaFree(d_prefix); cudaFree(d_suffix); cudaFree(d_target); return -1;
    }
    if (cudaMalloc(&d_found_nonce, sizeof(uint64_t)) != cudaSuccess) {
        cudaFree(d_prefix); cudaFree(d_suffix); cudaFree(d_target); cudaFree(d_found_flag); return -1;
    }
    if (cudaMalloc(&d_found_hash, 32) != cudaSuccess) {
        cudaFree(d_prefix); cudaFree(d_suffix); cudaFree(d_target); cudaFree(d_found_flag); cudaFree(d_found_nonce); return -1;
    }

    int zero = 0;
    cudaMemcpy(d_prefix, prefix, prefix_len, cudaMemcpyHostToDevice);
    cudaMemcpy(d_suffix, suffix, suffix_len, cudaMemcpyHostToDevice);
    cudaMemcpy(d_target, target_nibbles, diff_len, cudaMemcpyHostToDevice);
    cudaMemcpy(d_found_flag, &zero, sizeof(int), cudaMemcpyHostToDevice);

    constexpr uint32_t threads = 256;
    uint32_t blocks = static_cast<uint32_t>((batch_size + threads - 1) / threads);
    qp_hash256_mine_kernel<<<blocks, threads>>>(
        d_prefix, prefix_len,
        d_suffix, suffix_len,
        d_target, diff_len,
        start_nonce, batch_size,
        d_found_flag, d_found_nonce, d_found_hash);

    cudaError_t err = cudaDeviceSynchronize();
    int found = 0;
    uint64_t h_nonce = 0;
    uint8_t h_hash[32] = {0};

    if (err == cudaSuccess) {
        cudaMemcpy(&found, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost);
        if (found) {
            cudaMemcpy(&h_nonce, d_found_nonce, sizeof(uint64_t), cudaMemcpyDeviceToHost);
            cudaMemcpy(h_hash, d_found_hash, 32, cudaMemcpyDeviceToHost);
        }
    }

    cudaFree(d_prefix);
    cudaFree(d_suffix);
    cudaFree(d_target);
    cudaFree(d_found_flag);
    cudaFree(d_found_nonce);
    cudaFree(d_found_hash);

    if (err != cudaSuccess) return -1;
    if (!found) return 0;

    *out_nonce = h_nonce;
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hash_hex64[i * 2] = HEX[(h_hash[i] >> 4) & 0x0F];
        out_hash_hex64[i * 2 + 1] = HEX[h_hash[i] & 0x0F];
    }
    out_hash_hex64[64] = '\0';
    return 1;
}
