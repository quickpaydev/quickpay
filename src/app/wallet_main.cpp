#include "quickpay/chain/transaction.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/core/qr_code.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace quickpay;

struct WalletEntry {
    std::string label;
    std::string address;
    std::string pubkey_hex;
    std::string privkey_hex;
};

static std::vector<uint8_t> derive_proto_pubkey(const std::vector<uint8_t>& priv) {
    return derive_ed25519_public_key(priv);
}

static std::vector<uint8_t> generate_random_privkey() {
    std::random_device rd;
    std::vector<uint8_t> priv(32);
    for (size_t i = 0; i < 32; ++i) {
        priv[i] = static_cast<uint8_t>(rd() & 0xFF);
    }
    return priv;
}

static std::vector<WalletEntry> load_wallet(const std::string& path) {
    std::vector<WalletEntry> entries;
    if (!fs::exists(path)) return entries;
    std::ifstream ifs(path);
    if (!ifs) throw std::runtime_error("Cannot open wallet file: " + path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();
    if (content.empty()) return entries;
    JsonValue root = JsonValue::parse(content);
    for (const auto& item : root.as_object().at("keys").as_array()) {
        const auto& o = item.as_object();
        entries.push_back({
            o.at("label").as_string(),
            o.at("address").as_string(),
            o.at("pubkey").as_string(),
            o.at("privkey").as_string()
        });
    }
    return entries;
}

static void save_wallet(const std::string& path, const std::vector<WalletEntry>& entries) {
    JsonArray arr;
    for (const auto& e : entries) {
        JsonObject o;
        o["address"] = JsonValue(e.address);
        o["label"] = JsonValue(e.label);
        o["privkey"] = JsonValue(e.privkey_hex);
        o["pubkey"] = JsonValue(e.pubkey_hex);
        arr.emplace_back(std::move(o));
    }
    JsonObject root;
    root["keys"] = JsonValue(std::move(arr));
    root["version"] = JsonValue(1);
    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::trunc);
        if (!ofs) throw std::runtime_error("Cannot write wallet file: " + path);
        ofs << JsonValue(std::move(root)).dump_canonical() << "\n";
    }
    fs::rename(tmp, path);
}

static const WalletEntry* find_entry(const std::vector<WalletEntry>& entries, const std::string& query) {
    for (const auto& e : entries) {
        if (e.address == query || (!e.label.empty() && e.label == query)) return &e;
    }
    return nullptr;
}

static void print_usage() {
    std::cerr << "QuickPay Wallet CLI (quickpay_wallet)\n"
              << "Options:\n"
              << "  --network <net>       mainnet (18401), testnet (28401), regtest (38401)\n"
              << "  --wallet <path>       Wallet JSON file (default: quickpay_wallet.json)\n"
              << "  --rpc-host <host>     Node RPC host (default: 127.0.0.1)\n"
              << "  --rpc-port <port>     Node RPC port (auto-detects 28401/18401/38401 if omitted)\n"
              << "  --rpc-token <token>   Node RPC Bearer token\n\n"
              << "Commands:\n"
              << "  new-address [label]                        Generate new keypair & QKH address\n"
              << "  import-key <priv_hex> [label]              Import 32-byte private key\n"
              << "  list-addresses [--live]                    List wallet addresses (with optional live balances)\n"
              << "  export-key <address|label>                 Show public & private key hex\n"
              << "  verify-addr <qkh_address>                  Validate QKH address syntax\n"
              << "  gen-addr <pubkey_hex>                      Derive QKH address from pubkey hex\n"
              << "  balance [address|label]                    Query balance (or total wallet balance)\n"
              << "  send <from_addr|label> <to_qkh> <amt> [fee]\n"
              << "                                             Sign & broadcast P2PTxQKH via RPC\n"
              << "  sign-tx <from_addr|label> <to_qkh> <amt> <fee> <nonce>\n"
              << "                                             Sign P2PTxQKH offline (prints JSON)\n"
              << "  qr-create <from|label> <to> <amt> <fee> <out.bmp> [nonce]\n"
              << "                                             User A: create signed payment QR (.bmp + ASCII)\n"
              << "  qr-read <qr.bmp|QPQR1:...>                 Inspect & verify User A signature from QR\n"
              << "  qr-accept <to|label> <qr.bmp|QPQR1:...>    User B: counter-sign QR & broadcast to network\n";
}

int main(int argc, char* argv[]) {
    std::string wallet_path = "quickpay_wallet.json";
    std::string host = "127.0.0.1";
    uint16_t port = 28401;
    bool port_explicit = false;
    std::string token;
    std::vector<std::string> pos;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--network" && i + 1 < argc) {
            port = parse_network_name(argv[++i]).default_rpc_port;
            port_explicit = true;
        } else if (a == "--wallet" && i + 1 < argc) wallet_path = argv[++i];
        else if (a == "--rpc-host" && i + 1 < argc) host = argv[++i];
        else if (a == "--rpc-port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::stoi(argv[++i]));
            port_explicit = true;
        }
        else if (a == "--rpc-token" && i + 1 < argc) token = argv[++i];
        else if (a == "--help" || a == "-h") { print_usage(); return 0; }
        else pos.push_back(a);
    }

    if (pos.empty()) {
        print_usage();
        return 1;
    }

    const std::string& cmd = pos[0];
    auto call_rpc = [&](const std::string& method, const JsonObject& params) -> JsonValue {
        if (port_explicit) {
            return RpcClient::call(host, port, method, params, token);
        }
        const uint16_t candidates[] = {28401, 18401, 38401};
        for (uint16_t p : candidates) {
            try {
                JsonValue res = RpcClient::call(host, p, method, params, token);
                port = p;
                port_explicit = true;
                return res;
            } catch (const std::exception& e) {
                if (std::string(e.what()).find("TCP connect failed") == std::string::npos) {
                    throw;
                }
            }
        }
        throw std::runtime_error("TCP connect failed to " + host +
                                 " (tried ports 28401, 18401, 38401). Start quickpay_node or pass --network / --rpc-port");
    };

    try {
        if (cmd == "new-address") {
            std::string label = (pos.size() >= 2) ? pos[1] : "";
            auto entries = load_wallet(wallet_path);
            auto priv = generate_random_privkey();
            auto pub = derive_proto_pubkey(priv);
            std::string addr = derive_qkh_address(pub);
            entries.push_back({label, addr, bytes_to_hex(pub), bytes_to_hex(priv)});
            save_wallet(wallet_path, entries);
            std::cout << addr << "\n";
            return 0;
        }

        if (cmd == "import-key" && pos.size() >= 2) {
            std::vector<uint8_t> priv = hex_to_bytes(pos[1]);
            bool all_zero = std::all_of(priv.begin(), priv.end(), [](uint8_t b) { return b == 0; });
            if (priv.size() != 32 || all_zero) {
                std::cerr << "Private key must be 32 non-zero bytes (64 hex chars)\n";
                return 1;
            }
            std::string label = (pos.size() >= 3) ? pos[2] : "";
            auto pub = derive_proto_pubkey(priv);
            std::string addr = derive_qkh_address(pub);
            auto entries = load_wallet(wallet_path);
            if (find_entry(entries, addr) == nullptr) {
                entries.push_back({label, addr, bytes_to_hex(pub), bytes_to_hex(priv)});
                save_wallet(wallet_path, entries);
            }
            std::cout << addr << "\n";
            return 0;
        }

        if (cmd == "list-addresses") {
            bool live = (pos.size() >= 2 && pos[1] == "--live");
            auto entries = load_wallet(wallet_path);
            for (const auto& e : entries) {
                std::cout << e.address << "  label=" << (e.label.empty() ? "-" : e.label);
                if (live) {
                    JsonObject p;
                    p["address"] = JsonValue(e.address);
                    JsonValue r = call_rpc("getbalance", p);
                    const auto& res = r.as_object().at("result").as_object();
                    std::cout << "  balance=" << res.at("balance").as_string()
                              << "  nonce=" << res.at("nonce").as_int();
                }
                std::cout << "\n";
            }
            return 0;
        }

        if (cmd == "export-key" && pos.size() >= 2) {
            auto entries = load_wallet(wallet_path);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Address/label not found in wallet\n"; return 1; }
            std::cout << "address=" << e->address << "\n"
                      << "pubkey=" << e->pubkey_hex << "\n"
                      << "privkey=" << e->privkey_hex << "\n";
            return 0;
        }

        if (cmd == "verify-addr" && pos.size() >= 2) {
            bool ok = is_valid_qkh_address(pos[1]);
            std::cout << (ok ? "valid" : "invalid") << "\n";
            return ok ? 0 : 1;
        }

        if (cmd == "gen-addr" && pos.size() >= 2) {
            std::vector<uint8_t> pub = hex_to_bytes(pos[1]);
            std::cout << derive_qkh_address(pub) << "\n";
            return 0;
        }

        if (cmd == "balance") {
            if (pos.size() >= 2) {
                auto entries = load_wallet(wallet_path);
                const WalletEntry* e = find_entry(entries, pos[1]);
                std::string target = e ? e->address : pos[1];
                if (pos.size() >= 4 && std::string(pos[1]).find('.') != std::string::npos) {
                    JsonObject p;
                    p["address"] = JsonValue(pos[3]);
                    std::cout << RpcClient::call(pos[1], static_cast<uint16_t>(std::stoi(pos[2])), "getbalance", p, token).dump_canonical() << "\n";
                    return 0;
                }
                JsonObject p;
                p["address"] = JsonValue(target);
                std::cout << call_rpc("getbalance", p).dump_canonical() << "\n";
                return 0;
            }
            auto entries = load_wallet(wallet_path);
            Decimal total;
            for (const auto& e : entries) {
                JsonObject p;
                p["address"] = JsonValue(e.address);
                JsonValue r = RpcClient::call(host, port, "getbalance", p, token);
                total += Decimal::parse(r.as_object().at("result").as_object().at("balance").as_string());
            }
            std::cout << "{\"total_balance\":\"" << total.to_string() << "\",\"addresses\":" << entries.size() << "}\n";
            return 0;
        }

        if (cmd == "sign-tx" && pos.size() >= 6) {
            auto entries = load_wallet(wallet_path);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Sender address/label not found in wallet\n"; return 1; }
            P2PTxQKH tx;
            tx.from = e->address;
            tx.to = pos[2];
            tx.amount = Decimal::parse(pos[3]);
            tx.fee = Decimal::parse(pos[4]);
            tx.nonce = std::stoull(pos[5]);
            tx.script = "76a91400";
            tx.pubkey = e->pubkey_hex;
            tx.sign(hex_to_bytes(e->privkey_hex));
            std::cout << tx.canonical_json() << "\n";
            return 0;
        }

        if (cmd == "qr-create" && pos.size() >= 6) {
            auto entries = load_wallet(wallet_path);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Sender address/label not found in wallet\n"; return 1; }
            std::string to_qkh = pos[2];
            const WalletEntry* to_e = find_entry(entries, to_qkh);
            if (to_e) to_qkh = to_e->address;

            uint64_t nonce = 0;
            if (pos.size() >= 7) {
                nonce = std::stoull(pos[6]);
            } else {
                JsonObject bp;
                bp["address"] = JsonValue(e->address);
                nonce = static_cast<uint64_t>(
                    call_rpc("getbalance", bp)
                        .as_object().at("result").as_object().at("nonce").as_int());
            }

            P2PTxQKH tx;
            tx.from = e->address;
            tx.to = to_qkh;
            tx.amount = Decimal::parse(pos[3]);
            tx.fee = Decimal::parse(pos[4]);
            tx.nonce = nonce;
            tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
            tx.pubkey = e->pubkey_hex;
            tx.sign(hex_to_bytes(e->privkey_hex));

            std::string qr_payload = tx.to_qr_payload();
            QrMatrix qr = encode_qr_byte_mode(qr_payload);
            save_qr_bmp(qr, pos[5], 6, 4);

            std::cout << "QR Payment Created (awaiting User B counter-signature)\n"
                      << "  File    : " << pos[5] << " (" << qr.size << "x" << qr.size << " modules)\n"
                      << "  From    : " << tx.from << "\n"
                      << "  To      : " << tx.to << "\n"
                      << "  Amount  : " << tx.amount.to_string() << "\n"
                      << "  Fee     : " << tx.fee.to_string() << "\n"
                      << "  Nonce   : " << tx.nonce << "\n"
                      << "  Payload : " << qr_payload << "\n"
                      << render_qr_ascii(qr);
            return 0;
        }

        if (cmd == "qr-read" && pos.size() >= 2) {
            std::string payload = (pos[1].rfind("QPQR1:", 0) == 0)
                ? pos[1]
                : decode_qr_from_bmp(pos[1]);
            P2PTxQKH tx = P2PTxQKH::from_qr_payload(payload);
            bool a_ok = default_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig.substr(0, 64));
            bool both_ok = tx.verify_signature();
            std::cout << "QR Payment Decoded\n"
                      << "  From          : " << tx.from << "\n"
                      << "  To            : " << tx.to << "\n"
                      << "  Amount        : " << tx.amount.to_string() << "\n"
                      << "  Fee           : " << tx.fee.to_string() << "\n"
                      << "  Nonce         : " << tx.nonce << "\n"
                      << "  Payer Sig OK  : " << (a_ok ? "true" : "false") << "\n"
                      << "  Mutual Sig OK : " << (both_ok ? "true" : "false (awaiting User B)") << "\n";
            return 0;
        }

        if (cmd == "qr-accept" && pos.size() >= 3) {
            auto entries = load_wallet(wallet_path);
            const WalletEntry* rec = find_entry(entries, pos[1]);
            if (!rec) { std::cerr << "Recipient address/label not found in wallet\n"; return 1; }
            std::string payload = (pos[2].rfind("QPQR1:", 0) == 0)
                ? pos[2]
                : decode_qr_from_bmp(pos[2]);
            P2PTxQKH tx = P2PTxQKH::from_qr_payload(payload);
            tx.counter_sign_recipient(hex_to_bytes(rec->privkey_hex), rec->pubkey_hex);

            JsonObject sp;
            sp["tx"] = JsonValue(tx.to_json_object());
            JsonValue resp = call_rpc("sendrawtransaction", sp);
            if (!resp.as_object().at("error").is_null()) {
                std::cerr << resp.dump_canonical() << "\n";
                return 1;
            }
            std::cout << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
            return 0;
        }

        if (cmd == "send" && pos.size() >= 4) {
            if (pos.size() >= 8 && std::string(pos[1]).find('.') != std::string::npos) {
                std::string r_host = pos[1];
                uint16_t r_port = static_cast<uint16_t>(std::stoi(pos[2]));
                std::vector<uint8_t> priv = hex_to_bytes(pos[3]);
                std::string pub_hex = pos[4];
                std::string from_qkh = derive_qkh_address(hex_to_bytes(pub_hex));
                JsonObject bp;
                bp["address"] = JsonValue(from_qkh);
                uint64_t nonce = static_cast<uint64_t>(
                    RpcClient::call(r_host, r_port, "getbalance", bp, token)
                        .as_object().at("result").as_object().at("nonce").as_int());
                P2PTxQKH tx;
                tx.from = from_qkh;
                tx.to = pos[5];
                tx.amount = Decimal::parse(pos[6]);
                tx.fee = Decimal::parse(pos[7]);
                tx.nonce = nonce;
                tx.script = "76a91400";
                tx.pubkey = pub_hex;
                tx.sign(priv);
                JsonObject sp;
                sp["tx"] = JsonValue(tx.to_json_object());
                JsonValue resp = RpcClient::call(r_host, r_port, "sendrawtransaction", sp, token);
                if (!resp.as_object().at("error").is_null()) {
                    std::cerr << resp.dump_canonical() << "\n";
                    return 1;
                }
                std::cout << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
                return 0;
            }

            auto entries = load_wallet(wallet_path);
            const WalletEntry* e = find_entry(entries, pos[1]);
            if (!e) { std::cerr << "Sender address/label not found in wallet\n"; return 1; }
            std::string to_qkh = pos[2];
            const WalletEntry* to_e = find_entry(entries, to_qkh);
            if (to_e) to_qkh = to_e->address;

            Decimal amount = Decimal::parse(pos[3]);
            Decimal fee = (pos.size() >= 5) ? Decimal::parse(pos[4]) : Decimal::parse("0.01000000");

            JsonObject bp;
            bp["address"] = JsonValue(e->address);
            JsonValue bal_resp = call_rpc("getbalance", bp);
            const auto& bres = bal_resp.as_object().at("result").as_object();
            uint64_t nonce = static_cast<uint64_t>(bres.at("nonce").as_int());

            P2PTxQKH tx;
            tx.from = e->address;
            tx.to = to_qkh;
            tx.amount = amount;
            tx.fee = fee;
            tx.nonce = nonce;
            tx.script = "76a91400";
            tx.pubkey = e->pubkey_hex;
            tx.sign(hex_to_bytes(e->privkey_hex));

            JsonObject sp;
            sp["tx"] = JsonValue(tx.to_json_object());
            JsonValue resp = call_rpc("sendrawtransaction", sp);
            if (!resp.as_object().at("error").is_null()) {
                std::cerr << resp.dump_canonical() << "\n";
                return 1;
            }
            std::cout << resp.as_object().at("result").as_object().at("tx_id").as_string() << "\n";
            return 0;
        }

        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Wallet error: " << ex.what() << "\n";
        return 1;
    }
}
