#ifdef NDEBUG
#undef NDEBUG
#endif

#include "quickpay/core/address.hpp"
#include "quickpay/chain/block.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/core/qr_code.hpp"
#include "quickpay/chain/merkle.hpp"
#include "quickpay/chain/state.hpp"
#include "quickpay/miner/miner_engine.hpp"
#include "quickpay/storage/block_store.hpp"
#include "quickpay/wire/tlv_wire.hpp"
#include "quickpay/chain/transaction.hpp"

#include <cassert>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace quickpay;

static void test_sha3_256_and_hash256() {
    assert(bytes_to_hex(sha3_256(std::string(""))) ==
           "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    assert(bytes_to_hex(sha3_256(std::string("abc"))) ==
           "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

    Digest32 once = sha3_256(std::string("abc"));
    Digest32 twice = sha3_256(once.data(), once.size());
    assert(hash256_hex(std::string("abc")) == bytes_to_hex(twice));
}

static void test_decimal_quantization_round_half_up() {
    assert(Decimal::parse("50.1").to_string() == "50.10000000");
    assert(Decimal::parse("0").to_string() == "0.00000000");
    assert(Decimal::parse("1.000000005").to_string() == "1.00000001");
    assert(Decimal::parse("1.000000004").to_string() == "1.00000000");
    assert(Decimal::parse("-1.000000005").to_string() == "-1.00000001");
    assert(Decimal::is_strict_fixed8("12.50000000"));
    assert(!Decimal::is_strict_fixed8("12.5"));
}

static void test_networks_and_qkh_address() {
    assert(get_network_params(NetworkType::Mainnet).version_tag == "00");
    assert(get_network_params(NetworkType::Testnet).version_tag == "01");
    assert(get_network_params(NetworkType::Regtest).version_tag == "02");

    std::vector<uint8_t> pubkey(33, 0x02);
    std::string addr = derive_qkh_address(pubkey);
    assert(is_valid_qkh_address(addr));
    assert(!is_valid_qkh_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
    assert(!is_valid_qkh_address("Qh0OIl"));
}

static void test_assert_diff_and_tamper_verification() {
    std::vector<uint8_t> sk_miner(32, 0x11);
    std::vector<uint8_t> sk_bob(32, 0x22);
    std::vector<uint8_t> pk_miner = derive_ed25519_public_key(sk_miner);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string miner = derive_qkh_address(pk_miner);
    std::string bob = derive_qkh_address(pk_bob);

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    Block genesis = chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    assert(chain.height() == 1);
    assert(chain.balance_of(miner).to_string() == "0.00000000");
    assert(chain.immature_balance_of(miner).to_string() == "100.00000000");

    P2PTxQKH tx;
    tx.from = miner;
    tx.to = bob;
    tx.amount = Decimal::parse("10.00000000");
    tx.fee = Decimal::parse("0.25000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_miner);
    tx.sign(sk_miner);

    Block immature_spend = Block::mine(
        "02", "1", 1, genesis.header.block_hash, t0 + 10,
        miner, Decimal::parse("100.00000000"), "0", {tx});
    assert(!chain.submit_wire_block(immature_spend.serialize_wire()).valid);

    for (uint64_t h = 1; h <= 5; ++h) {
        Block mb = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
            miner, Decimal::parse("100.00000000"), "0", {});
        assert(chain.submit_wire_block(mb.serialize_wire()).valid);
    }
    assert(chain.balance_of(miner).to_string() == "100.00000000");

    std::string orig_tx_json = tx.canonical_json();
    std::string orig_tx_id = tx.tx_id();
    P2PTxQKH tx_tampered = tx;
    tx_tampered.amount = Decimal::parse("10.00000001");
    assert(tx_tampered.canonical_json() != orig_tx_json);
    assert(tx_tampered.tx_id() != orig_tx_id);

    Block blk6 = Block::mine(
        "02", "1", 6, chain.tip().header.block_hash, t0 + 60,
        miner, Decimal::parse("100.00000000"), "0", {tx});
    std::string wire = blk6.serialize_wire();

    Block rt = Block::deserialize_wire(wire);
    assert(rt.serialize_wire() == wire);
    assert(rt.header.block_hash == blk6.header.block_hash);
    assert(rt.header.merkle_root == blk6.header.merkle_root);
    assert(rt.header.p2p_tx_list_hash == blk6.header.p2p_tx_list_hash);
    assert(rt.compute_weight() == blk6.compute_weight());
    assert(rt.p2p_txs.size() == 1);
    assert(rt.p2p_txs[0].tx_id() == orig_tx_id);
    assert(rt.p2p_txs[0].canonical_json() == orig_tx_json);

    assert(chain.validate_wire_block(wire).valid);

    assert(!chain.validate_wire_block(wire + "X").valid);

    Block bad_hash = blk6;
    bad_hash.header.block_hash[0] = (bad_hash.header.block_hash[0] == 'a') ? 'b' : 'a';
    assert(bad_hash.serialize_wire() != wire);
    assert(!chain.validate_wire_block(bad_hash.serialize_wire()).valid);

    Block bad_merkle = blk6;
    bad_merkle.header.merkle_root[0] = (bad_merkle.header.merkle_root[0] == 'a') ? 'b' : 'a';
    assert(bad_merkle.header.merkle_root != blk6.header.merkle_root);
    assert(!chain.validate_wire_block(bad_merkle.serialize_wire()).valid);

    Block bad_list = blk6;
    bad_list.header.p2p_tx_list_hash[0] = (bad_list.header.p2p_tx_list_hash[0] == 'a') ? 'b' : 'a';
    assert(!chain.validate_wire_block(bad_list.serialize_wire()).valid);

    Block bad_sig = blk6;
    bad_sig.p2p_txs[0].sig = "zzzz";
    assert(!chain.validate_wire_block(bad_sig.serialize_wire()).valid);

    Block wrong_net = Block::mine(
        "00", "0", 6, chain.tip().header.block_hash, t0 + 60,
        miner, Decimal::parse("100.00000000"), "0", {});
    assert(!chain.validate_wire_block(wrong_net.serialize_wire()).valid);

    QuickPayChain tight_chain("02", 200);
    assert(!tight_chain.validate_wire_block(genesis.serialize_wire()).valid);

    ValidationResult applied = chain.submit_wire_block(wire);
    assert(applied.valid);
    assert(chain.height() == 7);
    assert(chain.balance_of(miner).to_string() == "189.75000000");
    assert(chain.balance_of(bob).to_string() == "10.00000000");
    assert(chain.nonce_of(miner) == 1);
    assert(chain.tx_confirmations(orig_tx_id) == 1);
    assert(chain.block_confirmations(genesis.header.block_hash) == 7);
}

static void test_halving_diff_adjustment_and_antihack() {

    assert(compute_block_reward(0).to_string() == "100.00000000");
    assert(compute_block_reward(1111110).to_string() == "100.00000000");
    assert(compute_block_reward(1111111).to_string() == "50.00000000");
    assert(compute_block_reward(2222221).to_string() == "50.00000000");
    assert(compute_block_reward(2222222).to_string() == "25.00000000");
    assert(compute_block_reward(3333333).to_string() == "12.50000000");

    std::vector<uint8_t> sk_miner(32, 0x31);
    std::vector<uint8_t> sk_bob(32, 0x32);
    std::vector<uint8_t> pk_miner = derive_ed25519_public_key(sk_miner);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string miner = derive_qkh_address(pk_miner);
    std::string bob = derive_qkh_address(pk_bob);

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    Block genesis = chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    assert(chain.immature_balance_of(miner).to_string() == "100.00000000");

    Block inflated = Block::mine(
        "02", "0", 1, genesis.header.block_hash, t0 + 1,
        miner, Decimal::parse("100.00000001"), "0", {});
    assert(!chain.submit_wire_block(inflated.serialize_wire()).valid);

    Block back_ts = Block::mine(
        "02", "0", 1, genesis.header.block_hash, t0 - 1,
        miner, Decimal::parse("100.00000000"), "0", {});
    assert(!chain.submit_wire_block(back_ts.serialize_wire()).valid);

    P2PTxQKH spoof;
    spoof.from = miner;
    spoof.to = bob;
    spoof.amount = Decimal::parse("1.00000000");
    spoof.fee = Decimal::parse("0.10000000");
    spoof.nonce = 0;
    spoof.script = "51";
    spoof.pubkey = bytes_to_hex(pk_bob);
    spoof.sign(sk_bob);
    Block spoof_blk = Block::mine(
        "02", "1", 1, genesis.header.block_hash, t0 + 1,
        miner, Decimal::parse("100.00000000"), "0", {spoof});
    assert(!chain.submit_wire_block(spoof_blk.serialize_wire()).valid);

    auto pad12 = [](std::string s) {
        if (s.size() < 12) s.append(12 - s.size(), 'f');
        return s;
    };

    for (uint64_t h = 1; h <= 9; ++h) {
        std::string req_d = chain.expected_difficulty_prefix();
        if (h <= 2) assert(req_d == "0");
        else assert(pad12(req_d) < "0fffffffffff");
        Block b = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, t0 + h,
            miner, chain.expected_block_reward(h), req_d, {});
        assert(chain.submit_wire_block(b.serialize_wire()).valid);
    }

    std::string fast_diff = chain.expected_difficulty_prefix();
    assert(pad12(fast_diff) < "080000000000");

    Block downgraded = Block::mine(
        "02", "0", 10, chain.tip().header.block_hash, t0 + 10,
        miner, chain.expected_block_reward(10), "0", {});
    assert(!chain.submit_wire_block(downgraded.serialize_wire()).valid);

    Block b10 = Block::mine(
        "02", "0", 10, chain.tip().header.block_hash, t0 + 10,
        miner, chain.expected_block_reward(10), fast_diff, {});
    assert(chain.submit_wire_block(b10.serialize_wire()).valid);

    for (uint64_t h = 11; h <= 15; ++h) {
        std::string req_d = chain.expected_difficulty_prefix();
        uint64_t ts = chain.tip().header.timestamp + 60;
        Block b = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, ts,
            miner, chain.expected_block_reward(h), req_d, {});
        assert(chain.submit_wire_block(b.serialize_wire()).valid);
    }

    assert(chain.expected_difficulty_prefix() == "0");

    QuickPayChain mainnet("00", DEFAULT_MAX_BLOCK_WEIGHT);
    Block weak_genesis = Block::mine(
        "00", "0", 0, std::string(64, '0'), t0,
        miner, Decimal::parse("100.00000000"), "0", {});
    assert(!mainnet.submit_wire_block(weak_genesis.serialize_wire()).valid);

    QuickPayChain steady_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    steady_chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 9; ++h) {
        Block b = Block::mine(
            "02", "0", h, steady_chain.tip().header.block_hash, t0 + h * 10,
            miner, steady_chain.expected_block_reward(h), "0", {});
        assert(steady_chain.submit_wire_block(b.serialize_wire()).valid);
    }
    assert(steady_chain.expected_difficulty_prefix() == "0");

    assert(format_hashrate(53462.7) == "53.46 kH/s");
    assert(format_hashrate(19318000.0) == "19.32 MH/s");
    assert(format_hashrate(1078340000.0) == "1.08 GH/s");
    assert(format_hashrate(2500000000000.0) == "2.50 TH/s");

    steady_chain.add_checkpoint(5, steady_chain.get_block_by_height(5)->header.block_hash);
    Block fork_b5 = Block::mine(
        "02", "0", 5, steady_chain.get_block_by_height(4)->header.block_hash,
        steady_chain.get_block_by_height(4)->header.timestamp + 12,
        miner, steady_chain.expected_block_reward(5), "0", {});
    assert(!steady_chain.submit_wire_block(fork_b5.serialize_wire()).valid);
}

static void test_qr_payment_protocol_and_bmp() {
    std::vector<uint8_t> sk_a(32, 0x41);
    std::vector<uint8_t> sk_b(32, 0x42);
    std::vector<uint8_t> sk_c(32, 0x43);
    std::vector<uint8_t> pk_a = derive_ed25519_public_key(sk_a);
    std::vector<uint8_t> pk_b = derive_ed25519_public_key(sk_b);
    std::vector<uint8_t> pk_c = derive_ed25519_public_key(sk_c);
    std::string alice = derive_qkh_address(pk_a);
    std::string bob = derive_qkh_address(pk_b);

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    chain.create_genesis(alice, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 5; ++h) {
        Block mb = Block::mine(
            "02", "0", h, chain.tip().header.block_hash, t0 + h * 10,
            alice, Decimal::parse("100.00000000"), "0", {});
        assert(chain.submit_wire_block(mb.serialize_wire()).valid);
    }

    P2PTxQKH qr_tx;
    qr_tx.from = alice;
    qr_tx.to = bob;
    qr_tx.amount = Decimal::parse("20.00000000");
    qr_tx.fee = Decimal::parse("0.05000000");
    qr_tx.nonce = 0;
    qr_tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    qr_tx.pubkey = bytes_to_hex(pk_a);
    qr_tx.sign(sk_a);

    assert(!qr_tx.verify_signature());

    std::string qr_payload = qr_tx.to_qr_payload();
    assert(qr_payload.rfind("QPQR1:0000201", 0) == 0);
    assert(qr_payload.find('{') == std::string::npos);
    std::string bad_crc_payload = qr_payload;
    bad_crc_payload.back() = (bad_crc_payload.back() == '0') ? '1' : '0';
    bool bad_crc_threw = false;
    try {
        P2PTxQKH::from_qr_payload(bad_crc_payload);
    } catch (...) {
        bad_crc_threw = true;
    }
    assert(bad_crc_threw);
    QrMatrix qr = encode_qr_byte_mode(qr_payload);
    std::string bmp_path = (std::filesystem::temp_directory_path() / "qp_unit_qr_test.bmp").string();
    save_qr_bmp(qr, bmp_path, 5, 4);
    std::string decoded_payload = decode_qr_from_bmp(bmp_path);
    std::filesystem::remove(bmp_path);
    assert(decoded_payload == qr_payload);

    P2PTxQKH scanned = P2PTxQKH::from_qr_payload(decoded_payload);
    assert(!scanned.verify_signature());

    bool wrong_rec_threw = false;
    try {
        scanned.counter_sign_recipient(sk_c, bytes_to_hex(pk_c));
    } catch (...) {
        wrong_rec_threw = true;
    }
    assert(wrong_rec_threw);

    scanned.counter_sign_recipient(sk_b, bytes_to_hex(pk_b));
    assert(scanned.verify_signature());

    JsonObject compact_obj = scanned.to_rpc_json_object();
    assert(compact_obj.size() == 2);
    assert(compact_obj.count("payload") == 1 && compact_obj.count("sig") == 1);
    assert(compact_obj.at("payload").as_string().rfind("QPQR1:", 0) == 0);
    assert(compact_obj.at("sig").as_string() == scanned.sig);
    P2PTxQKH decoded_compact = P2PTxQKH::from_json(JsonValue(compact_obj));
    assert(decoded_compact.tx_id() == scanned.tx_id());
    assert(decoded_compact.from == alice && decoded_compact.to == bob);
    assert(decoded_compact.amount == Decimal::parse("20.00000000"));
    assert(decoded_compact.script == P2PTxQKH::QR_MUTUAL_SCRIPT);
    assert(decoded_compact.verify_signature());

    JsonObject bad_compact = compact_obj;
    bad_compact["sig"] = JsonValue(std::string(scanned.sig.size(), '0'));
    bool bad_compact_threw = false;
    try {
        P2PTxQKH::from_json(JsonValue(bad_compact));
    } catch (...) {
        bad_compact_threw = true;
    }
    assert(bad_compact_threw);

    Block blk6 = Block::mine(
        "02", "1", 6, chain.tip().header.block_hash, t0 + 60,
        alice, Decimal::parse("100.00000000"), "0", {scanned});
    assert(chain.submit_wire_block(blk6.serialize_wire()).valid);
    assert(chain.balance_of(bob).to_string() == "20.00000000");

    std::string msg = TESTNET_GENESIS_MESSAGE;
    std::string expected_burn = derive_qkh_address(std::vector<uint8_t>(msg.begin(), msg.end()));
    assert(expected_burn == TESTNET_GENESIS_BURN_ADDR);

    QuickPayChain testnet("01", DEFAULT_MAX_BLOCK_WEIGHT);
    Block tg = build_testnet_genesis_block();
    assert(tg.header.block_hash == TESTNET_GENESIS_HASH);
    assert(tg.header.miner == TESTNET_GENESIS_BURN_ADDR);
    assert(tg.header.compute_block_hash() == TESTNET_GENESIS_HASH);
    assert(testnet.submit_wire_block(tg.serialize_wire()).valid);

    QuickPayChain testnet_bad("01", DEFAULT_MAX_BLOCK_WEIGHT);
    Block fake_tg = Block::mine(
        "01", "0", 0, std::string(64, '0'), t0 + 1,
        alice, Decimal::parse("100.00000000"), "00", {});
    assert(!testnet_bad.submit_wire_block(fake_tg.serialize_wire()).valid);
}

static void test_security_penetration_remediations() {
    std::vector<uint8_t> sk_alice(32, 0x51);
    std::vector<uint8_t> sk_bob(32, 0x52);
    std::vector<uint8_t> sk_eve(32, 0x53);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    P2PTxQKH forged;
    forged.from = alice;
    forged.to = bob;
    forged.amount = Decimal::parse("10.00000000");
    forged.fee = Decimal::parse("0.01000000");
    forged.nonce = 0;
    forged.script = "51";
    forged.pubkey = bytes_to_hex(pk_alice);
    forged.sig = std::string(128, '0');
    assert(!forged.verify_signature());

    P2PTxQKH valid_tx = forged;
    valid_tx.sign(sk_alice);
    assert(valid_tx.sig.size() == 128);
    assert(valid_tx.verify_signature());

    P2PTxQKH bit_flipped = valid_tx;
    bit_flipped.sig[0] = (bit_flipped.sig[0] == 'a') ? 'b' : 'a';
    assert(!bit_flipped.verify_signature());

    P2PTxQKH tampered_amt = valid_tx;
    tampered_amt.amount = Decimal::parse("99.00000000");
    assert(!tampered_amt.verify_signature());

    P2PTxQKH qr_tx = forged;
    qr_tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    qr_tx.sign(sk_alice);
    P2PTxQKH qr_scanned = P2PTxQKH::from_qr_payload(qr_tx.to_qr_payload());
    P2PTxQKH eve_forged_qr = qr_scanned;
    eve_forged_qr.counter_sign_recipient(sk_eve, bytes_to_hex(pk_bob));
    assert(!eve_forged_qr.verify_signature());

    qr_scanned.counter_sign_recipient(sk_bob, bytes_to_hex(pk_bob));
    assert(qr_scanned.verify_signature());

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t_now = static_cast<uint64_t>(std::time(nullptr));
    Block genesis = chain.create_genesis(alice, Decimal::parse("100.00000000"), "0", t_now - 60);
    assert(genesis.coinbase_tx_id() != genesis.header.block_hash);

    Block far_future = Block::mine(
        "02", "0", 1, genesis.header.block_hash, t_now + 600,
        alice, Decimal::parse("100.00000000"), "0", {});
    assert(!chain.submit_wire_block(far_future.serialize_wire()).valid);

    assert(active_protocol_at("01", 0).version == 1);
    assert(active_protocol_at("01", 1799).version == 1);
    assert(!is_protocol_active("01", 1799, 2));
    assert(active_protocol_at("01", 1800).version == 2);
    assert(std::string(active_protocol_at("01", 1800).name) == "QPQR1-TLV & Ed25519-QP");
    assert(is_protocol_active("01", 1800, 2));
    assert(active_protocol_at("01", 7500).version == 3);
    assert(is_protocol_active("01", 7500, 3));
}

static void test_qkpk_pack_storage_and_trusted_load() {
    namespace fs = std::filesystem;
    fs::path tmp_dir = fs::temp_directory_path() / "quickpay_qkpk_unit_test";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);

    std::vector<uint8_t> sk(32, 0x61);
    std::string miner = derive_qkh_address(derive_ed25519_public_key(sk));
    uint64_t t0 = 1764835200ULL;

    QuickPayChain chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    Block g = chain.create_genesis(miner, Decimal::parse("100.00000000"), "0", t0);
    Block b1 = Block::mine("02", "0", 1, g.header.block_hash, t0 + 10,
                           miner, Decimal::parse("100.00000000"), "0", {});
    assert(chain.submit_wire_block(b1.serialize_wire()).valid);

    {
        BlockStore store(tmp_dir.string());
        store.init();
        store.save_block_wire(g.header.block_hash, g.serialize_wire());
        store.save_block_wire(b1.header.block_hash, b1.serialize_wire());
        store.save_active_chain({g.header.block_hash, b1.header.block_hash});
    }

    {
        BlockStore reloaded_store(tmp_dir.string());
        reloaded_store.init();
        assert(reloaded_store.has_block(g.header.block_hash));
        assert(reloaded_store.has_block(b1.header.block_hash));
        std::vector<std::string> hashes = reloaded_store.load_active_chain();
        assert(hashes.size() == 2);

        QuickPayChain fast_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
        for (const auto& h : hashes) {
            std::string wire = reloaded_store.load_block_wire(h);
            ValidationResult res = fast_chain.load_trusted_wire_block(wire);
            assert(res.valid);
        }
        assert(fast_chain.height() == 2);
        assert(fast_chain.tip().header.block_hash == b1.header.block_hash);
        assert(fast_chain.immature_balance_of(miner).to_string() == "200.00000000");
    }

    fs::remove_all(tmp_dir, ec);
}

static void test_quantum_resistant_pq_sha3() {
    assert(active_protocol_at("01", 9499).version == 3);
    assert(active_protocol_at("01", 9500).version == 4);
    assert(std::string(active_protocol_at("01", 9500).name) == "QP-PQ-SHA3 Quantum Resistance");
    assert(is_protocol_active("01", 9500, 4));
    assert(active_protocol_at("01", 10000).version == 5);
    assert(std::string(active_protocol_at("01", 10000).name) == "QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement");
    assert(is_protocol_active("01", 10000, 5));
    assert(active_protocol_at("00", 0).version == 5);
    assert(std::string(active_protocol_at("00", 0).name) == "QP-PQ-SHA3 & QPQR-R Quantum-Only Enforcement");
    assert(is_protocol_active("00", 0, 5));

    std::vector<uint8_t> sk_pq(32, 0x77);
    std::vector<uint8_t> pk_pq = derive_pq_public_key(sk_pq);
    assert(pk_pq.size() == 33 && pk_pq[0] == 0x03);
    std::string pk_pq_hex = bytes_to_hex(pk_pq);
    assert(is_pq_pubkey_hex(pk_pq_hex));
    std::string pq_addr = derive_qkh_address(pk_pq);
    assert(is_valid_qkh_address(pq_addr));

    std::vector<uint8_t> sk_bob(32, 0x78);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string bob_addr = derive_qkh_address(pk_bob);

    P2PTxQKH pq_tx;
    pq_tx.from = pq_addr;
    pq_tx.to = bob_addr;
    pq_tx.amount = Decimal::parse("5.00000000");
    pq_tx.fee = Decimal::parse("0.00500000");
    pq_tx.nonce = 0;
    pq_tx.script = "76a91403";
    pq_tx.pubkey = pk_pq_hex;
    pq_tx.sign(sk_pq);
    assert(pq_tx.sig.size() == QuantumHashSignatureScheme::SIG_HEX_LEN);
    assert(pq_tx.verify_signature());

    // Verify canonical JSON / RPC round-trip preserves PQ signature validity
    std::string pq_rpc_json = JsonValue(pq_tx.to_json_object()).dump_canonical();
    P2PTxQKH pq_roundtrip = P2PTxQKH::from_json(JsonValue::parse(pq_rpc_json));
    assert(pq_roundtrip.verify_signature());

    P2PTxQKH tampered = pq_tx;
    tampered.amount = Decimal::parse("6.00000000");
    assert(!tampered.verify_signature());

    P2PTxQKH pq_qr;
    pq_qr.from = pq_addr;
    pq_qr.to = bob_addr;
    pq_qr.amount = Decimal::parse("2.50000000");
    pq_qr.fee = Decimal::parse("0.00500000");
    pq_qr.nonce = 1;
    pq_qr.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    pq_qr.pubkey = pk_pq_hex;
    pq_qr.sign(sk_pq);
    std::string pq_qr_barcode = pq_qr.to_qr_barcode_string();
    assert(pq_qr_barcode.rfind("QPQR-R:B", 0) == 0);
    QrMatrix pq_qr_mat = encode_qr_byte_mode(pq_qr_barcode);
    assert(pq_qr_mat.size == 177);
    std::string pq_bmp = (std::filesystem::temp_directory_path() / "quickpay_pq_qr_test.bmp").string();
    save_qr_bmp(pq_qr_mat, pq_bmp, 4, 4);
    std::string pq_qr_decoded = decode_qr_from_bmp(pq_bmp);
    std::filesystem::remove(pq_bmp);
    P2PTxQKH pq_qr_from_bmp = P2PTxQKH::from_qr_payload(pq_qr_decoded);
    assert(pq_qr_from_bmp.from == pq_addr);
    assert(pq_qr_from_bmp.sig == pq_qr.sig);

    pq_qr.counter_sign_recipient(sk_bob, bytes_to_hex(pk_bob));
    assert(pq_qr.verify_signature());
    std::string pq_qr_payload = pq_qr.to_qr_payload();
    assert(pq_qr_payload.rfind("QPQR-R:", 0) == 0);
    P2PTxQKH pq_qr_parsed = P2PTxQKH::from_qr_payload(pq_qr_payload);
    assert(pq_qr_parsed.verify_signature());
    assert(!pq_qr_parsed.is_full_pq_signed());

    std::vector<uint8_t> sk_pq2(32, 0x79);
    std::vector<uint8_t> pk_pq2 = derive_pq_public_key(sk_pq2);
    P2PTxQKH pq_qr_full;
    pq_qr_full.from = pq_addr;
    pq_qr_full.to = derive_qkh_address(pk_pq2);
    pq_qr_full.amount = Decimal::parse("1.00000000");
    pq_qr_full.fee = Decimal::parse("0.01000000");
    pq_qr_full.nonce = 2;
    pq_qr_full.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
    pq_qr_full.pubkey = pk_pq_hex;
    pq_qr_full.sign(sk_pq);
    pq_qr_full.counter_sign_recipient(sk_pq2, bytes_to_hex(pk_pq2));
    assert(pq_qr_full.verify_signature());
    assert(pq_qr_full.is_full_pq_signed());

    QuickPayChain pq_chain("02", DEFAULT_MAX_BLOCK_WEIGHT);
    uint64_t t0 = 1764835200ULL;
    Block g = pq_chain.create_genesis(pq_addr, Decimal::parse("100.00000000"), "0", t0);
    for (uint64_t h = 1; h <= 20; ++h) {
        Block blk = Block::mine("02", "0", h, pq_chain.tip().header.block_hash, t0 + h * 10,
                                pq_addr, Decimal::parse("100.00000000"), "0", {});
        assert(pq_chain.submit_wire_block(blk.serialize_wire()).valid);
    }
    Block tx_blk = Block::mine("02", "1", 21, pq_chain.tip().header.block_hash, t0 + 220,
                               pq_addr, Decimal::parse("100.00000000"), "0", {pq_tx});
    assert(pq_chain.submit_wire_block(tx_blk.serialize_wire()).valid);
    assert(pq_chain.balance_of(bob_addr).to_string() == "5.00000000");
}

int main() {
    test_sha3_256_and_hash256();
    test_decimal_quantization_round_half_up();
    test_networks_and_qkh_address();
    test_assert_diff_and_tamper_verification();
    test_halving_diff_adjustment_and_antihack();
    test_qr_payment_protocol_and_bmp();
    test_security_penetration_remediations();
    test_qkpk_pack_storage_and_trusted_load();
    test_quantum_resistant_pq_sha3();
    std::cout << "ALL QUICKPAY UNIT & ASSERT TAMPER TESTS PASSED\n";
    return 0;
}
