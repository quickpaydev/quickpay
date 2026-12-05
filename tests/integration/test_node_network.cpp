#ifdef NDEBUG
#undef NDEBUG
#endif

#include "quickpay/core/address.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/node/mining_pool.hpp"
#include "quickpay/node/node.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <cassert>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace quickpay;

template <typename Pred>
static bool wait_until(Pred pred, int timeout_ms = 5000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return pred();
}

static void test_multi_node_sync_mempool_and_rpc() {
    std::vector<uint8_t> sk_alice(32, 0x11);
    std::vector<uint8_t> sk_bob(32, 0x22);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    std::string dir_a = (fs::temp_directory_path() / "qp_test_node_a").string();
    fs::remove_all(dir_a);

    NodeConfig cfg_a;
    cfg_a.network = NetworkType::Regtest;
    cfg_a.p2p_port = 0;
    cfg_a.data_dir = dir_a;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    QuickPayNode node_a(cfg_a);
    QuickPayNode node_b(cfg_b);
    node_a.start();
    node_b.start();

    RpcServer rpc_a(node_a, "127.0.0.1", 0);
    rpc_a.start();

    Block genesis = node_a.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    assert(node_a.get_status().height == 1);

    for (int i = 1; i <= 5; ++i) {
        node_a.mine_one_block(alice);
    }
    assert(node_a.get_status().height == 6);
    assert(node_a.balance_of(alice).to_string() == "100.00000000");

    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 6; }));
    assert(node_b.get_status().tip_hash == node_a.get_status().tip_hash);

    JsonObject est1_p; est1_p["blocks"] = JsonValue(1);
    JsonObject est10_p; est10_p["blocks"] = JsonValue(10);
    JsonValue est1 = RpcClient::call("127.0.0.1", rpc_a.port(), "estimatefee", est1_p);
    JsonValue est10 = RpcClient::call("127.0.0.1", rpc_a.port(), "estimatefee", est10_p);
    assert(Decimal::parse(est1.as_object().at("result").as_object().at("estimated_fee").as_string()) >
           Decimal::parse(est10.as_object().at("result").as_object().at("estimated_fee").as_string()));

    P2PTxQKH dust_fee;
    dust_fee.from = alice;
    dust_fee.to = bob;
    dust_fee.amount = Decimal::parse("1.00000000");
    dust_fee.fee = Decimal::parse("0.00000001");
    dust_fee.nonce = 0;
    dust_fee.script = "51";
    dust_fee.pubkey = bytes_to_hex(pk_alice);
    dust_fee.sign(sk_alice);
    assert(!node_a.submit_tx(dust_fee).accepted);

    P2PTxQKH tx;
    tx.from = alice;
    tx.to = bob;
    tx.amount = Decimal::parse("15.00000000");
    tx.fee = Decimal::parse("0.50000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_alice);
    tx.sign(sk_alice);

    JsonObject send_params;
    send_params["tx"] = JsonValue(tx.to_json_object());
    JsonValue send_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "sendrawtransaction", send_params);
    assert(send_resp.as_object().at("error").is_null());
    assert(node_a.get_status().mempool_size == 1);
    assert(node_a.nonce_of(alice) == 1);
    JsonObject bal_params;
    bal_params["address"] = JsonValue(alice);
    JsonValue bal_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "getbalance", bal_params);
    assert(bal_resp.as_object().at("result").as_object().at("nonce").as_int() == 1);

    JsonObject pk_search_params;
    pk_search_params["pubkey"] = JsonValue(bytes_to_hex(pk_alice));
    JsonValue pk_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "searchaddressbypubkey", pk_search_params);
    const auto& pk_res = pk_resp.as_object().at("result").as_object();
    assert(pk_res.at("address").as_string() == alice);
    assert(pk_res.at("pubkey").as_string() == bytes_to_hex(pk_alice));
    assert(pk_res.at("nonce").as_int() == 1);
    assert(wait_until([&]() { return node_b.get_status().mempool_size == 1; }));

    JsonValue tmpl_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "getblocktemplate");
    const auto& tr = tmpl_resp.as_object().at("result").as_object();
    assert(tr.at("p2p_txs").as_array().size() == 1);

    Block mined = Block::mine(
        tr.at("version").as_string(),
        "1",
        static_cast<uint64_t>(tr.at("index").as_int()),
        tr.at("prev_block_hash").as_string(),
        static_cast<uint64_t>(tr.at("timestamp").as_int()),
        alice,
        Decimal::parse(tr.at("coinbase_amount").as_string()),
        tr.at("difficulty_prefix").as_string(),
        {P2PTxQKH::from_json(tr.at("p2p_txs").as_array()[0])});

    std::string wire = mined.serialize_wire();
    JsonObject sub_params;
    sub_params["wire_hex"] = JsonValue(bytes_to_hex(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
    JsonValue sub_resp = RpcClient::call("127.0.0.1", rpc_a.port(), "submitblock", sub_params);
    assert(sub_resp.as_object().at("error").is_null());

    assert(wait_until([&]() { return node_b.get_status().height == 7; }));
    assert(node_a.get_status().mempool_size == 0);
    assert(wait_until([&]() { return node_b.get_status().mempool_size == 0; }));
    assert(node_b.balance_of(bob).to_string() == "15.00000000");

    JsonObject tx_params;
    tx_params["tx_id"] = JsonValue(tx.tx_id());
    JsonValue tx_info = RpcClient::call("127.0.0.1", rpc_a.port(), "gettx", tx_params);
    assert(tx_info.as_object().at("result").as_object().at("confirmations").as_int() == 1);

    rpc_a.stop();
    node_a.stop();
    node_b.stop();

    QuickPayNode node_a_reloaded(cfg_a);
    node_a_reloaded.start();
    assert(node_a_reloaded.get_status().height == 7);
    assert(node_a_reloaded.balance_of(bob).to_string() == "15.00000000");
    node_a_reloaded.stop();
    fs::remove_all(dir_a);
}

static void test_fork_resolution_and_chain_reorg() {
    std::vector<uint8_t> sk_alice(32, 0x31);
    std::vector<uint8_t> sk_bob(32, 0x32);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;

    QuickPayNode node(cfg);
    node.start();

    Block genesis = node.create_genesis(alice, Decimal::parse("100.00000000"), 1764835200ULL);
    for (int i = 1; i <= 5; ++i) {
        node.mine_one_block(alice);
    }
    Block fork_base = node.get_block_by_height(5).value();

    P2PTxQKH tx;
    tx.from = alice;
    tx.to = bob;
    tx.amount = Decimal::parse("10.00000000");
    tx.fee = Decimal::parse("0.10000000");
    tx.nonce = 0;
    tx.script = "51";
    tx.pubkey = bytes_to_hex(pk_alice);
    tx.sign(sk_alice);

    std::string req_d6 = node.get_block_template().difficulty_prefix;
    Block branch_a1 = Block::mine(
        "02", "1", 6, fork_base.header.block_hash, fork_base.header.timestamp + 10,
        alice, Decimal::parse("100.00000000"), req_d6, {tx});
    assert(node.submit_wire_block(branch_a1.serialize_wire()).valid);
    assert(node.get_status().height == 7);
    assert(node.balance_of(bob).to_string() == "10.00000000");
    assert(node.get_status().mempool_size == 0);

    Block branch_b1 = Block::mine(
        "02", "0", 6, fork_base.header.block_hash, fork_base.header.timestamp + 10,
        alice, Decimal::parse("100.00000000"), req_d6, {});
    ValidationResult rb1 = node.submit_wire_block(branch_b1.serialize_wire());
    assert(rb1.valid);
    assert(!rb1.reorg_occurred);

    std::string req_d7 = node.get_block_template().difficulty_prefix;
    Block branch_b2 = Block::mine(
        "02", "0", 7, branch_b1.header.block_hash, branch_b1.header.timestamp + 15,
        alice, Decimal::parse("100.00000000"), req_d7, {});
    ValidationResult rb2 = node.submit_wire_block(branch_b2.serialize_wire());
    assert(rb2.valid);
    assert(rb2.reorg_occurred);

    assert(node.get_status().height == 8);
    assert(node.get_status().tip_hash == branch_b2.header.block_hash);
    assert(node.balance_of(bob).to_string() == "0.00000000");
    assert(node.get_status().mempool_size == 1);

    node.stop();
}

static void test_security_and_weaknesses() {
    std::vector<uint8_t> sk_alice(32, 0x41);
    std::vector<uint8_t> sk_bob(32, 0x42);
    std::vector<uint8_t> pk_alice = derive_ed25519_public_key(sk_alice);
    std::vector<uint8_t> pk_bob = derive_ed25519_public_key(sk_bob);
    std::string alice = derive_qkh_address(pk_alice);
    std::string bob = derive_qkh_address(pk_bob);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;

    QuickPayNode node(cfg);
    node.start();
    RpcServer rpc(node, "127.0.0.1", 0);
    rpc.start();

    Block genesis = node.create_genesis(alice, Decimal::parse("50.00000000"), 1764835200ULL);

    {
        TcpStream s = TcpStream::connect("127.0.0.1", rpc.port(), 2000);
        s.send_all("POST / HTTP/1.1\r\nContent-Length: invalid\r\n\r\n{}");
        s.close();
    }
    {
        TcpStream s = TcpStream::connect("127.0.0.1", rpc.port(), 2000);
        s.send_all("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n{}");
        s.close();
    }

    JsonValue info = RpcClient::call("127.0.0.1", rpc.port(), "getblockchaininfo");
    assert(info.as_object().at("error").is_null());
    assert(info.as_object().at("result").as_object().at("height").as_int() == 1);

    JsonObject bad_sub;
    bad_sub["wire_hex"] = JsonValue("not_valid_hex!");
    JsonValue sub_err = RpcClient::call("127.0.0.1", rpc.port(), "submitblock", bad_sub);
    assert(sub_err.as_object().at("error").as_object().at("code").as_int() == -32602);

    {
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver_msg;
        assert(P2PMessage::recv_message(peer, ver_msg));
        assert(ver_msg.command == "VERSION");
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":1234,\"tip_hash\":\"" + std::string(64, '0') + "\",\"version\":\"00\"}"});
        assert(wait_until([&]() { return node.get_status().rejected_msgs >= 1; }));
    }

    {
        uint64_t prev_rej = node.get_status().rejected_msgs;
        TcpStream peer = TcpStream::connect("127.0.0.1", node.p2p_port(), 2000);
        peer.set_timeout_ms(2000);
        P2PMessage ver_msg;
        assert(P2PMessage::recv_message(peer, ver_msg));
        P2PMessage::send_message(peer, P2PMessage{"VERSION", "{\"height\":1,\"listen_port\":1235,\"tip_hash\":\"" + genesis.header.block_hash + "\",\"version\":\"02\"}"});
        P2PMessage::send_message(peer, P2PMessage{"GETBLKS", "{\"from_height\":-1}"});
        assert(wait_until([&]() { return node.get_status().rejected_msgs > prev_rej; }));
    }

    Block future_blk = Block::mine(
        "02", "0", 5, std::string(64, 'a'), 1764835500ULL,
        alice, Decimal::parse("50.00000000"), "0", {});
    for (int i = 0; i < 10; ++i) {
        ValidationResult orph = node.submit_wire_block(future_blk.serialize_wire());
        assert(orph.valid && orph.is_orphan);
    }
    assert(node.get_status().orphan_count == 1);

    P2PTxQKH overspend;
    overspend.from = bob;
    overspend.to = alice;
    overspend.amount = Decimal::parse("999.00000000");
    overspend.fee = Decimal::parse("0.10000000");
    overspend.nonce = 0;
    overspend.script = "51";
    overspend.pubkey = bytes_to_hex(pk_bob);
    overspend.sign(sk_bob);

    Block bad_b1 = Block::mine(
        "02", "0", 1, genesis.header.block_hash, 1764835260ULL,
        alice, Decimal::parse("50.00000000"), "0", {});
    assert(node.submit_wire_block(bad_b1.serialize_wire()).valid);
    Block bad_b2 = Block::mine(
        "02", "1", 2, bad_b1.header.block_hash, 1764835320ULL,
        alice, Decimal::parse("50.00000000"), "0", {overspend});
    ValidationResult bad_reorg = node.submit_wire_block(bad_b2.serialize_wire());
    assert(!bad_reorg.valid);
    assert(node.get_status().height == 2);
    assert(!node.get_block_by_hash(bad_b2.header.block_hash).has_value());

    rpc.stop();
    node.stop();
}

static void test_risk_tiers_auth_storage_ping_and_pool() {
    std::vector<uint8_t> pk_pool(33, 0x02);
    std::vector<uint8_t> pk_w1(33, 0x03);
    std::vector<uint8_t> pk_w2(33, 0x04);
    std::string pool_qkh = derive_qkh_address(pk_pool);
    std::string w1_qkh = derive_qkh_address(pk_w1);
    std::string w2_qkh = derive_qkh_address(pk_w2);

    NodeConfig cfg;
    cfg.network = NetworkType::Regtest;
    cfg.p2p_port = 0;

    QuickPayNode node_a(cfg);
    QuickPayNode node_b(cfg);
    node_a.start();
    node_b.start();

    RpcServer rpc_auth(node_a, "127.0.0.1", 0, "super-secret-qp-token");
    rpc_auth.start();
    JsonValue unauth = RpcClient::call("127.0.0.1", rpc_auth.port(), "getblockchaininfo", {}, "");
    assert(!unauth.as_object().at("error").is_null());
    assert(unauth.as_object().at("error").as_object().at("code").as_int() == -32001);

    JsonValue wrong_tok = RpcClient::call("127.0.0.1", rpc_auth.port(), "getblockchaininfo", {}, "wrong");
    assert(wrong_tok.as_object().at("error").as_object().at("code").as_int() == -32001);

    JsonValue authed = RpcClient::call("127.0.0.1", rpc_auth.port(), "getblockchaininfo", {}, "super-secret-qp-token");
    assert(authed.as_object().at("error").is_null());

    std::string store_dir = (fs::temp_directory_path() / "qp_store_sec_test").string();
    fs::remove_all(store_dir);
    BlockStore bs(store_dir);
    bool threw_traversal = false;
    try {
        bs.save_block_wire("../../evil", "payload");
    } catch (...) {
        threw_traversal = true;
    }
    assert(threw_traversal);
    fs::remove_all(store_dir);

    node_a.create_genesis(pool_qkh, Decimal::parse("100.00000000"), 1764835200ULL);
    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 1; }));
    node_b.ping_peers();
    assert(wait_until([&]() {
        auto peers = node_b.get_peers();
        return !peers.empty() && peers[0].ping_ms >= 0;
    }));

    PoolConfig pcfg;
    pcfg.mode = PoolMode::Private;
    pcfg.pool_qkh = pool_qkh;
    pcfg.share_diff_prefix = "0";
    pcfg.private_token = "pool-secret";
    pcfg.nonce_lease_size = 1000;

    MiningPool priv_pool(node_a, pcfg);
    priv_pool.allow_worker(w1_qkh);

    bool unauth_worker = false;
    try {
        priv_pool.assign_work(w2_qkh, "pool-secret");
    } catch (...) {
        unauth_worker = true;
    }
    assert(unauth_worker);

    PoolWorkLease lease = priv_pool.assign_work(w1_qkh, "pool-secret");
    assert(lease.nonce_start == 0 && lease.nonce_end == 999);

    assert(!priv_pool.submit_share(w1_qkh, lease.work_id, 5000, "pool-secret").accepted);

    uint64_t winning_nonce = 0;
    bool found = false;
    for (uint64_t n = lease.nonce_start; n <= lease.nonce_end; ++n) {
        Block tmp = lease.block_template;
        tmp.header.nonce = n;
        if (tmp.header.compute_block_hash().compare(0, 1, "0") == 0) {
            winning_nonce = n;
            found = true;
            break;
        }
    }
    assert(found);

    ShareResult sr = priv_pool.submit_share(w1_qkh, lease.work_id, winning_nonce, "pool-secret");
    assert(sr.accepted);
    assert(sr.block_found);

    assert(!priv_pool.submit_share(w1_qkh, lease.work_id, winning_nonce, "pool-secret").accepted);

    assert(wait_until([&]() { return node_b.get_status().height == 2; }));

    auto payouts = priv_pool.calculate_payouts(Decimal::parse("100.00000000"));
    assert(payouts.at(w1_qkh).to_string() == "100.00000000");

    rpc_auth.stop();
    node_a.stop();
    node_b.stop();
}

static void test_pipelined_ibd_over_64_blocks() {
    std::vector<uint8_t> pk(33, 0x05);
    std::string miner_qkh = derive_qkh_address(pk);

    NodeConfig cfg_a;
    cfg_a.network = NetworkType::Regtest;
    cfg_a.p2p_port = 0;
    cfg_a.enable_relay = false;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    QuickPayNode node_a(cfg_a);
    QuickPayNode node_b(cfg_b);
    node_a.start();
    node_b.start();

    node_a.create_genesis(miner_qkh, Decimal::parse("100.00000000"), 1764835200ULL);
    for (int i = 1; i < 75; ++i) {
        node_a.mine_one_block(miner_qkh);
    }
    assert(node_a.get_status().height == 75);

    assert(node_b.connect_peer("127.0.0.1", node_a.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 75; }, 5000));
    assert(node_b.get_status().tip_hash == node_a.get_status().tip_hash);
    assert(!node_b.is_syncing());

    node_a.connect_peer("127.0.0.1", node_a.p2p_port());
    assert(wait_until([&]() { return node_a.get_peers().size() <= 1; }, 2000));

    node_a.stop();
    node_b.stop();
}

static void test_seed_shutdown_peer_continuity() {
    std::vector<uint8_t> pk(33, 0x06);
    std::string miner_qkh = derive_qkh_address(pk);

    NodeConfig cfg_seed;
    cfg_seed.network = NetworkType::Regtest;
    cfg_seed.p2p_port = 0;

    NodeConfig cfg_b;
    cfg_b.network = NetworkType::Regtest;
    cfg_b.p2p_port = 0;

    NodeConfig cfg_c;
    cfg_c.network = NetworkType::Regtest;
    cfg_c.p2p_port = 0;

    QuickPayNode seed(cfg_seed);
    QuickPayNode node_b(cfg_b);
    QuickPayNode node_c(cfg_c);
    seed.start();
    node_b.start();
    node_c.start();

    seed.create_genesis(miner_qkh, Decimal::parse("100.00000000"), 1764835200ULL);
    assert(node_b.connect_peer("127.0.0.1", seed.p2p_port()));
    assert(wait_until([&]() { return node_b.get_status().height == 1; }, 3000));
    assert(node_c.connect_peer("127.0.0.1", seed.p2p_port()));
    assert(wait_until([&]() { return node_c.get_status().height == 1; }, 3000));

    assert(wait_until([&]() {
        return node_c.get_peers().size() >= 2 || node_b.get_peers().size() >= 2;
    }, 3000));

    seed.stop();

    assert(wait_until([&]() {
        return node_b.get_status().peer_count >= 1 && node_c.get_status().peer_count >= 1;
    }, 3000));

    node_b.mine_one_block(miner_qkh);
    assert(wait_until([&]() { return node_c.get_status().height == 2; }, 3000));
    assert(node_c.get_status().tip_hash == node_b.get_status().tip_hash);

    node_b.stop();
    node_c.stop();
}

int main() {
    test_multi_node_sync_mempool_and_rpc();
    test_fork_resolution_and_chain_reorg();
    test_security_and_weaknesses();
    test_risk_tiers_auth_storage_ping_and_pool();
    test_pipelined_ibd_over_64_blocks();
    test_seed_shutdown_peer_continuity();
    std::cout << "ALL MULTI-NODE, RPC, REORG & SECURITY TESTS PASSED\n";
    return 0;
}
