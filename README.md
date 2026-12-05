# QuickPay Chain

QuickPay Chain is a C++20 peer-to-peer payment blockchain built around the **QKH-TLV-3S** hybrid TLV/JSON block format, Double-SHA3-256 (`QP-Hash256`) Proof-of-Work, and **Ed25519-QP** signatures. It adapts bank-style TLV QR payment framing into a two-party mutual-signature barcode protocol (`QPQR1:`) without centralized clearing.

## Protocol Overview

- **Wire format (`QKH-TLV-3S`):** Two 8-digit length-prefixed segments — a 13-tag TLV header (`00`..`63`) followed by a canonical JSON array of `P2PTxQKH` transactions.
- **Cryptography:** Pure C++20 `Keccak-f[1600]` (`QP-Hash256 = SHA3-256(SHA3-256(x))`) and `Ed25519-QP` (`QP-Ed25519-SHA3`, 33-byte `0x02`-prefixed compressed public keys, 128-hex-char signatures).
- **Quick Pay Barcode (`QPQR1:`):** Payer signs the transaction payload (`script = "515201"`), and the Recipient scans and counter-signs `a_tx_id` before broadcasting.
- **Accounting & Monetary Policy:**
  - 8-decimal fixed-point arithmetic (`1 uQP = 0.00000001 QP`, `ROUND_HALF_UP`).
  - `100.00000000` QP initial block reward, halving every `1,111,111` blocks (~`222,222,200` QP cap).
  - Coinbase maturity: `100` blocks (Mainnet), `20` (Testnet), `5` (Regtest).
- **Consensus & Timing:**
  - Target block time: `45s` (Mainnet), `10s` (Testnet / Regtest) with per-block ASERT difficulty adjustment.
  - Timestamp bounds: `> MTP-11` (for height >= 11) and `<= now + 300s`.
  - Bounded reorg depth (`MAX_REORG_DEPTH = 100`), checkpoints, and per-parent orphan caps (`< 8`).

## Repository Layout

```text
quickpay-chain/
├── CMakeLists.txt
├── deploy/
│   └── setup_testnet.sh
├── docs/
│   ├── README.md
│   ├── whitepaper.html
│   └── QuickPay_Chain_Whitepaper.pdf
├── include/quickpay/
│   ├── chain/        # block, merkle, state, transaction
│   ├── core/         # address, decimal, json_canonical, network, qr_code
│   ├── crypto/       # Keccak-f[1600] SHA3-256/512, Ed25519-QP
│   ├── miner/        # CPU miner engine
│   ├── net/          # P2P protocol & TCP sockets
│   ├── node/         # mempool, mining pool, node coordinator
│   ├── rpc/          # JSON-RPC server & client
│   ├── storage/      # atomic block store
│   └── wire/         # QKH-TLV-3S codec
├── src/
│   ├── app/          # cli, demo, miner, node, wallet, qt_main
│   └── ...
└── tests/
    ├── unit/test_quickpay.cpp
    └── integration/test_node_network.cpp
```

## Build & Test

Requires a C++20 compiler and CMake >= 3.20 (plus Qt 6 Widgets if building `quickpay_qt`):

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

To build the Qt desktop wallet (`quickpay_qt`) with Qt 6 MinGW on Windows:

```powershell
cmake -S . -B build_qt -G Ninja -DCMAKE_PREFIX_PATH="C:/Qt/6.11.1/mingw_64" -DCMAKE_CXX_COMPILER="C:/Qt/Tools/mingw1310_64/bin/g++.exe" -DCMAKE_BUILD_TYPE=Release
cmake --build build_qt --target quickpay_qt
```

## Documentation

- Whitepaper: [docs/QuickPay_Chain_Whitepaper.pdf](docs/QuickPay_Chain_Whitepaper.pdf) ([HTML source](docs/whitepaper.html))
- Architecture notes: [docs/README.md](docs/README.md)
