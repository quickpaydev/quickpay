# QuickPay Chain Architecture Notes (`QKH-TLV-3S v1.2.0`)

C++20 implementation of QuickPay Chain with zero external cryptography dependencies.

## Key Modules

- `include/quickpay/core/`: QKH Base58 address encoding (`Qh...`), `Decimal` 8-decimal fixed-point math (`ROUND_HALF_UP`), canonical sorted-key JSON, network parameters (`Mainnet`, `Testnet`, `Regtest`), and QR matrix/BMP encoder-decoder.
- `include/quickpay/crypto/`: FIPS 202 `Keccak-f[1600]` (`sha3_256`, `sha3_512`, `QP-Hash256`) and `Ed25519SignatureScheme` (`QP-Ed25519-SHA3`).
- `include/quickpay/wire/`: Strict 13-tag `QKH-TLV-3S` two-segment wire codec.
- `include/quickpay/chain/`: `P2PTxQKH` (including `QPQR1:` mutual counter-signatures), Commitment Tree (`coinbase_tx_id` + P2P `tx_id`s), `BlockHeader`/`Block`, and `QuickPayChain` state machine (ASERT, `MTP-11`, `+300s` drift limit, `MAX_REORG_DEPTH = 100`).
- `src/app/`: `quickpay_node`, `quickpay_miner`, `quickpay_wallet`, `quickpay_cli`, `quickpay_demo`, and `quickpay_qt` (Qt 6 desktop wallet).

## Running Tests

```powershell
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```
