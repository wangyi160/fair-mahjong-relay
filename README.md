# fair-mahjong-relay

[![CI](https://github.com/wangyi160/fair-mahjong-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/wangyi160/fair-mahjong-relay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](./LICENSE)

**Open-source Rust cryptographic arbiter & timeout relay for Mental Poker (NIST P-256 commutative SRA) Mahjong matches, with optional TEE (Intel TDX / Phala `dstack`) hardware remote attestation.**

**开源 Rust 加密麻将裁判与超时中转服务** —— 基于椭圆曲线 **NIST P-256 交换加密（SRA Mental Poker）** 与 **Secp256k1 EIP-191 签名**，在**全程不触碰玩家未翻开底牌私钥**的前提下，独立完成加密对局的**超时违约判负**、**胡牌密码学零信任验牌**、**四大麻将规则权威算番**以及**可上链验证的裁判结算签名（Settlement Attestation）**。

---

## Why `fair-mahjong-relay`? / 解决什么核心问题？

In pure peer-to-peer Mental Poker Mahjong (`enc` → `enc2` → `init` → `pretake` → `take` → `output` → `show` → `hu`), every tile in the 136-tile wall is doubly encrypted by both players' private scalars $(d_1, d_2)$ on NIST P-256:

$$C_{\text{pos}} = d_2 \cdot d_1 \cdot H_{\text{num}}$$

Without an independent open-source arbiter relay, two fatal attacks exist:
1. **Stalling / Rage-Quit Deadlock (超时死局与拔网线逃单)** — A losing player closes their browser and refuses to peel the next draw (`take`), refuses to discard (`output`), or refuses to acknowledge the winner's `show` with `hu`. Because they hold their private peel scalar $k$, the match stalls forever without settling.
2. **Forged Win / Inflated Fan (`show` 诈胡与篡改番数)** — A modified client submits a fake `show` payload claiming `reward: 999` without holding a legal winning hand matching the committed wall points.

`fair-mahjong-relay` eliminates both problems **without ever holding players' private SRA keys during active play**:

1. **Deterministic Expected-Actor Timeout Engine (确定性状态机超时裁决)**
   - At every protocol round, the exact next responsible signer (`player1` or `player2`) and deadline class (`CRYPTO_STEP`, `TURN_DECISION`, or `SHOW_ACK`) are uniquely determined by the state machine.
   - If a player fails to submit a valid `secp256k1`-signed round before `deadlineAtMs`, the arbiter rules **`TIMEOUT_FORFEIT`** against the stalling seat (or auto-finalizes **`VERIFIED_WIN`** if a verified `show` was already submitted and the loser withheld `hu`).
   - Also detects live-wall exhaustion (`WALL_EXHAUSTED_DRAW` / 流局) so exhausted hands never hang open.
2. **Zero-Trust NIST P-256 Hand Reconstruction & Historical Consistency Proof (密码学零信任验牌)**
   - When a winner submits `show` with their decryption scalar $k_W$ (`publicKey` / `eccInvKey`), `fair-mahjong-relay` takes every single-peeled point $D_{\text{pos}}$ **previously signed by the opponent** (`enc2`, `init`, `take`), computes $H' = k_W \cdot D_{\text{pos}}$ on **NIST P-256**, and matches $H'$ against `enc.hashes[0..135]`.
   - Reconstructs the winner's concealed hand **purely from cryptographic commitments**, verifies 1-to-1 physical tile uniqueness (`0..135`), and proves that **every historical discard (`output`) and exposed meld (`chi`/`peng`/`gang`/`angang`/`jiagang`/`fang`/`fenggang`)** revealed earlier by the winner was truthful.
   - Any mismatch or non-winning shape triggers an immediate **`FRAUD_FORFEIT`** penalty.
3. **Authoritative Multi-Rule Mahjong Scoring (四大麻将规则独立算番)**
   - Independently computes the winning score across **Liaoning (`liaoning`, $2^{\text{fan}}$)**, **Taiwanese 16-Tile (`taiwanese`, 17-tile 5-set decomposition + full tai table)**, **Dazhong (`dazhong`)**, and **Japanese Riichi (`riichi`, built-in yaku engine + optional `majiang-core` `/v1/hule` cross-verification)**.
4. **EIP-191 Arbiter Attestation & Optional TEE (`dstack` / Intel TDX)**
   - Signs every terminal verdict with a canonical EIP-191 `secp256k1` signature (`FairMahjongArbiterAttestation/v1`) verifiable by backend services, clients, or Arbitrum One smart contracts (`ecrecover`).
   - Runs standalone on any Linux/Windows/macOS server (`mode: "software-open-source"`), or inside an **Intel TDX / Phala `dstack`** enclave (`docker-compose.tee.yml`) exposing hardware remote attestation quotes at `GET /v1/attestation`.

---

## Quick Start / 快速启动

```bash
# Build & run cryptographic unit tests
cargo test

# Run the relay server (defaults to 127.0.0.1:8098)
RELAY_BIND_ADDR=0.0.0.0:8098 \
RELAY_CRYPTO_STEP_TIMEOUT_MS=20000 \
RELAY_TURN_DECISION_TIMEOUT_MS=30000 \
RELAY_SHOW_ACK_TIMEOUT_MS=8000 \
cargo run --release
```

### Environment Variables / 环境变量配置

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RELAY_BIND_ADDR` | `127.0.0.1:8098` | HTTP listen socket (`host:port`) |
| `RELAY_CRYPTO_STEP_TIMEOUT_MS` | `20000` | Deadline (ms) for automated crypto steps (`enc`, `enc2`, `init`, `take`, kong `pretake`) |
| `RELAY_TURN_DECISION_TIMEOUT_MS` | `30000` | Deadline (ms) for human decisions (`output` discard, `chi`/`peng`/`gang`/`show`/`pretake` pass) |
| `RELAY_SHOW_ACK_TIMEOUT_MS` | `8000` | Grace window (ms) after verified `show` before auto-finalizing without loser's `hu` |
| `RELAY_ARBITER_KEY_FILE` | *(ephemeral)* | Optional JSON/hex file path to persist the arbiter's `secp256k1` keypair |
| `RELAY_ARBITER_PRIVATE_KEY` | *(unset)* | Optional `0x...` hex private key override |
| `RELAY_ENFORCE_SIGNATURES` | `true` | Require valid player `gamePubkey` ECDSA signature on submitted rounds |
| `RELAY_RIICHI_HULE_URL` | `http://127.0.0.1:18091/v1/hule` | Optional `majiang-core` endpoint for exact Riichi fu/yaku cross-scoring (`none` to use built-in Rust scorer only) |
| `RELAY_TEE_ATTESTATION_URL` | *(unset)* | Optional Phala `dstack` / TDX `tappd` quote endpoint |

---

## HTTP API Reference

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Service health, arbiter Ethereum address & public key, active game counters, timeout config |
| `GET /v1/attestation` | Arbiter public key binding (`reportDataHex`) + Intel TDX quote (`tdx-dstack` or `software-open-source`) |
| `POST /v1/games/sync` | Register or hydrate a 2-player encrypted match (`gameId`, `player1`, `player2`, `ruleCode`, `stake`, optional historical `actions`) |
| `GET /v1/games/:id` | Live turn timer snapshot (`expectedActor`, `timeoutKind`, `deadlineAtMs`, `remainingMs`, `expired`, `verdict`) |
| `POST /v1/games/:id/actions` | Submit & verify round `N` (`enc`, `enc2`, `init`, `pretake`, `take`, `output`, melds, `show`, `hu`); returns updated deadline + `verifiedShowScore` |
| `POST /v1/games/:id/adjudicate` | Evaluate deadline immediately and emit signed `SettlementVerdict` if expired |
| `GET /v1/expired` | Sweep all unacknowledged expired / auto-finalized verdicts across active matches |
| `POST /v1/games/:id/ack-settlement` | Mark a finalized verdict as settled by the game ledger |
| `POST /v1/verify-transcript` | Stateless third-party audit of a complete encrypted match transcript |

---

## Deploying in a TEE (Intel TDX / Phala `dstack`)

```bash
docker compose -f docker-compose.tee.yml up --build -d
curl http://127.0.0.1:8098/v1/attestation
```

Inside a TDX Confidential VM, `fair-mahjong-relay` generates its `secp256k1` arbiter key inside enclave memory and binds `keccak256("fair-mahjong-relay:<version>:<arbiter_pubkey>")` into the TDX hardware `report_data` quote, allowing anyone (and on-chain Arbitrum contracts) to verify that settlement signatures originate from unmodified open-source code.

---

## License

Released under the [MIT License](./LICENSE).
