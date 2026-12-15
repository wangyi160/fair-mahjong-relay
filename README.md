# fair-mahjong-relay

[![CI](https://github.com/wangyi160/fair-mahjong-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/wangyi160/fair-mahjong-relay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](./LICENSE)

**Open-source Rust direct encrypted gameplay hub, WebSocket relay, and cryptographic arbiter for Mental Poker (NIST P-256 commutative SRA) Mahjong matches, with optional TEE (Intel TDX / Phala `dstack`) hardware remote attestation.**

**开源 Rust 加密麻将直连中转、超时裁决与密码学裁判服务** —— 默认监听 **`0.0.0.0:8098`**，**前端浏览器与 AI/Bot 客户端直接连接本服务进行加密麻将匹配、出牌与 WebSocket 实时同步（不经由中心化业务后台转发对局过程）**。基于椭圆曲线 **NIST P-256 交换加密（SRA Mental Poker）** 与 **Secp256k1 EIP-191 签名**，在**全程不触碰玩家未翻开底牌私钥**的前提下，独立完成加密对局的**直连撮合与实时广播**、**超时违约判负**、**胡牌密码学零信任验牌**、**四大麻将规则权威算番**以及**可上链验证的裁判结算签名（Settlement Attestation）**。

---

## Architecture / 直连架构设计

```text
  [3D Browser Frontend]                        [majiang-bot / Peer Client]
           │                                                │
           │  Direct HTTP + WebSocket (0.0.0.0:8098)        │
           │  /api/v1/majiang/start_game, /game_detail      │
           │  ws://<host>:8098/ws/majiang                   │
           └──────────────────────┬─────────────────────────┘
                                  ▼
                   ┌──────────────────────────────┐
                   │     fair-mahjong-relay       │
                   │  Rust / Axum (0.0.0.0:8098)  │
                   │  • Direct 2P SRA Matchmaking │
                   │  • Real-time WS Push & Chat  │
                   │  • Turn Deadline Watchdog    │
                   │  • NIST P-256 Show Verifier  │
                   │  • 4-Rule Authoritative Fan  │
                   │  • EIP-191 ECDSA Attestation │
                   └──────────────┬───────────────┘
                                  │ Signed EIP-191 Settlement Webhook
                                  ▼ (Only on terminal verdict)
                   ┌──────────────────────────────┐
                   │   Account & MJ Token Ledger  │
                   │   / Arbitrum One Relayer     │
                   └──────────────────────────────┘
```

## Why `fair-mahjong-relay`? / 解决什么核心问题？

In peer-to-peer Mental Poker Mahjong (`enc` → `enc2` → `init` → `pretake` → `take` → `output` → `show` → `hu`), every tile in the 136-tile wall is doubly encrypted by both players' private scalars $(d_1, d_2)$ on NIST P-256:

$$C_{\text{pos}} = d_2 \cdot d_1 \cdot H_{\text{num}}$$

Without an independent open-source arbiter relay, two fatal attacks exist:
1. **Stalling / Rage-Quit Deadlock (超时死局与拔网线逃单)** — A losing player closes their browser and refuses to peel the next draw (`take`), refuses to discard (`output`), or refuses to acknowledge the winner's `show` with `hu`. Because they hold their private peel scalar $k$, the match stalls forever without settling.
2. **Forged Win / Inflated Fan (`show` 诈胡与篡改番数)** — A modified client submits a fake `show` payload claiming `reward: 999` without holding a legal winning hand matching the committed wall points.

`fair-mahjong-relay` eliminates both problems **without ever holding players' private SRA keys during active play**:

1. **Direct Client/Bot Encrypted Hub (`0.0.0.0:8098`)**
   - Browsers and bots connect directly to `:8098` over REST (`/api/v1/majiang/*`) and WebSocket (`/ws/majiang`) for encrypted matchmaking, round commits, real-time `game_detail` push, and seat-authenticated ephemeral table chat.
2. **Deterministic Expected-Actor Timeout Engine (确定性状态机超时裁决)**
   - At every protocol round, the exact next responsible signer (`player1` or `player2`) and deadline class (`CRYPTO_STEP`, `TURN_DECISION`, or `SHOW_ACK`) are uniquely determined by the state machine.
   - If a player fails to submit a valid `secp256k1`-signed round before `deadlineAtMs`, the 1-second background watchdog rules **`TIMEOUT_FORFEIT`**, pushes `timeout_forfeit` directly over `/ws/majiang`, and dispatches the signed settlement verdict (or auto-finalizes **`VERIFIED_WIN`** if a verified `show` was already submitted and the loser withheld `hu`).
   - Also detects live-wall exhaustion (`WALL_EXHAUSTED_DRAW` / 流局) so exhausted hands never hang open.
3. **Zero-Trust NIST P-256 Hand Reconstruction & Historical Consistency Proof (密码学零信任验牌)**
   - When a winner submits `show` with their decryption scalar $k_W$ (`publicKey` / `eccInvKey`), `fair-mahjong-relay` takes every single-peeled point $D_{\text{pos}}$ **previously signed by the opponent** (`enc2`, `init`, `take`), computes $H' = k_W \cdot D_{\text{pos}}$ on **NIST P-256**, and matches $H'$ against `enc.hashes[0..135]`.
   - Reconstructs the winner's concealed hand **purely from cryptographic commitments**, verifies 1-to-1 physical tile uniqueness (`0..135`), and proves that **every historical discard (`output`) and exposed meld (`chi`/`peng`/`gang`/`angang`/`jiagang`/`fang`/`fenggang`)** revealed earlier by the winner was truthful.
   - Any mismatch or non-winning shape triggers an immediate **`FRAUD_FORFEIT`** penalty.
4. **Authoritative Multi-Rule Mahjong Scoring (四大麻将规则独立算番)**
   - Independently computes and overwrites the authoritative winning score across **Liaoning (`liaoning`, $2^{\text{fan}}$)**, **Taiwanese 16-Tile (`taiwanese`, 17-tile 5-set decomposition + full tai table)**, **Dazhong (`dazhong`)**, and **Japanese Riichi (`riichi`, built-in yaku engine + optional `majiang-core` `/v1/hule` cross-verification)**.
5. **16× Stake `MJ` Margin Escrow & EIP-191 Arbiter Attestation (16 倍底注保证金锁定与裁判签名)**
   - Before seating any human player into an encrypted match of stake `S` `MJ`, locks **`16 × S` `MJ`** margin on the account ledger via EIP-191 signed `FairMahjongEscrowLock/v1` (concurrent matches deduct additional `16 × S` `MJ` margins; entry is rejected when available `MJ < 16 × S`), and automatically refunds unpaired timed-out tables via `FairMahjongEscrowRelease/v1`.
   - Signs every terminal verdict with a canonical EIP-191 `secp256k1` signature (`FairMahjongArbiterAttestation/v1`) verifiable by ledger webhooks, clients, or Arbitrum One smart contracts (`ecrecover`).
   - Runs standalone on any Linux/Windows/macOS server (`mode: "software-open-source"`), or inside an **Intel TDX / Phala `dstack`** enclave (`docker-compose.tee.yml`) exposing hardware remote attestation quotes at `GET /v1/attestation`.

---

## Quick Start / 快速启动

```bash
# Build & run cryptographic and direct-hub E2E tests
cargo test

# Run the direct encrypted relay hub (defaults to 0.0.0.0:8098)
RELAY_BIND_ADDR=0.0.0.0:8098 \
RELAY_CRYPTO_STEP_TIMEOUT_MS=30000 \
RELAY_TURN_DECISION_TIMEOUT_MS=30000 \
RELAY_SHOW_ACK_TIMEOUT_MS=8000 \
cargo run --release
```

### Environment Variables / 环境变量配置

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RELAY_BIND_ADDR` | `0.0.0.0:8098` | Direct HTTP + WebSocket listen socket (`host:port`) |
| `RELAY_CRYPTO_STEP_TIMEOUT_MS` | `30000` | Deadline (ms) for automated crypto steps (`enc`, `enc2`, `init`, `take`, kong `pretake`) |
| `RELAY_TURN_DECISION_TIMEOUT_MS` | `30000` | Deadline (ms) for human decisions (`output` discard, `chi`/`peng`/`gang`/`show`/`pretake` pass) |
| `RELAY_SHOW_ACK_TIMEOUT_MS` | `8000` | Grace window (ms) after verified `show` before auto-finalizing without loser's `hu` |
| `RELAY_EMPTY_WAITING_TIMEOUT_MS` | `300000` | Timeout (ms) before retiring an unpaired 1-player waiting table |
| `RELAY_ACCOUNT_API_URL` | `http://127.0.0.1:8080` | Optional account API base URL for `gamePubkey` & `MJ` stake admission (`none` for standalone P2P mode) |
| `RELAY_SETTLEMENT_WEBHOOK_URL` | `http://127.0.0.1:8080/api/v1/majiang/encrypted_relay/settle` | Optional webhook receiving EIP-191 signed `SettlementVerdict` on match completion (`none` to disable) |
| `RELAY_BOT_ADMISSION_TOKEN_FILE` | *(unset)* | Optional shared token file allowing managed bots (`X-Majiang-Bot-Token`) to join waiting human tables |
| `RELAY_TTS_URL` | `http://127.0.0.1:8096/synthesize` | Optional local TTS endpoint for encrypted table chat voice synthesis (`none` to disable) |
| `RELAY_ARBITER_KEY_FILE` | *(ephemeral)* | Optional JSON/hex file path to persist the arbiter's `secp256k1` keypair |
| `RELAY_ARBITER_PRIVATE_KEY` | *(unset)* | Optional `0x...` hex private key override |
| `RELAY_ENFORCE_SIGNATURES` | `true` | Require valid player `gamePubkey` ECDSA signature on submitted rounds |
| `RELAY_RANDOMIZE_DEALER` | `true` | Randomly assign dealer (`player1` vs `player2`) when the second player joins |
| `RELAY_RIICHI_HULE_URL` | `http://127.0.0.1:18091/v1/hule` | Optional `majiang-core` endpoint for exact Riichi fu/yaku cross-scoring (`none` to use built-in Rust scorer only) |
| `RELAY_TEE_ATTESTATION_URL` | *(unset)* | Optional Phala `dstack` / TDX `tappd` quote endpoint |

---

## Direct Gameplay & Arbiter API Reference

### 1. Direct Encrypted Gameplay & WebSocket Endpoints (Frontend & Bot)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /ws/majiang` | Real-time WebSocket (`subscribe`, `subscribe_waiting`, `game_detail` push, `chat_subscribe`/`chat_send`/`chat_voice`) |
| `POST /api/v1/majiang/start_game` | Signed 2-player encrypted matchmaking by `(rule, stake)` or targeted `gameId` |
| `GET /api/v1/majiang/waiting` | List open 1-player encrypted tables awaiting an opponent |
| `GET /api/v1/majiang/games` | Paginated encrypted match list |
| `GET /api/v1/majiang/game/:id` | Single encrypted match metadata (`player1`, `player2`, `ruleCode`, `stake`, `startTime`, `endTime`) |
| `GET /api/v1/majiang/game/active/:player` | Active unfinished encrypted match for `player` (used for lobby resume) |
| `POST /api/v1/majiang/game_detail` | Submit, verify, and broadcast signed SRA round (`enc`, `enc2`, `init`, `pretake`, `take`, `output`, melds, `show`, `hu`) |
| `GET /api/v1/majiang/game_details/:gameId` | Full ordered round transcript for an encrypted match |
| `GET /api/v1/majiang/game_detail/:gameId/:round` | Fetch a single round by `(gameId, round)` |

### 2. Cryptographic Arbiter & TEE Attestation Endpoints

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Service health, arbiter Ethereum address & public key, active/waiting/finalized counters, timeout config |
| `GET /v1/attestation` | Arbiter public key binding (`reportDataHex`) + Intel TDX quote (`tdx-dstack` or `software-open-source`) |
| `GET /v1/games/:id` | Live turn timer snapshot (`expectedActor`, `timeoutKind`, `deadlineAtMs`, `remainingMs`, `expired`, `verdict`) |
| `POST /v1/games/:id/adjudicate` | Evaluate deadline immediately and emit signed `SettlementVerdict` if expired |
| `POST /v1/verify-transcript` | Stateless third-party audit of any complete encrypted match transcript |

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
