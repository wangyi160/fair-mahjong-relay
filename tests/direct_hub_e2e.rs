use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use fair_mahjong_relay::{
    api::{build_router, AppState},
    config::{required_margin_mj, RelayConfig},
    crypto::secp::{verify_player_signature, ArbiterSigner, EthSignatureParts},
    http_client::{get_json_http, post_json_http, post_json_http_status},
};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[tokio::test]
async fn direct_matchmaking_timeout_forfeit_and_signed_settlement_webhook() {
    // 1. Spin up a local mock ledger webhook server
    let received_webhooks: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let wh_store = received_webhooks.clone();
    let webhook_app = Router::new()
        .route(
            "/settle",
            post(
                |State(store): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    store.lock().await.push(body);
                    Json(json!({ "ok": true }))
                },
            ),
        )
        .with_state(wh_store);
    let wh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(wh_listener, webhook_app).await;
    });

    // 2. Spin up fair-mahjong-relay with standalone signatures & 1-second crypto timeout
    let arbiter = ArbiterSigner::generate();
    let arbiter_addr = arbiter.address_hex().to_string();
    let cfg = RelayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        crypto_step_timeout_ms: 1_000,
        turn_decision_timeout_ms: 2_000,
        show_ack_timeout_ms: 1_000,
        empty_waiting_timeout_ms: 60_000,
        riichi_hule_url: None,
        account_api_url: None,
        settlement_webhook_url: Some(format!("http://{}/settle", wh_addr)),
        tts_url: None,
        bot_admission_token_file: None,
        bot_admission_token: Some("0123456789abcdef0123456789abcdef".to_string()),
        arbiter_key_file: None,
        arbiter_private_key_env: None,
        tee_attestation_url: None,
        enforce_player_signatures: true,
        randomize_dealer: false,
    };

    let state = AppState::new(cfg, arbiter);
    let hub = state.hub.clone();
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let base = format!("http://{}", relay_addr);
    tokio::spawn(async move {
        let _ = axum::serve(relay_listener, build_router(state)).await;
    });

    // 3. Player 1 creates an encrypted Liaoning table (stake = 10 MJ) directly on the relay
    let p1 = ArbiterSigner::generate();
    let p2 = ArbiterSigner::generate();

    let p1_msg = json!({
        "player": p1.pubkey_hex(),
        "rule": "liaoning",
        "stake": 10,
        "timestamp": 1700000000000u64,
    })
    .to_string();
    let p1_sig = p1.sign_fast_utf16(&p1_msg).unwrap();

    // Spawn P2 joining right after P1 opens the waiting seat
    let base_p2 = base.clone();
    let p2_join = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (_, waiting) = get_json_http(
            &format!("{}/api/v1/majiang/waiting", base_p2),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let arr = waiting.as_array().expect("waiting array");
        assert_eq!(arr.len(), 1);
        let gid = arr[0]["id"].as_u64().unwrap();

        let p2_msg = json!({
            "player": p2.pubkey_hex(),
            "rule": "liaoning",
            "stake": 10,
            "gameId": gid,
            "timestamp": 1700000000100u64,
        })
        .to_string();
        let p2_sig = p2.sign_fast_utf16(&p2_msg).unwrap();
        post_json_http(
            &format!("{}/api/v1/majiang/start_game", base_p2),
            &json!({
                "player": p2.pubkey_hex(),
                "rule": "liaoning",
                "stake": 10,
                "gameId": gid,
                "msg": p2_msg,
                "signature": p2_sig,
            }),
            Duration::from_secs(3),
        )
        .await
        .unwrap()
    });

    let p1_game = post_json_http(
        &format!("{}/api/v1/majiang/start_game", base),
        &json!({
            "player": p1.pubkey_hex(),
            "rule": "liaoning",
            "stake": 10,
            "msg": p1_msg,
            "signature": p1_sig,
        }),
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    let p2_game = p2_join.await.unwrap();

    let gid = p1_game["id"].as_u64().unwrap();
    assert_eq!(gid, p2_game["id"].as_u64().unwrap());
    assert!(
        p1_game["player2"].as_str().is_some(),
        "P1 first call returned paired game immediately"
    );

    // 4. Verify active game lookup works while match is live
    let (st_active, active_body) = get_json_http(
        &format!("{}/api/v1/majiang/game/active/{}", base, p1.pubkey_hex()),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_active, 200);
    assert_eq!(active_body["id"].as_u64(), Some(gid));

    // 5. Simulate P1 stalling past the 1,000ms crypto_step_timeout_ms without sending `enc`
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    hub.run_watchdog_tick().await;

    // 6. Confirm active game is now retired (404), `timeout_forfeit` detail is recorded,
    //    and signed EIP-191 settlement webhook was delivered!
    let (st_after, _) = get_json_http(
        &format!("{}/api/v1/majiang/game/active/{}", base, p1.pubkey_hex()),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_after, 404);

    let (_, details_page) = get_json_http(
        &format!("{}/api/v1/majiang/game_details/{}", base, gid),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let details = details_page["content"].as_array().unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0]["action"].as_str(), Some("timeout_forfeit"));

    let hooks = received_webhooks.lock().await;
    assert_eq!(hooks.len(), 1);
    let verdict = &hooks[0]["verdict"];
    assert_eq!(verdict["verdictKind"].as_str(), Some("TIMEOUT_FORFEIT"));
    assert_eq!(verdict["payoutMj"].as_u64(), Some(30)); // Liaoning min win 1 * 3x * 10 MJ stake = 30 MJ
    let att = &verdict["attestation"];
    let att_msg = att["message"].as_str().unwrap();
    let att_parts = EthSignatureParts {
        r: att["r"].as_str().unwrap().to_string(),
        s: att["s"].as_str().unwrap().to_string(),
        v: att["v"].as_u64().unwrap() as u8,
    };
    assert!(verify_player_signature(att_msg, &arbiter_addr, &att_parts));
}

#[tokio::test]
async fn direct_matchmaking_enforces_16x_margin_escrow_concurrent_deduction_and_refund() {
    let default_cfg = RelayConfig::default();
    assert_eq!(default_cfg.crypto_step_timeout_ms, 30_000);
    assert_eq!(default_cfg.turn_decision_timeout_ms, 30_000);
    assert_eq!(required_margin_mj(1), 16);
    assert_eq!(required_margin_mj(10), 160);

    #[derive(Default)]
    struct MockLedger {
        balances: HashMap<String, i64>,
        escrows: HashMap<(u64, String), i64>,
        arbiter_addr: String,
    }

    let arbiter = ArbiterSigner::generate();
    let p1 = ArbiterSigner::generate();
    let p1_pk = p1.pubkey_hex().to_string();

    let ledger = Arc::new(Mutex::new(MockLedger {
        balances: HashMap::from([(p1_pk.clone(), 25)]),
        escrows: HashMap::new(),
        arbiter_addr: arbiter.address_hex().to_string(),
    }));

    let ledger_app = Router::new()
        .route(
            "/api/v1/majiang/account/:pubkey",
            get(
                |Path(pk): Path<String>, State(st): State<Arc<Mutex<MockLedger>>>| async move {
                    let guard = st.lock().await;
                    let bal = guard.balances.get(&pk).copied().unwrap_or(0);
                    Json(json!({
                        "pubkey": pk,
                        "gamePubkey": pk,
                        "player": "Tester",
                        "valueBalance": bal,
                    }))
                },
            ),
        )
        .route(
            "/api/v1/majiang/encrypted_relay/escrow/lock",
            post(
                |State(st): State<Arc<Mutex<MockLedger>>>, Json(body): Json<Value>| async move {
                    let mut guard = st.lock().await;
                    let gid = body["gameId"].as_u64().unwrap();
                    let player = body["player"].as_str().unwrap().to_string();
                    let margin = body["marginMj"].as_i64().unwrap();
                    let att = &body["attestation"];
                    let att_msg = att["message"].as_str().unwrap();
                    let parts = EthSignatureParts {
                        r: att["r"].as_str().unwrap().to_string(),
                        s: att["s"].as_str().unwrap().to_string(),
                        v: att["v"].as_u64().unwrap() as u8,
                    };
                    assert!(verify_player_signature(att_msg, &guard.arbiter_addr, &parts));

                    if let Some(&already) = guard.escrows.get(&(gid, player.clone())) {
                        let avail = guard.balances.get(&player).copied().unwrap_or(0);
                        return (
                            StatusCode::OK,
                            Json(json!({ "ok": true, "lockedMarginMj": already, "availableMj": avail })),
                        );
                    }
                    let avail = guard.balances.get(&player).copied().unwrap_or(0);
                    if avail < margin {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "ok": false,
                                "message": format!("MJ 保证金不足：需锁定 {} MJ，当前可用 {} MJ", margin, avail),
                            })),
                        );
                    }
                    guard.balances.insert(player.clone(), avail - margin);
                    guard.escrows.insert((gid, player), margin);
                    (
                        StatusCode::OK,
                        Json(json!({ "ok": true, "lockedMarginMj": margin, "availableMj": avail - margin })),
                    )
                },
            ),
        )
        .route(
            "/api/v1/majiang/encrypted_relay/escrow/release",
            post(
                |State(st): State<Arc<Mutex<MockLedger>>>, Json(body): Json<Value>| async move {
                    let mut guard = st.lock().await;
                    let gid = body["gameId"].as_u64().unwrap();
                    let att = &body["attestation"];
                    let att_msg = att["message"].as_str().unwrap();
                    let parts = EthSignatureParts {
                        r: att["r"].as_str().unwrap().to_string(),
                        s: att["s"].as_str().unwrap().to_string(),
                        v: att["v"].as_u64().unwrap() as u8,
                    };
                    assert!(verify_player_signature(att_msg, &guard.arbiter_addr, &parts));
                    let keys: Vec<(u64, String)> = guard
                        .escrows
                        .keys()
                        .filter(|(g, _)| *g == gid)
                        .cloned()
                        .collect();
                    for k in keys {
                        if let Some(m) = guard.escrows.remove(&k) {
                            *guard.balances.entry(k.1).or_insert(0) += m;
                        }
                    }
                    Json(json!({ "ok": true }))
                },
            ),
        )
        .with_state(ledger.clone());

    let ledger_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ledger_addr = ledger_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ledger_listener, ledger_app).await;
    });

    let cfg = RelayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        crypto_step_timeout_ms: 30_000,
        turn_decision_timeout_ms: 30_000,
        show_ack_timeout_ms: 8_000,
        empty_waiting_timeout_ms: 3_500,
        riichi_hule_url: None,
        account_api_url: Some(format!("http://{}", ledger_addr)),
        settlement_webhook_url: None,
        tts_url: None,
        bot_admission_token_file: None,
        bot_admission_token: None,
        arbiter_key_file: None,
        arbiter_private_key_env: None,
        tee_attestation_url: None,
        enforce_player_signatures: true,
        randomize_dealer: false,
    };

    let state = AppState::new(cfg, arbiter);
    let hub = state.hub.clone();
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let base = format!("http://{}", relay_addr);
    tokio::spawn(async move {
        let _ = axum::serve(relay_listener, build_router(state)).await;
    });

    // 1. Start 1x Liaoning match with 25 MJ -> locks 16 MJ, leaving 9 MJ available
    let m1 = json!({
        "player": p1_pk,
        "rule": "liaoning",
        "stake": 1,
        "timestamp": 1700000001000u64,
    })
    .to_string();
    let s1 = p1.sign_fast_utf16(&m1).unwrap();
    let (st1, g1) = post_json_http_status(
        &format!("{}/api/v1/majiang/start_game", base),
        &json!({ "player": p1_pk, "rule": "liaoning", "stake": 1, "msg": m1, "signature": s1 }),
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    assert_eq!(st1, 200);
    assert_eq!(ledger.lock().await.balances.get(&p1_pk).copied(), Some(9));

    // 2. Starting another concurrent 1x match (`dazhong`) with only 9 MJ remaining must be rejected!
    let m2 = json!({
        "player": p1_pk,
        "rule": "dazhong",
        "stake": 1,
        "timestamp": 1700000001100u64,
    })
    .to_string();
    let s2 = p1.sign_fast_utf16(&m2).unwrap();
    let (st2, err2) = post_json_http_status(
        &format!("{}/api/v1/majiang/start_game", base),
        &json!({ "player": p1_pk, "rule": "dazhong", "stake": 1, "msg": m2, "signature": s2 }),
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    assert_eq!(st2, 400);
    assert!(err2["message"]
        .as_str()
        .unwrap_or("")
        .contains("MJ 保证金不足"));
    assert_eq!(ledger.lock().await.balances.get(&p1_pk).copied(), Some(9));

    // 3. Top up available MJ by +15 (to 24 MJ) -> concurrent 1x Dazhong match locks another 16 MJ (leaving 8 MJ)
    ledger.lock().await.balances.insert(p1_pk.clone(), 24);
    let (st3, g3) = post_json_http_status(
        &format!("{}/api/v1/majiang/start_game", base),
        &json!({ "player": p1_pk, "rule": "dazhong", "stake": 1, "msg": m2, "signature": s2 }),
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    assert_eq!(st3, 200);
    assert_ne!(g1["id"].as_u64(), g3["id"].as_u64());
    assert_eq!(ledger.lock().await.balances.get(&p1_pk).copied(), Some(8));

    // 4. Waiting timeout refunds both unpaired 16 MJ margins (8 + 16 + 16 = 40 MJ)
    tokio::time::sleep(Duration::from_millis(3_600)).await;
    hub.run_watchdog_tick().await;
    assert_eq!(ledger.lock().await.balances.get(&p1_pk).copied(), Some(40));
}
