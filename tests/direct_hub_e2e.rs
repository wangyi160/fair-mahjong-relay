use axum::{extract::State, routing::post, Json, Router};
use fair_mahjong_relay::{
    api::{build_router, AppState},
    config::RelayConfig,
    crypto::secp::{verify_player_signature, ArbiterSigner, EthSignatureParts},
    http_client::{get_json_http, post_json_http},
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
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
