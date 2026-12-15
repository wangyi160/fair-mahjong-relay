use serde_json::Value;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Minimal zero-dependency async HTTP/1.1 JSON POST client over `tokio::net::TcpStream`
/// for local/enclave sidecars (`riichi-bot /v1/hule` and `dstack tappd` TEE quote endpoints).
pub async fn post_json_http(
    url: &str,
    payload: &Value,
    timeout_dur: Duration,
) -> Result<Value, String> {
    tokio::time::timeout(timeout_dur, post_json_inner(url, payload))
        .await
        .map_err(|_| "HTTP POST timed out".to_string())?
}

async fn post_json_inner(url: &str, payload: &Value) -> Result<Value, String> {
    let rest = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// sidecar endpoints are supported".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let connect_addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };

    let body_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let req_head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path,
        host_port,
        body_bytes.len()
    );

    let mut stream = TcpStream::connect(&connect_addr)
        .await
        .map_err(|e| format!("connect {}: {}", connect_addr, e))?;
    stream
        .write_all(req_head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&body_bytes)
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut raw_resp = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut raw_resp)
        .await
        .map_err(|e| e.to_string())?;

    let header_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head_str = String::from_utf8_lossy(&raw_resp[..header_end]);
    let status_line = head_str.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP status {}", status_code));
    }

    let is_chunked = head_str.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    });
    let body_slice = &raw_resp[header_end + 4..];
    let decoded = if is_chunked {
        decode_chunked(body_slice)?
    } else {
        body_slice.to_vec()
    };

    serde_json::from_slice(&decoded).map_err(|e| format!("invalid JSON response: {}", e))
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_hex = String::from_utf8_lossy(&input[..crlf]);
        let clean_hex = size_hex.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(clean_hex, 16).map_err(|_| "bad chunk size".to_string())?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("truncated HTTP chunk".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}
