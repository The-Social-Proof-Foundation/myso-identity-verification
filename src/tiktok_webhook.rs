// Copyright (c) The Social Proof Foundation, LLC.
// SPDX-License-Identifier: Apache-2.0

//! TikTok webhook signature + `authorization.removed` parsing.
//!
//! Signature header: `TikTok-Signature: t=<unix secs>,s=<hex hmac>`, where the HMAC-SHA256 key
//! is the app's client secret and the signed payload is `"<t>.<raw body>"`.

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

pub const SIGNATURE_HEADER: &str = "TikTok-Signature";
/// Reject deliveries older than this to limit replay.
pub const MAX_SIGNATURE_AGE_SECS: i64 = 300;
pub const EVENT_AUTHORIZATION_REMOVED: &str = "authorization.removed";

#[derive(Debug, Deserialize)]
pub struct TikTokWebhookEvent {
    #[serde(default)]
    pub client_key: String,
    pub event: String,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub user_openid: String,
    /// Serialized JSON, e.g. `{"reason":1}`.
    #[serde(default)]
    pub content: String,
}

/// Returns true when `header` is a fresh, valid signature of `body` under `secret`.
pub fn verify_signature(header: &str, body: &[u8], secret: &str, now_secs: i64) -> bool {
    let mut timestamp = None;
    let mut signature = None;
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => timestamp = v.parse::<i64>().ok(),
            Some(("s", v)) => signature = hex::decode(v).ok(),
            _ => {}
        }
    }
    let (Some(t), Some(sig)) = (timestamp, signature) else {
        return false;
    };
    if (now_secs - t).abs() > MAX_SIGNATURE_AGE_SECS {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(t.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(t: i64, body: &[u8], secret: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{t}.").as_bytes());
        mac.update(body);
        format!("t={t},s={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn accepts_valid_and_rejects_tampered_or_stale() {
        let body =
            br#"{"event":"authorization.removed","user_openid":"oid","content":"{\"reason\":1}"}"#;
        let header = sign(1_000, body, "secret");
        assert!(verify_signature(&header, body, "secret", 1_010));
        assert!(!verify_signature(&header, b"{}", "secret", 1_010));
        assert!(!verify_signature(&header, body, "other", 1_010));
        assert!(!verify_signature(
            &header,
            body,
            "secret",
            1_000 + MAX_SIGNATURE_AGE_SECS + 1
        ));
        assert!(!verify_signature("garbage", body, "secret", 1_000));
    }

    #[test]
    fn parses_authorization_removed() {
        let event: TikTokWebhookEvent = serde_json::from_str(
            r#"{"client_key":"ck","event":"authorization.removed","create_time":1615338610,"user_openid":"oid","content":"{\"reason\": 1 }"}"#,
        )
        .unwrap();
        assert_eq!(event.event, EVENT_AUTHORIZATION_REMOVED);
        assert_eq!(event.user_openid, "oid");
    }
}
