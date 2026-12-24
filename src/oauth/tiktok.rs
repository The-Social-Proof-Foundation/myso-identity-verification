// Copyright (c) The Social Proof Foundation, LLC.
// SPDX-License-Identifier: Apache-2.0

//! TikTok Login Kit (web). Confidential client: the code is exchanged server-side with the
//! client secret, so web login uses no PKCE (TikTok documents PKCE only for desktop/mobile).

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ServiceError;

const TIKTOK_AUTH_URL: &str = "https://www.tiktok.com/v2/auth/authorize/";
const TIKTOK_TOKEN_URL: &str = "https://open.tiktokapis.com/v2/oauth/token/";
const TIKTOK_REVOKE_URL: &str = "https://open.tiktokapis.com/v2/oauth/revoke/";
/// Comma-separated per TikTok. `user.info.profile` (username) and `user.info.stats`
/// (follower_count) both need app review before they work outside sandbox.
pub const TIKTOK_SCOPES: &str = "user.info.basic,user.info.profile,user.info.stats";
const STATE_TTL_SECS: u64 = 600;
/// Distinguishes TikTok state JWTs from X / Facebook ones signed with the same secret.
const STATE_PROVIDER: &str = "tiktok";

#[derive(Debug, Serialize, Deserialize)]
pub struct TikTokOAuthStateClaims {
    pub wallet_address: String,
    pub provider: String,
    pub exp: u64,
    /// App URL the result page returns to (validated at connect time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TikTokTokenResponse {
    pub access_token: String,
    pub open_id: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub expires_in: Option<u64>,
    pub refresh_token: String,
    #[serde(default)]
    pub refresh_expires_in: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct TikTokTokenError {
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
    #[serde(default)]
    log_id: String,
}

pub struct TikTokOAuthClient {
    client_key: String,
    client_secret: String,
    callback_url: String,
    state_secret: String,
    http: reqwest::Client,
}

impl TikTokOAuthClient {
    pub fn new(
        client_key: String,
        client_secret: String,
        callback_url: String,
        state_secret: String,
        http: reqwest::Client,
    ) -> Self {
        Self {
            client_key,
            client_secret,
            callback_url,
            state_secret,
            http,
        }
    }

    pub fn client_secret(&self) -> &str {
        &self.client_secret
    }

    pub fn build_authorize_url(
        &self,
        wallet_address: &str,
        return_to: Option<String>,
    ) -> Result<String, ServiceError> {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + STATE_TTL_SECS;
        let state_jwt = encode(
            &Header::default(),
            &TikTokOAuthStateClaims {
                wallet_address: wallet_address.to_lowercase(),
                provider: STATE_PROVIDER.to_string(),
                exp,
                return_to,
            },
            &EncodingKey::from_secret(self.state_secret.as_bytes()),
        )
        .map_err(|e| ServiceError::Internal(e.into()))?;
        build_tiktok_authorize_url(&self.client_key, &self.callback_url, &state_jwt)
    }

    pub fn decode_state(&self, state: &str) -> Result<TikTokOAuthStateClaims, ServiceError> {
        let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
        validation.validate_exp = true;
        let claims = decode::<TikTokOAuthStateClaims>(
            state,
            &DecodingKey::from_secret(self.state_secret.as_bytes()),
            &validation,
        )
        .map_err(|e| ServiceError::bad_request(format!("invalid oauth state: {e}")))?
        .claims;
        if claims.provider != STATE_PROVIDER {
            return Err(ServiceError::bad_request("oauth state is not for TikTok"));
        }
        Ok(claims)
    }

    pub async fn exchange_code(&self, code: &str) -> Result<TikTokTokenResponse, ServiceError> {
        self.token_request(&[
            ("client_key", self.client_key.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", self.callback_url.as_str()),
        ])
        .await
    }

    /// TikTok rotates the refresh token on every refresh; callers must store the new one.
    pub async fn refresh_access_token(
        &self,
        refresh_token: &str,
    ) -> Result<TikTokTokenResponse, ServiceError> {
        self.token_request(&[
            ("client_key", self.client_key.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await
    }

    pub async fn revoke(&self, access_token: &str) -> Result<(), ServiceError> {
        let resp = self
            .http
            .post(TIKTOK_REVOKE_URL)
            .form(&[
                ("client_key", self.client_key.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("token", access_token),
            ])
            .send()
            .await
            .map_err(|e| ServiceError::Upstream(format!("tiktok revoke failed: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ServiceError::Upstream(format!(
                "tiktok revoke error: {body}"
            )));
        }
        Ok(())
    }

    async fn token_request(
        &self,
        params: &[(&str, &str)],
    ) -> Result<TikTokTokenResponse, ServiceError> {
        let resp = self
            .http
            .post(TIKTOK_TOKEN_URL)
            .header("Cache-Control", "no-cache")
            .form(params)
            .send()
            .await
            .map_err(|e| ServiceError::Upstream(format!("tiktok token request failed: {e}")))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        parse_token_response(status.is_success(), &body)
    }
}

/// TikTok can answer 200 with an `error` body, so the body decides, not only the status.
fn parse_token_response(ok_status: bool, body: &str) -> Result<TikTokTokenResponse, ServiceError> {
    if let Ok(err) = serde_json::from_str::<TikTokTokenError>(body) {
        if !err.error.is_empty() {
            return Err(ServiceError::Upstream(format!(
                "tiktok token error: {} — {} (log_id {})",
                err.error, err.error_description, err.log_id
            )));
        }
    }
    if !ok_status {
        return Err(ServiceError::Upstream(format!(
            "tiktok token error: {body}"
        )));
    }
    serde_json::from_str(body)
        .map_err(|e| ServiceError::Upstream(format!("tiktok token parse failed: {e}")))
}

pub fn build_tiktok_authorize_url(
    client_key: &str,
    callback_url: &str,
    state: &str,
) -> Result<String, ServiceError> {
    let mut url = Url::parse(TIKTOK_AUTH_URL).map_err(|e| ServiceError::Internal(e.into()))?;
    url.query_pairs_mut()
        .append_pair("client_key", client_key)
        .append_pair("response_type", "code")
        .append_pair("scope", TIKTOK_SCOPES)
        .append_pair("redirect_uri", callback_url)
        .append_pair("state", state);
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> TikTokOAuthClient {
        TikTokOAuthClient::new(
            "ck".into(),
            "cs".into(),
            "https://id.example/oauth/tiktok/callback".into(),
            "state-secret-at-least-32-bytes-long!!".into(),
            reqwest::Client::new(),
        )
    }

    #[test]
    fn authorize_url_has_client_key_scopes_and_state() {
        let url = Url::parse(&client().build_authorize_url("0xABC", None).unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["client_key"], "ck");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["scope"], TIKTOK_SCOPES);
        assert_eq!(
            q["redirect_uri"],
            "https://id.example/oauth/tiktok/callback"
        );
        assert!(!q.contains_key("code_challenge"));
        let claims = client().decode_state(&q["state"]).unwrap();
        assert_eq!(claims.wallet_address, "0xabc");
    }

    #[test]
    fn state_from_another_provider_is_rejected() {
        let c = client();
        let jwt = encode(
            &Header::default(),
            &TikTokOAuthStateClaims {
                wallet_address: "0xabc".into(),
                provider: "facebook".into(),
                exp: u64::MAX / 2,
                return_to: None,
            },
            &EncodingKey::from_secret(c.state_secret.as_bytes()),
        )
        .unwrap();
        assert!(c.decode_state(&jwt).is_err());
    }

    #[test]
    fn token_response_parses_success_and_error_bodies() {
        let ok = parse_token_response(
            true,
            r#"{"access_token":"act","expires_in":86400,"open_id":"oid","refresh_expires_in":31536000,"refresh_token":"rft","scope":"user.info.basic","token_type":"Bearer"}"#,
        )
        .unwrap();
        assert_eq!(ok.open_id, "oid");
        assert_eq!(ok.refresh_token, "rft");

        let err = parse_token_response(
            true,
            r#"{"error":"invalid_grant","error_description":"Authorization code is expired.","log_id":"L1"}"#,
        )
        .unwrap_err();
        assert!(matches!(err, ServiceError::Upstream(m) if m.contains("invalid_grant")));
    }
}
