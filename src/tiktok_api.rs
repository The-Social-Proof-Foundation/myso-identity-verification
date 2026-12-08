// Copyright (c) The Social Proof Foundation, LLC.
// SPDX-License-Identifier: Apache-2.0

use reqwest::Client;
use serde::Deserialize;

use crate::error::ServiceError;

const USER_INFO_URL: &str = "https://open.tiktokapis.com/v2/user/info/";
/// basic: open_id, union_id, display_name · profile: username, is_verified · stats: counts.
const USER_INFO_FIELDS: &str =
    "open_id,union_id,display_name,username,is_verified,follower_count,likes_count,video_count";

#[derive(Debug, Clone, Deserialize)]
pub struct TikTokUser {
    pub open_id: String,
    #[serde(default)]
    pub union_id: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub is_verified: Option<bool>,
    #[serde(default)]
    pub follower_count: Option<u64>,
    #[serde(default)]
    pub likes_count: Option<u64>,
    #[serde(default)]
    pub video_count: Option<u64>,
}

impl TikTokUser {
    /// The username needs the `user.info.profile` scope; without it there's no handle to show
    /// or to match against creator content.
    pub fn require_username(&self) -> Result<String, ServiceError> {
        self.username
            .as_deref()
            .map(canonical_tiktok_username)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                ServiceError::Upstream(
                    "TikTok did not return a username — the user.info.profile scope must be granted"
                        .into(),
                )
            })
    }
}

pub fn canonical_tiktok_username(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_lowercase()
}

#[derive(Debug, Deserialize)]
struct UserInfoEnvelope {
    #[serde(default)]
    data: Option<UserInfoData>,
    #[serde(default)]
    error: Option<TikTokApiError>,
}

#[derive(Debug, Deserialize)]
struct UserInfoData {
    user: TikTokUser,
}

#[derive(Debug, Deserialize)]
struct TikTokApiError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    log_id: String,
}

pub struct TikTokApiClient {
    http: Client,
}

impl TikTokApiClient {
    pub fn new(http: Client) -> Self {
        Self { http }
    }

    pub async fn get_user_info(&self, access_token: &str) -> Result<TikTokUser, ServiceError> {
        let resp = self
            .http
            .get(USER_INFO_URL)
            .bearer_auth(access_token)
            .query(&[("fields", USER_INFO_FIELDS)])
            .send()
            .await
            .map_err(|e| ServiceError::Upstream(format!("tiktok user/info failed: {e}")))?;
        let body = resp.text().await.unwrap_or_default();
        parse_user_info(&body)
    }
}

/// Success is `error.code == "ok"` with `data.user`; anything else is an upstream error.
fn parse_user_info(body: &str) -> Result<TikTokUser, ServiceError> {
    let envelope: UserInfoEnvelope = serde_json::from_str(body)
        .map_err(|e| ServiceError::Upstream(format!("tiktok user/info parse: {e}: {body}")))?;
    if let Some(err) = envelope
        .error
        .as_ref()
        .filter(|e| !e.code.is_empty() && e.code != "ok")
    {
        return Err(ServiceError::Upstream(format!(
            "tiktok user/info error: {} — {} (log_id {})",
            err.code, err.message, err.log_id
        )));
    }
    envelope
        .data
        .map(|d| d.user)
        .ok_or_else(|| ServiceError::Upstream("tiktok user/info returned no user".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_with_stats() {
        let user = parse_user_info(
            r#"{"data":{"user":{"open_id":"oid","union_id":"uid","display_name":"Ada","username":"Ada.Codes","is_verified":true,"follower_count":120000,"likes_count":9,"video_count":3}},"error":{"code":"ok","message":"","log_id":"L"}}"#,
        )
        .unwrap();
        assert_eq!(user.open_id, "oid");
        assert_eq!(user.follower_count, Some(120_000));
        assert_eq!(user.require_username().unwrap(), "ada.codes");
    }

    #[test]
    fn missing_username_is_an_error() {
        let user = parse_user_info(r#"{"data":{"user":{"open_id":"oid"}},"error":{"code":"ok"}}"#)
            .unwrap();
        assert!(user.require_username().is_err());
        assert_eq!(user.follower_count, None);
    }

    #[test]
    fn api_error_is_surfaced() {
        let err = parse_user_info(
            r#"{"data":{},"error":{"code":"scope_not_authorized","message":"no stats","log_id":"L2"}}"#,
        )
        .unwrap_err();
        assert!(matches!(err, ServiceError::Upstream(m) if m.contains("scope_not_authorized")));
    }
}
