// Copyright (c) The Social Proof Foundation, LLC.
// SPDX-License-Identifier: Apache-2.0

//! TikTok grants and the TikTok account ↔ wallet binding.
//!
//! The Verified TikTok badge is a plain `platform::mint_ecosystem_badge` (no on-chain subject),
//! so "one TikTok account per wallet" is enforced here: `tiktok_owner:<open_id>` is claimed
//! with SET NX and never expires. The binding outlives token deletion (deauthorization), because
//! the soulbound badge stays in the wallet. Redis must run with persistence.

use chrono::{DateTime, Duration, Utc};
use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};

use crate::error::ServiceError;
use crate::state::AppState;
use crate::x_tokens::{decrypt_token, encrypt_token};

const TOKEN_PREFIX: &str = "tiktok_tokens:";
const OWNER_PREFIX: &str = "tiktok_owner:";
const WALLET_PREFIX: &str = "tiktok_wallet:";
/// Current TikTok username → wallet, refreshed on every user/info read (usernames can change).
const USERNAME_PREFIX: &str = "tiktok_username:";
const TOKEN_REFRESH_BUFFER_SECS: i64 = 60;
const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TikTokTokenRecord {
    pub access_token: String,
    pub refresh_token_encrypted: String,
    pub expires_at: DateTime<Utc>,
    pub open_id: String,
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

pub struct TikTokTokenStore;

#[derive(Debug, PartialEq, Eq)]
pub enum BindOutcome {
    Bound,
    AccountTaken,
    WalletHasOtherAccount,
}

impl TikTokTokenStore {
    fn token_key(wallet: &str) -> String {
        format!("{TOKEN_PREFIX}{}", wallet.to_lowercase())
    }

    fn owner_key(open_id: &str) -> String {
        format!("{OWNER_PREFIX}{open_id}")
    }

    fn wallet_key(wallet: &str) -> String {
        format!("{WALLET_PREFIX}{}", wallet.to_lowercase())
    }

    fn username_key(username: &str) -> String {
        format!(
            "{USERNAME_PREFIX}{}",
            crate::tiktok_api::canonical_tiktok_username(username)
        )
    }

    /// Wallet whose verified TikTok account currently has `username` (as last read from TikTok).
    pub async fn wallet_for_username(
        redis: &mut ConnectionManager,
        username: &str,
    ) -> Result<Option<String>, ServiceError> {
        redis
            .get(Self::username_key(username))
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis get tiktok username failed: {e}")))
    }

    pub async fn save(
        redis: &mut ConnectionManager,
        wallet: &str,
        encryption_secret: &str,
        access_token: &str,
        refresh_token: &str,
        expires_in_secs: Option<u64>,
        open_id: &str,
        username: &str,
        display_name: Option<&str>,
    ) -> Result<(), ServiceError> {
        let ttl = expires_in_secs.map_or(DEFAULT_ACCESS_TOKEN_TTL_SECS, |s| s as i64);
        let record = TikTokTokenRecord {
            access_token: access_token.to_string(),
            refresh_token_encrypted: encrypt_token(refresh_token, encryption_secret)?,
            expires_at: Utc::now() + Duration::seconds(ttl),
            open_id: open_id.to_string(),
            username: username.to_string(),
            display_name: display_name.map(str::to_string),
        };
        let payload =
            serde_json::to_string(&record).map_err(|e| ServiceError::Internal(e.into()))?;
        redis
            .set::<_, _, ()>(Self::token_key(wallet), payload)
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis set tiktok token failed: {e}")))
    }

    /// Point `username` at `wallet` and drop the wallet's old username if it changed.
    async fn index_username(
        redis: &mut ConnectionManager,
        wallet: &str,
        previous: Option<String>,
        username: &str,
    ) -> Result<(), ServiceError> {
        let wallet = wallet.to_lowercase();
        if let Some(old) =
            previous.filter(|old| Self::username_key(old) != Self::username_key(username))
        {
            if Self::wallet_for_username(redis, &old).await?.as_deref() == Some(wallet.as_str()) {
                redis
                    .del::<_, ()>(Self::username_key(&old))
                    .await
                    .map_err(|e| {
                        ServiceError::Upstream(format!("redis del tiktok username failed: {e}"))
                    })?;
            }
        }
        redis
            .set::<_, _, ()>(Self::username_key(username), &wallet)
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis set tiktok username failed: {e}")))
    }

    pub async fn get(
        redis: &mut ConnectionManager,
        wallet: &str,
    ) -> Result<Option<TikTokTokenRecord>, ServiceError> {
        let raw: Option<String> = redis
            .get(Self::token_key(wallet))
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis get tiktok token failed: {e}")))?;
        raw.map(|s| {
            serde_json::from_str(&s)
                .map_err(|e| ServiceError::Upstream(format!("tiktok token parse: {e}")))
        })
        .transpose()
    }

    pub async fn delete_tokens(
        redis: &mut ConnectionManager,
        wallet: &str,
    ) -> Result<(), ServiceError> {
        redis
            .del::<_, ()>(Self::token_key(wallet))
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis del tiktok token failed: {e}")))
    }

    pub async fn wallet_for_account(
        redis: &mut ConnectionManager,
        open_id: &str,
    ) -> Result<Option<String>, ServiceError> {
        redis
            .get(Self::owner_key(open_id))
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis get tiktok owner failed: {e}")))
    }

    pub async fn account_for_wallet(
        redis: &mut ConnectionManager,
        wallet: &str,
    ) -> Result<Option<String>, ServiceError> {
        redis
            .get(Self::wallet_key(wallet))
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis get tiktok wallet failed: {e}")))
    }

    /// Bind `open_id` to `wallet`. Re-binding the same pair is a no-op `Bound`.
    pub async fn bind(
        redis: &mut ConnectionManager,
        wallet: &str,
        open_id: &str,
    ) -> Result<BindOutcome, ServiceError> {
        let wallet = wallet.to_lowercase();
        if let Some(existing) = Self::account_for_wallet(redis, &wallet).await? {
            if existing != open_id {
                return Ok(BindOutcome::WalletHasOtherAccount);
            }
        }
        let claimed: bool = redis::cmd("SET")
            .arg(Self::owner_key(open_id))
            .arg(&wallet)
            .arg("NX")
            .query_async::<Option<String>>(redis)
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis claim tiktok owner failed: {e}")))?
            .is_some();
        if !claimed {
            let owner = Self::wallet_for_account(redis, open_id).await?;
            if owner.as_deref() != Some(wallet.as_str()) {
                return Ok(BindOutcome::AccountTaken);
            }
        }
        redis
            .set::<_, _, ()>(Self::wallet_key(&wallet), open_id)
            .await
            .map_err(|e| ServiceError::Upstream(format!("redis set tiktok wallet failed: {e}")))?;
        Ok(BindOutcome::Bound)
    }

    pub async fn get_valid_access_token(
        state: &AppState,
        wallet: &str,
    ) -> Result<String, ServiceError> {
        let oauth = state
            .tiktok_oauth
            .as_ref()
            .ok_or_else(|| ServiceError::Upstream("TikTok Login is not configured".into()))?;
        let mut redis = state.redis.clone();
        let Some(record) = Self::get(&mut redis, wallet).await? else {
            return Err(ServiceError::not_found(
                "TikTok account not connected — start POST /oauth/tiktok/connect",
            ));
        };
        if Utc::now() + Duration::seconds(TOKEN_REFRESH_BUFFER_SECS) < record.expires_at {
            return Ok(record.access_token);
        }
        let refresh = decrypt_token(
            &record.refresh_token_encrypted,
            &state.config.oauth_state_secret,
        )?;
        let resp = oauth.refresh_access_token(&refresh).await?;
        Self::save(
            &mut redis,
            wallet,
            &state.config.oauth_state_secret,
            &resp.access_token,
            &resp.refresh_token,
            resp.expires_in,
            &record.open_id,
            &record.username,
            record.display_name.as_deref(),
        )
        .await?;
        Ok(resp.access_token)
    }
}
