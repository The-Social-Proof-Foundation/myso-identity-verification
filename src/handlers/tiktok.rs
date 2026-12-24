// Copyright (c) The Social Proof Foundation, LLC.
// SPDX-License-Identifier: Apache-2.0

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::dripdrop::SocialAccountMetrics;
use crate::error::ServiceError;
use crate::handlers::oauth::{
    app_return_url, callback_html_page_returning, validate_return_to, wants_json, CallbackQuery,
    ConnectRequest, ConnectResponse,
};
use crate::handlers::verification::VerificationQuery;
use crate::indexer::IndexerClient;
use crate::oauth::tiktok::TikTokOAuthClient;
use crate::relayer::{BadgeMintError, VERIFIED_TIKTOK_BADGE};
use crate::state::AppState;
use crate::tiktok_api::TikTokUser;
use crate::tiktok_tokens::{BindOutcome, TikTokTokenStore};
use crate::tiktok_webhook::{self, TikTokWebhookEvent, EVENT_AUTHORIZATION_REMOVED};

pub const PROVIDER_TIKTOK: &str = "tiktok";

#[derive(Debug, Serialize)]
pub struct TikTokVerificationResponse {
    pub verified_tiktok_account: bool,
    pub connected: bool,
    pub tiktok_username: Option<String>,
    pub tiktok_display_name: Option<String>,
}

fn tiktok_oauth(state: &AppState) -> Result<&TikTokOAuthClient, ServiceError> {
    state.tiktok_oauth.as_deref().ok_or_else(|| {
        ServiceError::Upstream(
            "TikTok Login is not configured — set TIKTOK_CLIENT_KEY, TIKTOK_CLIENT_SECRET, TIKTOK_CALLBACK_URL"
                .into(),
        )
    })
}

/// `POST /oauth/tiktok/connect` — returns the TikTok authorize URL for the session wallet.
pub async fn tiktok_connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ConnectResponse>, ServiceError> {
    let oauth = tiktok_oauth(&state)?;
    let session = state.sessions.validate_headers(&headers).await?;
    // The body is optional (older clients send none or `{}`).
    let request: ConnectRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ConnectRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ServiceError::bad_request(format!("invalid connect body: {e}")))?
    };
    let return_to = validate_return_to(&state.config.app_return_schemes, request.return_to.as_deref())?;
    let authorize_url = oauth.build_authorize_url(&session.wallet_address, return_to)?;
    Ok(Json(ConnectResponse { authorize_url }))
}

/// `GET /oauth/tiktok/callback` — exchange the code, bind the account, report followers and mint
/// the Verified TikTok badge.
pub async fn tiktok_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    // Read before the exchange so a failed one can still send the browser back to the app.
    let return_to = tiktok_oauth(&state)
        .ok()
        .zip(query.state.as_deref())
        .and_then(|(oauth, s)| oauth.decode_state(s).ok())
        .and_then(|claims| claims.return_to);
    let return_to = return_to.as_deref();
    match tiktok_callback_inner(&state, query).await {
        Ok(body) => callback_response(&headers, StatusCode::OK, body, return_to),
        Err(err) => {
            let status = err.status_code();
            callback_response(
                &headers,
                status,
                serde_json::json!({ "error": err.message() }),
                return_to,
            )
        }
    }
}

fn parse_callback(query: &CallbackQuery) -> Result<(String, String), ServiceError> {
    if let Some(error) = &query.error {
        let detail = query.error_description.as_deref().unwrap_or("");
        return Err(ServiceError::bad_request(if detail.is_empty() {
            format!("tiktok oauth denied: {error}")
        } else {
            format!("tiktok oauth denied: {error} — {detail}")
        }));
    }
    let code = query.code.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
        ServiceError::bad_request(
            "missing authorization code — start from POST /oauth/tiktok/connect and approve the TikTok app",
        )
    })?;
    let state = query
        .state
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServiceError::bad_request("missing oauth state"))?;
    Ok((code.to_string(), state.to_string()))
}

async fn tiktok_callback_inner(
    state: &AppState,
    query: CallbackQuery,
) -> Result<serde_json::Value, ServiceError> {
    let oauth = tiktok_oauth(state)?;
    let (code, state_jwt) = parse_callback(&query)?;
    let claims = oauth.decode_state(&state_jwt)?;
    let wallet = claims.wallet_address;
    let token = oauth.exchange_code(&code).await?;
    let user = state.tiktok_api.get_user_info(&token.access_token).await?;
    if user.open_id != token.open_id {
        return Err(ServiceError::Upstream(
            "tiktok user/info open_id does not match the grant".into(),
        ));
    }
    let username = user.require_username()?;

    let mut redis = state.redis.clone();
    match TikTokTokenStore::bind(&mut redis, &wallet, &user.open_id).await? {
        BindOutcome::Bound => {}
        BindOutcome::AccountTaken => {
            return Err(ServiceError::conflict(format!(
                "TikTok account @{username} is already verified by another wallet"
            )))
        }
        BindOutcome::WalletHasOtherAccount => {
            return Err(ServiceError::conflict(
                "this wallet already verified a different TikTok account",
            ))
        }
    }
    TikTokTokenStore::save(
        &mut redis,
        &wallet,
        &state.config.oauth_state_secret,
        &token.access_token,
        &token.refresh_token,
        token.expires_in,
        &user.open_id,
        &username,
        user.display_name.as_deref(),
    )
    .await?;

    report_tiktok_metrics(state, &wallet, &user, &username);

    let tx_digest = mint_badge_if_missing(state, &wallet).await?;
    Ok(serde_json::json!({
        "status": "verified",
        "tx_digest": tx_digest,
        "tiktok_username": username,
        "followers_count": user.follower_count,
    }))
}

/// Mints the badge unless the wallet already holds it. `None` digest = already held.
async fn mint_badge_if_missing(
    state: &AppState,
    wallet: &str,
) -> Result<Option<String>, ServiceError> {
    if state
        .indexer
        .has_ecosystem_badge(wallet, VERIFIED_TIKTOK_BADGE)
        .await?
    {
        return Ok(None);
    }
    match state.relayer.mint_verified_tiktok(wallet).await {
        Ok(resp) => Ok(Some(resp.digest.to_string())),
        // The indexer can lag the chain; the registry is authoritative.
        Err(BadgeMintError::AlreadyIssued) => Ok(None),
        Err(e) => Err(ServiceError::Internal(e.into())),
    }
}

fn callback_response(
    headers: &HeaderMap,
    status: StatusCode,
    body: serde_json::Value,
    return_to: Option<&str>,
) -> Response {
    if wants_json(headers) {
        return (status, Json(body)).into_response();
    }
    let ok = status.is_success();
    let (heading, detail) = if ok {
        let username = body
            .get("tiktok_username")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        (
            "You’re verified on TikTok".to_string(),
            if username.is_empty() {
                "Your TikTok account is linked. Return to the app.".to_string()
            } else {
                format!("@{username} is linked. Return to the app.")
            },
        )
    } else {
        (
            "Verification failed".to_string(),
            body.get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Verification failed.")
                .to_string(),
        )
    };
    let title = if ok {
        "TikTok verification complete"
    } else {
        "TikTok verification failed"
    };
    let return_url = return_to.and_then(|r| app_return_url(r, "tiktok", ok, Some(&detail)));
    let mut response =
        callback_html_page_returning(title, &heading, &detail, ok, return_url.as_deref())
            .into_response();
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn push_tiktok_metrics(
    state: &AppState,
    wallet: &str,
    user: &TikTokUser,
    username: &str,
) -> Result<(), ServiceError> {
    let (Some(dripdrop), Some(followers)) = (state.dripdrop.as_ref(), user.follower_count) else {
        tracing::warn!(
            wallet,
            tiktok_username = username,
            followers = ?user.follower_count,
            "tiktok metrics not reported (dripdrop client or follower_count missing — is user.info.stats granted?)"
        );
        return Ok(());
    };
    dripdrop
        .report_social_metrics(SocialAccountMetrics {
            wallet_address: &wallet.to_lowercase(),
            provider: PROVIDER_TIKTOK,
            external_account_id: &user.open_id,
            handle: username,
            followers_count: followers,
        })
        .await
}

fn report_tiktok_metrics(state: &AppState, wallet: &str, user: &TikTokUser, username: &str) {
    let state = state.clone();
    let wallet = wallet.to_string();
    let user = user.clone();
    let username = username.to_string();
    tokio::spawn(async move {
        if let Err(err) = push_tiktok_metrics(&state, &wallet, &user, &username).await {
            tracing::warn!(error = %err, "tiktok metrics report to dripdrop failed");
        }
    });
}

/// `POST /verification/tiktok/metrics` — re-read the follower count with the wallet's own grant
/// and report it to DripDrop (Creator Partner claims need a recent count).
pub async fn refresh_tiktok_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServiceError> {
    let session = state.sessions.validate_headers(&headers).await?;
    let wallet = session.wallet_address.to_lowercase();
    let mut redis = state.redis.clone();
    let Some(record) = TikTokTokenStore::get(&mut redis, &wallet).await? else {
        return Err(ServiceError::not_found(
            "no TikTok account connected for this wallet",
        ));
    };
    let token = TikTokTokenStore::get_valid_access_token(&state, &wallet).await?;
    let user = state.tiktok_api.get_user_info(&token).await?;
    if user.open_id != record.open_id {
        return Err(ServiceError::conflict(
            "TikTok grant no longer matches the verified account",
        ));
    }
    let username = user.require_username()?;
    let followers = user.follower_count.ok_or_else(|| {
        ServiceError::Upstream(
            "TikTok returned no follower_count — user.info.stats not granted".into(),
        )
    })?;
    push_tiktok_metrics(&state, &wallet, &user, &username).await?;
    Ok(Json(serde_json::json!({
        "provider": PROVIDER_TIKTOK,
        "tiktok_username": username,
        "followers_count": followers,
    })))
}

/// `GET /verification/tiktok?address=` — badge from the indexer, handle from the stored grant.
pub async fn get_tiktok_verification(
    State(state): State<AppState>,
    Query(query): Query<VerificationQuery>,
) -> Result<Json<TikTokVerificationResponse>, ServiceError> {
    let badges = state.indexer.get_wallet_badges(&query.address).await?;
    let badge_id = IndexerClient::ecosystem_badge_id(VERIFIED_TIKTOK_BADGE);
    let verified = badges.iter().any(|b| b.badge_id == badge_id);
    let mut redis = state.redis.clone();
    let record = TikTokTokenStore::get(&mut redis, &query.address).await?;
    Ok(Json(TikTokVerificationResponse {
        verified_tiktok_account: verified,
        connected: record.is_some(),
        tiktok_username: record.as_ref().map(|r| r.username.clone()),
        tiktok_display_name: record.and_then(|r| r.display_name),
    }))
}

#[derive(Debug, serde::Deserialize)]
pub struct TikTokWalletQuery {
    pub username: String,
}

/// `GET /verification/tiktok/wallet?username=` — service-to-service (PoC oracle): the wallet
/// whose verified TikTok account currently has this username, if any.
pub async fn tiktok_wallet_for_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TikTokWalletQuery>,
) -> Result<Json<serde_json::Value>, ServiceError> {
    crate::handlers::poc_claim::require_service_secret(&state, &headers)?;
    let username = crate::tiktok_api::canonical_tiktok_username(&query.username);
    if username.is_empty() {
        return Err(ServiceError::bad_request("username is required"));
    }
    let mut redis = state.redis.clone();
    let wallet = TikTokTokenStore::wallet_for_username(&mut redis, &username).await?;
    let verified = match wallet.as_deref() {
        Some(w) => {
            state
                .indexer
                .has_ecosystem_badge(w, VERIFIED_TIKTOK_BADGE)
                .await?
        }
        None => false,
    };
    Ok(Json(serde_json::json!({
        "tiktok_username": username,
        "wallet": wallet.filter(|_| verified),
        "verified_tiktok_account": verified,
    })))
}

/// `POST /oauth/tiktok/disconnect` — revoke and forget the grant. The soulbound badge and the
/// account binding stay, so the account can't be re-verified by another wallet.
pub async fn tiktok_disconnect(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServiceError> {
    let oauth = tiktok_oauth(&state)?;
    let session = state.sessions.validate_headers(&headers).await?;
    let wallet = session.wallet_address.to_lowercase();
    let mut redis = state.redis.clone();
    if let Some(record) = TikTokTokenStore::get(&mut redis, &wallet).await? {
        if let Err(err) = oauth.revoke(&record.access_token).await {
            tracing::warn!(error = %err, wallet = %wallet, "tiktok revoke failed; deleting grant anyway");
        }
        TikTokTokenStore::delete_tokens(&mut redis, &wallet).await?;
    }
    Ok(Json(serde_json::json!({ "status": "disconnected" })))
}

/// `POST /tiktok/webhook` — on `authorization.removed` drop the stored grant (TikTok has
/// already revoked it).
pub async fn tiktok_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ServiceError> {
    let oauth = tiktok_oauth(&state)?;
    let signature = headers
        .get(tiktok_webhook::SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now = chrono::Utc::now().timestamp();
    if !tiktok_webhook::verify_signature(signature, &body, oauth.client_secret(), now) {
        return Err(ServiceError::unauthorized("invalid TikTok-Signature"));
    }
    let event: TikTokWebhookEvent = serde_json::from_slice(&body)
        .map_err(|e| ServiceError::bad_request(format!("invalid webhook body: {e}")))?;
    if event.event == EVENT_AUTHORIZATION_REMOVED && !event.user_openid.is_empty() {
        let mut redis = state.redis.clone();
        if let Some(wallet) =
            TikTokTokenStore::wallet_for_account(&mut redis, &event.user_openid).await?
        {
            TikTokTokenStore::delete_tokens(&mut redis, &wallet).await?;
            tracing::info!(wallet = %wallet, reason = %event.content, "tiktok authorization removed");
        }
    }
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(code: Option<&str>, state: Option<&str>, error: Option<&str>) -> CallbackQuery {
        CallbackQuery {
            code: code.map(str::to_string),
            state: state.map(str::to_string),
            error: error.map(str::to_string),
            error_description: None,
        }
    }

    #[test]
    fn callback_params() {
        assert_eq!(
            parse_callback(&query(Some("c"), Some("s"), None)).unwrap(),
            ("c".into(), "s".into())
        );
        assert!(matches!(
            parse_callback(&query(None, Some("s"), Some("access_denied"))).unwrap_err(),
            ServiceError::BadRequest(m) if m.contains("tiktok oauth denied: access_denied")
        ));
        assert!(parse_callback(&query(None, Some("s"), None)).is_err());
        assert!(parse_callback(&query(Some("c"), None, None)).is_err());
    }
}
