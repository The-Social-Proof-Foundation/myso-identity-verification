// Copyright (c) The Social Proof Foundation, LLC.
// SPDX-License-Identifier: Apache-2.0

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use url::Url;

use crate::error::ServiceError;
use crate::relayer::{BadgeMintError, VERIFIED_X_BADGE};
use crate::state::AppState;

#[derive(Debug, Default, Deserialize)]
pub struct ConnectRequest {
    /// Ignored: X and Facebook linking are wallet-keyed (the Verified X badge is minted into the
    /// session wallet). Kept so older clients that still send it don't fail to decode.
    #[serde(default)]
    pub profile_id: String,
    /// App URL (allowed scheme only) the result page sends the browser back to, so a mobile
    /// sign-in sheet can close itself.
    #[serde(default)]
    pub return_to: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct ConnectResponse {
    pub authorize_url: String,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct CallbackResponse {
    pub status: &'static str,
    pub tx_digest: String,
    pub x_username: String,
}

pub fn parse_callback_params(query: &CallbackQuery) -> Result<(String, String), ServiceError> {
    if let Some(error) = &query.error {
        let detail = query.error_description.as_deref().unwrap_or("");
        return Err(ServiceError::bad_request(format!(
            "x oauth denied: {error}{}",
            if detail.is_empty() {
                String::new()
            } else {
                format!(" — {detail}")
            }
        )));
    }

    let code = query
        .code
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ServiceError::bad_request(
                "missing authorization code — start from POST /oauth/x/connect and approve the X app",
            )
        })?;

    let state = query
        .state
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServiceError::bad_request("missing oauth state"))?;

    Ok((code.to_string(), state.to_string()))
}

pub(crate) fn wants_json(headers: &HeaderMap) -> bool {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let accepts_json = accept
        .split(',')
        .any(|part| part.trim().starts_with("application/json"));
    let accepts_html = accept
        .split(',')
        .any(|part| part.trim().starts_with("text/html"));
    accepts_json && !accepts_html
}

fn map_badge_mint_error(err: BadgeMintError, x_username: &str) -> ServiceError {
    match err {
        BadgeMintError::AlreadyIssued => {
            ServiceError::conflict("this wallet already has the Verified X badge")
        }
        BadgeMintError::XHandleTaken => ServiceError::conflict(format!(
            "X account @{x_username} is already verified by another wallet"
        )),
        BadgeMintError::WalletHasXHandle => ServiceError::conflict(
            "this wallet already verified a different X account — remove that badge first",
        ),
        BadgeMintError::Other(e) => ServiceError::Internal(e),
    }
}

fn escape_html(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

/// Checks a connect request's `return_to` against `APP_RETURN_SCHEMES`. Empty means none.
pub(crate) fn validate_return_to(
    allowed_schemes: &[String],
    raw: Option<&str>,
) -> Result<Option<String>, ServiceError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let url = Url::parse(raw).map_err(|_| ServiceError::bad_request("return_to is not a valid URL"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    if !allowed_schemes.iter().any(|allowed| *allowed == scheme) {
        return Err(ServiceError::bad_request(format!(
            "return_to scheme \"{scheme}\" is not allowed"
        )));
    }
    Ok(Some(url.to_string()))
}

/// The app URL for a finished callback: `return_to` plus `provider`, `status` and, on error,
/// `message`. `None` when `return_to` does not parse (it was validated at connect time).
pub(crate) fn app_return_url(
    return_to: &str,
    provider: &str,
    ok: bool,
    message: Option<&str>,
) -> Option<String> {
    let mut url = Url::parse(return_to).ok()?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("provider", provider);
        qp.append_pair("status", if ok { "ok" } else { "error" });
        if let (false, Some(message)) = (ok, message) {
            qp.append_pair("message", message);
        }
    }
    Some(url.to_string())
}

pub(crate) fn callback_html_page(title: &str, heading: &str, detail: &str, ok: bool) -> Html<String> {
    callback_html_page_returning(title, heading, detail, ok, None)
}

/// The result page. With `return_url` it also sends the browser back to the app at once
/// (meta refresh and script), keeping a link in case the browser blocks that.
pub(crate) fn callback_html_page_returning(
    title: &str,
    heading: &str,
    detail: &str,
    ok: bool,
    return_url: Option<&str>,
) -> Html<String> {
    let accent = if ok { "#22c55e" } else { "#ef4444" };
    let safe_title = escape_html(title);
    let safe_heading = escape_html(heading);
    let safe_detail = escape_html(detail);
    let (redirect_head, hint, redirect_script) = match return_url {
        Some(url) => {
            let safe_url = escape_html(url);
            let js_url = serde_json::to_string(url)
                .unwrap_or_else(|_| "\"\"".into())
                .replace('<', "\\u003c");
            (
                format!(r#"<meta http-equiv="refresh" content="0;url={safe_url}" />"#),
                format!(r#"<a class="hint" href="{safe_url}">Return to the app</a>"#),
                format!("<script>window.location.replace({js_url});</script>"),
            )
        }
        None => (
            String::new(),
            r#"<p class="hint">You can close this window and return to the app.</p>"#.to_string(),
            String::new(),
        ),
    };
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title}</title>
  {redirect_head}
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #0b0b0f; color: #f5f5f7; padding: 24px;
    }}
    main {{
      max-width: 420px; width: 100%; text-align: center;
      border: 1px solid #222; border-radius: 16px; padding: 28px 22px;
      background: #121218;
    }}
    .dot {{
      width: 12px; height: 12px; border-radius: 999px; background: {accent};
      display: inline-block; margin-bottom: 14px;
    }}
    h1 {{ font-size: 1.25rem; margin: 0 0 10px; font-weight: 650; }}
    p {{ margin: 0; line-height: 1.45; color: #b0b0b8; font-size: 0.95rem; }}
    .hint {{ display: block; margin-top: 18px; font-size: 0.85rem; color: #7d7d88; }}
    a.hint {{ color: #d6f59a; text-decoration: none; font-weight: 600; }}
  </style>
</head>
<body>
  <main>
    <span class="dot" aria-hidden="true"></span>
    <h1>{safe_heading}</h1>
    <p>{safe_detail}</p>
    {hint}
  </main>
  {redirect_script}
</body>
</html>"#
    ))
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

    let (heading, detail, ok) = if status.is_success() {
        let username = body
            .get("x_username")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        (
            "You’re verified on X".to_string(),
            if username.is_empty() {
                "Your X account is linked. Return to the app.".to_string()
            } else {
                format!("@{username} is linked. Return to the app.")
            },
            true,
        )
    } else {
        let err = body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Verification failed.");
        (
            "Verification failed".to_string(),
            err.to_string(),
            false,
        )
    };

    let return_url = return_to.and_then(|r| app_return_url(r, "x", ok, Some(&detail)));
    let mut response = callback_html_page_returning(
        if ok {
            "X verification complete"
        } else {
            "X verification failed"
        },
        &heading,
        &detail,
        ok,
        return_url.as_deref(),
    )
    .into_response();
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

pub async fn x_connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ConnectRequest>,
) -> Result<Json<ConnectResponse>, ServiceError> {
    let session = state.sessions.validate_headers(&headers).await?;
    let return_to = validate_return_to(&state.config.app_return_schemes, body.return_to.as_deref())?;
    // The badge is minted into the session wallet; a profile is not required.
    let (authorize_url, _verifier) = state
        .x_oauth
        .build_authorize_url(&session.wallet_address, return_to)?;

    Ok(Json(ConnectResponse { authorize_url }))
}

pub async fn x_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    // Read before the exchange so a failed one can still send the browser back to the app.
    let return_to = query
        .state
        .as_deref()
        .and_then(|s| state.x_oauth.decode_state(s).ok())
        .and_then(|claims| claims.return_to);
    let return_to = return_to.as_deref();
    match x_callback_inner(&state, query).await {
        Ok(body) => callback_response(&headers, StatusCode::OK, body, return_to),
        Err(err) => {
            let (status, message) = match &err {
                ServiceError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg.clone()),
                ServiceError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
                ServiceError::Conflict(msg) => (StatusCode::CONFLICT, msg.clone()),
                ServiceError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
                ServiceError::Upstream(msg) => (StatusCode::BAD_GATEWAY, msg.clone()),
                ServiceError::Internal(inner) => {
                    (StatusCode::INTERNAL_SERVER_ERROR, inner.to_string())
                }
            };
            callback_response(
                &headers,
                status,
                serde_json::json!({ "error": message }),
                return_to,
            )
        }
    }
}

async fn x_callback_inner(
    state: &AppState,
    query: CallbackQuery,
) -> Result<serde_json::Value, ServiceError> {
    let (code, state_jwt) = parse_callback_params(&query)?;
    let oauth_state = state.x_oauth.decode_state(&state_jwt)?;
    let token = state
        .x_oauth
        .exchange_code(&code, &oauth_state.code_verifier)
        .await?;
    let x_user = state.x_api.get_authenticated_user(&token.access_token).await?;

    let refresh_token = token.refresh_token.as_deref().ok_or_else(|| {
        ServiceError::Upstream(
            "x oauth did not return refresh_token — ensure offline.access scope is granted"
                .into(),
        )
    })?;

    if oauth_state.flow == "poc_claim" {
        let Json(body) = crate::handlers::poc_claim::complete_poc_claim_oauth(
            state,
            &oauth_state,
            &token.access_token,
            refresh_token,
            token.expires_in,
            &x_user.id,
            &x_user.username,
        )
        .await?;
        return Ok(body);
    }

    let mut redis = state.redis.clone();
    crate::x_tokens::XTokenStore::save(
        &mut redis,
        &oauth_state.wallet_address,
        &state.config.oauth_state_secret,
        &token.access_token,
        refresh_token,
        token.expires_in,
        &x_user.id,
        &x_user.username,
    )
    .await?;

    crate::handlers::metrics::report_x_metrics(state, &oauth_state.wallet_address, &x_user);

    // Re-linking the same handle to the same wallet is a no-op success.
    if state
        .indexer
        .has_ecosystem_badge(&oauth_state.wallet_address, VERIFIED_X_BADGE)
        .await?
    {
        let current = state
            .indexer
            .wallet_x_username(&oauth_state.wallet_address)
            .await?;
        if current
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(&x_user.username))
        {
            return Ok(serde_json::json!({
                "status": "verified",
                "tx_digest": serde_json::Value::Null,
                "x_username": x_user.username,
            }));
        }
    }

    // The chain is the source of truth for handle uniqueness (`EXHandleTaken`); this check
    // only gives an early, friendly error.
    if state
        .indexer
        .x_username_taken(&x_user.username, Some(&oauth_state.wallet_address))
        .await?
    {
        return Err(ServiceError::conflict(format!(
            "X account @{} is already verified by another wallet",
            x_user.username
        )));
    }

    let resp = state
        .relayer
        .mint_verified_x(&oauth_state.wallet_address, &x_user.username)
        .await
        .map_err(|e| map_badge_mint_error(e, &x_user.username))?;

    Ok(serde_json::json!({
        "status": "verified",
        "tx_digest": resp.digest.to_string(),
        "x_username": x_user.username,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(code: Option<&str>, state: Option<&str>) -> CallbackQuery {
        CallbackQuery {
            code: code.map(str::to_string),
            state: state.map(str::to_string),
            error: None,
            error_description: None,
        }
    }

    #[test]
    fn connect_request_profile_id_defaults_empty() {
        let missing: ConnectRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(missing.profile_id, "");
        let present: ConnectRequest =
            serde_json::from_str(r#"{"profile_id":"0xabc"}"#).unwrap();
        assert_eq!(present.profile_id, "0xabc");
    }

    #[test]
    fn parse_callback_params_success() {
        let result = parse_callback_params(&query(Some("abc123"), Some("state-jwt")));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), ("abc123".into(), "state-jwt".into()));
    }

    #[test]
    fn parse_callback_params_x_error() {
        let query = CallbackQuery {
            code: None,
            state: Some("state-jwt".into()),
            error: Some("access_denied".into()),
            error_description: Some("User cancelled".into()),
        };
        let err = parse_callback_params(&query).unwrap_err();
        assert!(matches!(err, ServiceError::BadRequest(msg) if msg.contains("x oauth denied: access_denied — User cancelled")));
    }

    #[test]
    fn parse_callback_params_missing_code() {
        let err = parse_callback_params(&query(None, Some("state-jwt"))).unwrap_err();
        assert!(matches!(err, ServiceError::BadRequest(msg) if msg.contains("missing authorization code")));
    }

    #[test]
    fn parse_callback_params_empty_query() {
        let err = parse_callback_params(&query(None, None)).unwrap_err();
        assert!(matches!(err, ServiceError::BadRequest(msg) if msg.contains("missing authorization code")));
    }

    #[test]
    fn parse_callback_params_missing_state() {
        let err = parse_callback_params(&query(Some("abc123"), None)).unwrap_err();
        assert!(matches!(err, ServiceError::BadRequest(msg) if msg == "missing oauth state"));
    }

    #[test]
    fn wants_json_when_accept_is_json_only() {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(wants_json(&headers));
    }

    #[test]
    fn wants_html_for_browser_accept() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
        );
        assert!(!wants_json(&headers));
    }

    #[test]
    fn badge_mint_conflicts_map_to_409() {
        assert!(matches!(
            map_badge_mint_error(BadgeMintError::AlreadyIssued, "alice"),
            ServiceError::Conflict(_)
        ));
        assert!(matches!(
            map_badge_mint_error(BadgeMintError::XHandleTaken, "alice"),
            ServiceError::Conflict(_)
        ));
        assert!(matches!(
            map_badge_mint_error(BadgeMintError::WalletHasXHandle, "alice"),
            ServiceError::Conflict(_)
        ));
    }
}

#[cfg(test)]
mod return_to_tests {
    use super::*;

    fn schemes() -> Vec<String> {
        vec!["dripdrop".to_string()]
    }

    #[test]
    fn return_to_accepts_allowed_scheme_only() {
        let ok = validate_return_to(&schemes(), Some("DripDrop://identity-verification/complete"))
            .unwrap()
            .unwrap();
        assert!(ok.starts_with("dripdrop://identity-verification/complete"));
        assert!(validate_return_to(&schemes(), None).unwrap().is_none());
        assert!(validate_return_to(&schemes(), Some("  ")).unwrap().is_none());
        assert!(validate_return_to(&schemes(), Some("https://evil.example/")).is_err());
        assert!(validate_return_to(&schemes(), Some("javascript:alert(1)")).is_err());
        assert!(validate_return_to(&schemes(), Some("not a url")).is_err());
    }

    #[test]
    fn app_return_url_carries_result() {
        let ok = app_return_url("dripdrop://identity-verification/complete", "x", true, Some("hi"))
            .unwrap();
        assert_eq!(ok, "dripdrop://identity-verification/complete?provider=x&status=ok");
        let err = app_return_url("dripdrop://identity-verification/complete", "tiktok", false, Some("a & b"))
            .unwrap();
        assert_eq!(
            err,
            "dripdrop://identity-verification/complete?provider=tiktok&status=error&message=a+%26+b"
        );
    }

    #[test]
    fn page_redirects_only_with_return_url() {
        let plain = callback_html_page("t", "h", "d", true).0;
        assert!(!plain.contains("http-equiv=\"refresh\""));
        assert!(plain.contains("You can close this window"));

        let url = "dripdrop://identity-verification/complete?provider=x&status=ok";
        let page = callback_html_page_returning("t", "h", "d", true, Some(url)).0;
        assert!(page.contains(
            "content=\"0;url=dripdrop://identity-verification/complete?provider=x&amp;status=ok\""
        ));
        assert!(page.contains(&format!("window.location.replace(\"{url}\")")));
        assert!(page.contains("Return to the app"));
    }
}
