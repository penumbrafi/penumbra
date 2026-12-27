//! `pd compute-provider`: a provider's paid front for an OpenAI-compatible model server.
//!
//! Each request names a penumbra-2 compute channel and carries a PayWord token for every unit
//! consumed so far (`x-compute-channel`, `x-compute-paid-units`, `x-compute-token`). The proxy
//! serves only if all earlier usage is paid (pay-after: the provider risks at most one request),
//! caps the request at the channel's remaining credits, meters `usage.total_tokens` into units
//! (`ceil(tokens / ai_tokens_per_credit)`), and keeps the deepest token for settlement
//! (`pcli pq compute settle-proxy`). Upstream token counts are the provider's report: buyers are
//! protected by the per-request cap and by switching providers, not by verification.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use penumbra_pq_pool::compute::chain_hash;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

/// Stop serving a channel this many blocks before it expires, so settlement still lands in time.
const EXPIRY_MARGIN_BLOCKS: u64 = 60;
/// Maximum sequential PayWord hash steps verified in a single HTTP request (bounds CPU DoS).
const MAX_PROXY_PAYWORD_STEP: u64 = 1_000;
/// Maximum JSON request body accepted on the compute provider endpoint (256 KiB).
const MAX_CHAT_BODY_BYTES: usize = 256 * 1024;
/// Maximum allowed channel ID header length.
const MAX_CHANNEL_ID_LEN: usize = 128;

#[derive(Clone, Serialize, Deserialize)]
struct ChannelState {
    sku_id: String,
    credits: u64,
    hash_root: String,
    expiry_height: u64,
    ai_tokens_per_credit: u64,
    model_id: String,
    consumed_units: u64,
    paid_units: u64,
    /// Deepest token received (pays for `paid_units`).
    token: Option<String>,
    /// Units reserved by currently running upstream inference requests (prevents concurrent TOCTOU drain).
    #[serde(skip)]
    in_flight_units: u64,
}

/// Atomically reserve up to `max_per_req` prepaid units against `paid_units - (consumed + in_flight)`.
fn reserve_prepaid_units(ch: &mut ChannelState, max_per_req: u64) -> Option<u64> {
    let committed = ch.consumed_units.saturating_add(ch.in_flight_units);
    let avail_paid = ch.paid_units.saturating_sub(committed);
    let avail_credits = ch.credits.saturating_sub(committed);
    let reserve = avail_paid.min(avail_credits).min(max_per_req);
    if reserve == 0 {
        return None;
    }
    ch.in_flight_units = ch.in_flight_units.saturating_add(reserve);
    Some(reserve)
}

/// Release a previously reserved in-flight budget and optionally charge `actual_units`.
fn release_and_settle_units(ch: &mut ChannelState, reserved: u64, actual_units: Option<u64>) {
    ch.in_flight_units = ch.in_flight_units.saturating_sub(reserved);
    if let Some(u) = actual_units {
        let remaining = ch.credits.saturating_sub(ch.consumed_units);
        let charge = u.clamp(1, remaining.max(1));
        ch.consumed_units = ch.consumed_units.saturating_add(charge).min(ch.credits);
    }
}

/// Constant-time, step-bounded incremental PayWord verification.
/// Verifies `new_paid - prev_paid` steps against the last accepted token when available
/// (falling back to `hash_root` on the first payment), rejecting leaps above `MAX_PROXY_PAYWORD_STEP`.
fn verify_payword_incremental(
    token_bytes: [u8; 32],
    new_paid: u64,
    prev_paid: u64,
    prev_token_hex: Option<&str>,
    hash_root_hex: &str,
) -> Result<bool, &'static str> {
    if new_paid <= prev_paid {
        return Err("paid_units must strictly advance");
    }
    let delta = new_paid - prev_paid;
    if delta > MAX_PROXY_PAYWORD_STEP {
        return Err("payword advance exceeds per-request limit");
    }
    let (steps, target_hex) = match (prev_paid > 0, prev_token_hex) {
        (true, Some(prev)) => (delta, prev),
        _ => (new_paid, hash_root_hex),
    };
    if steps > MAX_PROXY_PAYWORD_STEP {
        return Err("payword advance exceeds per-request limit");
    }
    let target: [u8; 32] = hex::decode(target_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("invalid stored payword target")?;
    let computed = chain_hash(&token_bytes, steps);
    Ok(bool::from(computed.ct_eq(&target)))
}

struct InFlightGuard {
    inner: Arc<Mutex<Inner>>,
    cid: String,
    reserved: u64,
    committed: bool,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.committed || self.reserved == 0 {
            return;
        }
        let reserved = self.reserved;
        if let Ok(mut g) = self.inner.try_lock() {
            if let Some(ch) = g.book.channels.get_mut(&self.cid) {
                release_and_settle_units(ch, reserved, None);
            }
        } else {
            let inner = self.inner.clone();
            let cid = std::mem::take(&mut self.cid);
            tokio::spawn(async move {
                let mut g = inner.lock().await;
                if let Some(ch) = g.book.channels.get_mut(&cid) {
                    release_and_settle_units(ch, reserved, None);
                }
            });
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct ProviderBook {
    channels: BTreeMap<String, ChannelState>,
}

struct Inner {
    book: ProviderBook,
}

#[derive(Clone)]
struct Prov {
    inner: Arc<Mutex<Inner>>,
    state_path: PathBuf,
    provider_id: String,
    pq_rpc: String,
    upstream: String,
    /// model id hex -> upstream model name
    serve: BTreeMap<String, String>,
    http: reqwest::Client,
}

type Err = (StatusCode, String);

fn err(code: StatusCode, msg: impl Into<String>) -> Err {
    (code, msg.into())
}

fn header<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k).and_then(|v| v.to_str().ok())
}

impl Prov {
    async fn rpc(&self, path: &str) -> Result<serde_json::Value, Err> {
        self.http
            .get(format!("{}{path}", self.pq_rpc))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("penumbra-2 rpc: {e}")))?
            .json()
            .await
            .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("penumbra-2 rpc: {e}")))
    }

    /// Load a channel of ours from chain state.
    async fn fetch_channel(&self, cid: &str) -> Result<ChannelState, Err> {
        let m = self.rpc("/compute/market").await?;
        let ch = m["channels"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["channel_id"] == cid))
            .ok_or_else(|| err(StatusCode::PAYMENT_REQUIRED, "unknown or closed channel"))?;
        if !ch["settled_units"].is_null() {
            return Err(err(StatusCode::PAYMENT_REQUIRED, "channel already settled"));
        }
        let sku_id = ch["sku_id"].as_str().unwrap_or_default().to_string();
        let sku = m["skus"]
            .as_array()
            .and_then(|a| a.iter().find(|s| s["sku_id"] == sku_id.as_str()))
            .ok_or_else(|| err(StatusCode::PAYMENT_REQUIRED, "unknown sku"))?;
        if sku["provider_id"] != self.provider_id.as_str() {
            return Err(err(StatusCode::PAYMENT_REQUIRED, "channel is not with this provider"));
        }
        Ok(ChannelState {
            sku_id,
            credits: ch["credits"].as_u64().unwrap_or(0),
            hash_root: ch["hash_root"].as_str().unwrap_or_default().to_string(),
            expiry_height: ch["expiry_height"].as_u64().unwrap_or(0),
            ai_tokens_per_credit: sku["ai_tokens_per_credit"].as_u64().unwrap_or(0).max(1),
            model_id: sku["model_id"].as_str().unwrap_or_default().to_string(),
            consumed_units: 0,
            paid_units: 0,
            token: None,
            in_flight_units: 0,
        })
    }

    fn save(&self, book: &ProviderBook) -> Result<(), Err> {
        let tmp = self.state_path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(book)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("serialize state: {e}")))?;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("open tmp state: {e}")))?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .and_then(|_| std::fs::rename(&tmp, &self.state_path))
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("save state: {e}")))
    }
}

async fn chat(State(p): State<Prov>, headers: HeaderMap, Json(mut body): Json<serde_json::Value>) -> Result<Response, Err> {
    let cid = header(&headers, "x-compute-channel")
        .ok_or_else(|| err(StatusCode::PAYMENT_REQUIRED, "x-compute-channel missing"))?
        .to_ascii_lowercase();
    if cid.is_empty() || cid.len() > MAX_CHANNEL_ID_LEN {
        return Err(err(StatusCode::BAD_REQUEST, "invalid x-compute-channel"));
    }
    let paid: u64 = header(&headers, "x-compute-paid-units")
        .unwrap_or("0")
        .parse()
        .map_err(|_| err(StatusCode::BAD_REQUEST, "bad x-compute-paid-units"))?;
    let token = header(&headers, "x-compute-token").map(str::to_ascii_lowercase);

    // Phase 1: snapshot channel without holding the global mutex across network RPCs or hashing.
    let cached = {
        let g = p.inner.lock().await;
        g.book.channels.get(&cid).cloned()
    };
    let fetched = match cached {
        Some(c) => c,
        None => p.fetch_channel(&cid).await?,
    };
    let height = p.rpc("/status").await?["height"].as_u64().unwrap_or(0);
    if height + EXPIRY_MARGIN_BLOCKS >= fetched.expiry_height {
        return Err(err(StatusCode::PAYMENT_REQUIRED, "channel is about to expire"));
    }
    let upstream_model = p
        .serve
        .get(&fetched.model_id)
        .cloned()
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "this provider does not serve the channel's model"))?;

    if paid > fetched.credits {
        return Err(err(StatusCode::PAYMENT_REQUIRED, "paid units exceed channel credits"));
    }

    // Phase 2: incremental step-bounded PayWord verification outside the mutex.
    let verified_token = if paid > fetched.paid_units {
        let t = token.ok_or_else(|| err(StatusCode::PAYMENT_REQUIRED, "x-compute-token missing"))?;
        let tb: [u8; 32] = hex::decode(&t)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "bad token"))?;
        let prev_paid = fetched.paid_units;
        let prev_token = fetched.token.clone();
        let hash_root = fetched.hash_root.clone();
        let valid = tokio::task::spawn_blocking(move || {
            verify_payword_incremental(tb, paid, prev_paid, prev_token.as_deref(), &hash_root)
        })
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "payword verifier failed"))?
        .map_err(|msg| err(StatusCode::PAYMENT_REQUIRED, msg))?;
        if !valid {
            return Err(err(StatusCode::PAYMENT_REQUIRED, "token does not pay for these units"));
        }
        Some(t)
    } else {
        None
    };

    // Phase 3: atomically persist verified payment AND reserve prepaid in-flight units.
    let (reserved, ai_tokens_per_credit) = {
        let mut g = p.inner.lock().await;
        let mut did_update_payment = false;
        let ch = g.book.channels.entry(cid.clone()).or_insert_with(|| fetched.clone());
        if let Some(t) = verified_token {
            if paid > ch.paid_units {
                ch.paid_units = paid;
                ch.token = Some(t);
                did_update_payment = true;
            }
        }
        let min_required_paid = ch.consumed_units.saturating_add(1);
        let paid_units = ch.paid_units;
        let credits = ch.credits;
        let consumed_units = ch.consumed_units;
        if did_update_payment {
            p.save(&g.book)?;
        }
        if paid_units < min_required_paid {
            return Err(err(
                StatusCode::PAYMENT_REQUIRED,
                format!("pay for at least {min_required_paid} units upfront"),
            ));
        }
        if credits.saturating_sub(consumed_units) == 0 {
            return Err(err(StatusCode::PAYMENT_REQUIRED, "channel exhausted"));
        }
        let ch = g.book.channels.entry(cid.clone()).or_insert_with(|| fetched.clone());
        let res = reserve_prepaid_units(ch, 4)
            .ok_or_else(|| err(StatusCode::PAYMENT_REQUIRED, "pay for next unit before requesting"))?;
        (res, ch.ai_tokens_per_credit)
    };
    let mut guard = InFlightGuard {
        inner: p.inner.clone(),
        cid: cid.clone(),
        reserved,
        committed: false,
    };

    // Cap request strictly to the reserved prepaid budget (strip amplification fields).
    let cap_tokens = reserved.saturating_mul(ai_tokens_per_credit);
    let asked = body["max_tokens"].as_u64().unwrap_or(cap_tokens);
    let capped = asked.min(cap_tokens);
    body["max_tokens"] = capped.into();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("n");
        obj.remove("best_of");
        obj.remove("max_completion_tokens");
    }
    body["model"] = upstream_model.into();
    body["stream"] = false.into();

    let resp = p
        .http
        .post(format!("{}/chat/completions", p.upstream))
        .timeout(std::time::Duration::from_secs(120))
        .json(&body)
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("upstream: {e}")))?;
    let status = resp.status();
    let mut out: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("upstream: {e}")))?;
    if !status.is_success() {
        return Ok((StatusCode::BAD_GATEWAY, Json(out)).into_response());
    }
    let mut g = p.inner.lock().await;
    let ch = g.book.channels.entry(cid.clone()).or_insert(fetched);
    let tokens = out["usage"]["total_tokens"].as_u64().unwrap_or(0);
    let est_units = tokens.div_ceil(ch.ai_tokens_per_credit).max(1);
    let before = ch.consumed_units;
    release_and_settle_units(ch, reserved, Some(est_units));
    guard.committed = true;
    let units = ch.consumed_units.saturating_sub(before).max(1);
    out["penumbra_compute"] = serde_json::json!({
        "channel": cid,
        "request_units": units,
        "consumed_units": ch.consumed_units,
        "credits": ch.credits,
    });
    let consumed = ch.consumed_units;
    p.save(&g.book)?;
    Ok((
        [
            ("x-compute-consumed-units", consumed.to_string()),
            ("x-compute-request-units", units.to_string()),
        ],
        Json(out),
    )
        .into_response())
}

/// Payment without a request: the buyer pays for everything consumed (e.g. after the channel's
/// last request, which no later request will pay for).
async fn pay(State(p): State<Prov>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Err> {
    let cid = header(&headers, "x-compute-channel")
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "x-compute-channel missing"))?
        .to_ascii_lowercase();
    if cid.is_empty() || cid.len() > MAX_CHANNEL_ID_LEN {
        return Err(err(StatusCode::BAD_REQUEST, "invalid x-compute-channel"));
    }
    let paid: u64 = header(&headers, "x-compute-paid-units")
        .unwrap_or("0")
        .parse()
        .map_err(|_| err(StatusCode::BAD_REQUEST, "bad x-compute-paid-units"))?;
    let token = header(&headers, "x-compute-token")
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "x-compute-token missing"))?
        .to_ascii_lowercase();
    let (credits, hash_root, paid_units, prev_token) = {
        let g = p.inner.lock().await;
        let ch = g.book.channels.get(&cid).ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown channel"))?;
        (ch.credits, ch.hash_root.clone(), ch.paid_units, ch.token.clone())
    };
    let tb: [u8; 32] = hex::decode(&token)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "bad token"))?;
    if paid > credits {
        return Err(err(StatusCode::BAD_REQUEST, "paid units exceed channel credits"));
    }
    if paid > paid_units {
        let valid = tokio::task::spawn_blocking(move || {
            verify_payword_incremental(tb, paid, paid_units, prev_token.as_deref(), &hash_root)
        })
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "payword verifier failed"))?
        .map_err(|msg| err(StatusCode::BAD_REQUEST, msg))?;
        if !valid {
            return Err(err(StatusCode::BAD_REQUEST, "token does not pay for these units"));
        }
    }
    let mut g = p.inner.lock().await;
    let ch = g.book.channels.get_mut(&cid).ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown channel"))?;
    if paid > ch.paid_units {
        ch.paid_units = paid;
        ch.token = Some(token);
    }
    let v = serde_json::json!({ "channel": cid, "paid_units": ch.paid_units, "consumed_units": ch.consumed_units });
    p.save(&g.book)?;
    Ok(Json(v))
}

#[allow(dead_code)]
async fn channels(State(p): State<Prov>) -> Json<serde_json::Value> {
    let g = p.inner.lock().await;
    let list: Vec<_> = g
        .book
        .channels
        .iter()
        .map(|(id, c)| serde_json::json!({
            "channel_id": id,
            "consumed_units": c.consumed_units,
            "paid_units": c.paid_units,
            "token": c.token,
            "expiry_height": c.expiry_height,
        }))
        .collect();
    Json(serde_json::json!({ "provider_id": p.provider_id, "channels": list }))
}

async fn models(State(p): State<Prov>) -> Json<serde_json::Value> {
    let data: Vec<_> = p.serve.keys().map(|id| serde_json::json!({ "id": id, "object": "model" })).collect();
    Json(serde_json::json!({ "object": "list", "data": data }))
}

pub async fn run(bind: SocketAddr, upstream: String, pq_rpc: String, provider_id: String, serve: Vec<String>, state: PathBuf) -> Result<()> {
    let mut map = BTreeMap::new();
    for s in serve {
        let (id, name) = s.split_once('=').ok_or_else(|| anyhow!("--serve expects MODEL_ID=UPSTREAM_MODEL"))?;
        map.insert(id.to_ascii_lowercase(), name.to_string());
    }
    let book: ProviderBook = match std::fs::read(&state) {
        Ok(b) => serde_json::from_slice(&b).context("parse provider state")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProviderBook::default(),
        Err(e) => return Err(e.into()),
    };
    tracing::info!(%bind, %upstream, models = map.len(), channels = book.channels.len(), "compute provider serving");
    let p = Prov {
        inner: Arc::new(Mutex::new(Inner { book })),
        state_path: state,
        provider_id: provider_id.to_ascii_lowercase(),
        pq_rpc,
        upstream: upstream.trim_end_matches('/').to_string(),
        serve: map,
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?,
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/models", get(models))
        .route("/v1/compute/pay", post(pay))
        .layer(DefaultBodyLimit::max(MAX_CHAT_BODY_BYTES))
        .with_state(p);
    axum::serve(tokio::net::TcpListener::bind(bind).await?, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_pq_pool::compute::payword_token;

    fn sample_channel(credits: u64, paid: u64) -> ChannelState {
        ChannelState {
            sku_id: "sku".into(),
            credits,
            hash_root: hex::encode([0u8; 32]),
            expiry_height: 1_000,
            ai_tokens_per_credit: 100,
            model_id: "model".into(),
            consumed_units: 0,
            paid_units: paid,
            token: None,
            in_flight_units: 0,
        }
    }

    #[test]
    fn test_concurrent_inflight_reservation_blocks_free_inference_race() {
        let mut ch = sample_channel(100, 1);
        assert_eq!(reserve_prepaid_units(&mut ch, 4), Some(1));
        assert_eq!(ch.in_flight_units, 1);
        // Second concurrent request with the same paid unit MUST be rejected!
        assert_eq!(reserve_prepaid_units(&mut ch, 4), None);

        // Upstream fails -> release without charging restores availability.
        release_and_settle_units(&mut ch, 1, None);
        assert_eq!(ch.in_flight_units, 0);
        assert_eq!(ch.consumed_units, 0);

        // Success reserves and settles atomically.
        assert_eq!(reserve_prepaid_units(&mut ch, 4), Some(1));
        release_and_settle_units(&mut ch, 1, Some(1));
        assert_eq!(ch.in_flight_units, 0);
        assert_eq!(ch.consumed_units, 1);
        assert_eq!(reserve_prepaid_units(&mut ch, 4), None);
    }

    #[test]
    fn test_incremental_payword_verification_and_step_cap() {
        let seed = [0x55u8; 32];
        let credits = 2_000u64;
        let root_hex = hex::encode(chain_hash(&seed, credits));
        let tok1 = payword_token(&seed, credits, 1);
        let tok1_hex = hex::encode(tok1);
        let tok5 = payword_token(&seed, credits, 5);
        let tok_jump = payword_token(&seed, credits, 5 + MAX_PROXY_PAYWORD_STEP + 1);

        // First payment: 1 step verified against root.
        assert_eq!(
            verify_payword_incremental(tok1, 1, 0, None, &root_hex),
            Ok(true)
        );
        // Incremental payment: 4 steps verified against tok1.
        assert_eq!(
            verify_payword_incremental(tok5, 5, 1, Some(&tok1_hex), &root_hex),
            Ok(true)
        );
        // Wrong token rejected.
        assert_eq!(
            verify_payword_incremental([0xAAu8; 32], 5, 1, Some(&tok1_hex), &root_hex),
            Ok(false)
        );
        // Leap > MAX_PROXY_PAYWORD_STEP rejected (CPU DoS prevention).
        assert!(
            verify_payword_incremental(
                tok_jump,
                5 + MAX_PROXY_PAYWORD_STEP + 1,
                5,
                Some(&hex::encode(tok5)),
                &root_hex
            )
            .is_err()
        );
    }
}
