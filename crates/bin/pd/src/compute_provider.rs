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
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures::StreamExt;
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
/// Maximum buffered SSE line length before discarding the line to bound memory usage.
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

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

/// Drop-safe RAII reservation guard wrapping `reserve_prepaid_units` and
/// `release_and_settle_units`. If a streaming client disconnects mid-generation
/// or a task cancels/panics before explicit settlement, `Drop` releases
/// `in_flight_units` without leaking prepaid capacity.
struct InFlightGuard {
    inner: Arc<Mutex<Inner>>,
    channel_id: String,
    reserved_units: u64,
    settled: bool,
    sse_tracker: Option<(Arc<std::sync::Mutex<SseUsageTracker>>, PathBuf)>,
}

impl InFlightGuard {
    /// Settle on early drop if an attached SSE tracker recorded activity.
    fn mark_tracker(&mut self, tracker: Arc<std::sync::Mutex<SseUsageTracker>>, state_path: PathBuf) {
        self.sse_tracker = Some((tracker, state_path));
    }

    /// Atomically reserve prepaid units on `channel_id` while holding the book lock
    /// and return a drop-safe guard plus the channel's `ai_tokens_per_credit`.
    fn reserve_locked(
        inner: Arc<Mutex<Inner>>,
        book: &mut ProviderBook,
        channel_id: String,
        max_per_req: u64,
    ) -> Option<(Self, u64)> {
        let ch = book.channels.get_mut(&channel_id)?;
        let reserved_units = reserve_prepaid_units(ch, max_per_req)?;
        let ai_tokens_per_credit = ch.ai_tokens_per_credit;
        let guard = Self {
            inner,
            channel_id,
            reserved_units,
            settled: false,
            sse_tracker: None,
        };
        Some((guard, ai_tokens_per_credit))
    }

    /// Explicitly settle this reservation while holding the `ProviderBook` lock,
    /// marking the guard settled so `Drop` becomes a no-op.
    /// Returns charged `request_units` when `actual_units` is `Some`, or `0` on release.
    fn settle_locked(&mut self, ch: &mut ChannelState, actual_units: Option<u64>) -> u64 {
        if self.settled {
            return 0;
        }
        let before = ch.consumed_units;
        release_and_settle_units(ch, self.reserved_units, actual_units);
        self.settled = true;
        if actual_units.is_some() {
            ch.consumed_units.saturating_sub(before).max(1)
        } else {
            0
        }
    }

    /// Asynchronously settle this reservation against shared state.
    /// Returns `(request_units, consumed_units)` if settled.
    #[cfg(test)]
    async fn settle(&mut self, actual_units: Option<u64>) -> Option<(u64, u64)> {
        if self.settled {
            return None;
        }
        let inner = self.inner.clone();
        let cid = self.channel_id.clone();
        let mut g = inner.lock().await;
        let ch = g.book.channels.get_mut(&cid)?;
        let req_units = self.settle_locked(ch, actual_units);
        Some((req_units, ch.consumed_units))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.settled || self.reserved_units == 0 {
            return;
        }
        self.settled = true;
        let reserved = self.reserved_units;
        let tracked_tokens = self.sse_tracker.as_ref().and_then(|(t, _)| {
            let mut tr = t.lock().ok()?;
            tr.flush();
            if tr.has_activity() {
                Some(tr.resolved_tokens())
            } else {
                None
            }
        });
        let persist_path = self.sse_tracker.as_ref().map(|(_, p)| p.clone());
        let apply = move |ch: &mut ChannelState| {
            let actual = tracked_tokens.map(|toks| toks.div_ceil(ch.ai_tokens_per_credit.max(1)).max(1));
            release_and_settle_units(ch, reserved, actual);
        };
        if let Ok(mut g) = self.inner.try_lock() {
            if let Some(ch) = g.book.channels.get_mut(&self.channel_id) {
                apply(ch);
                if tracked_tokens.is_some() {
                    if let Some(ref sp) = persist_path {
                        let _ = save_book_atomic(sp, &g.book);
                    }
                }
            }
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let inner = self.inner.clone();
            let cid = std::mem::take(&mut self.channel_id);
            handle.spawn(async move {
                let mut g = inner.lock().await;
                if let Some(ch) = g.book.channels.get_mut(&cid) {
                    apply(ch);
                    if tracked_tokens.is_some() {
                        if let Some(ref sp) = persist_path {
                            let _ = save_book_atomic(sp, &g.book);
                        }
                    }
                }
            });
        }
    }
}

fn save_book_atomic(state_path: &std::path::Path, book: &ProviderBook) -> std::io::Result<()> {
    save_book_atomic_impl(state_path, book, true)
}

fn save_book_atomic_impl(
    state_path: &std::path::Path,
    book: &ProviderBook,
    create_parent: bool,
) -> std::io::Result<()> {
    use rand::RngCore as _;
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let bytes = serde_json::to_vec_pretty(book)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    if create_parent {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = state_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("provider_state.json");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_nonce = rand::rngs::OsRng.next_u64();
    let tmp = parent.join(format!(
        ".{file_name}.tmp.{}.{seq}.{rand_nonce:016x}",
        std::process::id()
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, state_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Inject `"stream_options": { "include_usage": true }` when streaming if missing.
fn ensure_stream_include_usage(body: &mut serde_json::Value) {
    match body.get_mut("stream_options") {
        Some(serde_json::Value::Object(opts)) => {
            opts.entry("include_usage")
                .or_insert(serde_json::Value::Bool(true));
        }
        _ => {
            body["stream_options"] = serde_json::json!({ "include_usage": true });
        }
    }
}

/// Incremental SSE parser tracking reported `usage` tokens, streamed content delta
/// byte count (fallback when upstream omits `usage`), and `[DONE]` completion marker.
#[derive(Default)]
struct SseUsageTracker {
    line_buf: Vec<u8>,
    drop_current_line: bool,
    usage_tokens: Option<u64>,
    delta_bytes: u64,
    saw_done: bool,
}

impl SseUsageTracker {
    fn push_bytes(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                if !self.drop_current_line {
                    self.process_line();
                }
                self.line_buf.clear();
                self.drop_current_line = false;
            } else if !self.drop_current_line {
                if self.line_buf.len() < MAX_SSE_LINE_BYTES {
                    self.line_buf.push(b);
                } else {
                    self.line_buf.clear();
                    self.drop_current_line = true;
                }
            }
        }
    }

    fn flush(&mut self) {
        if !self.drop_current_line && !self.line_buf.is_empty() {
            self.process_line();
        }
        self.line_buf.clear();
        self.drop_current_line = false;
    }

    fn process_line(&mut self) {
        let Ok(line) = std::str::from_utf8(&self.line_buf) else {
            return;
        };
        let line = line.trim_end_matches('\r');
        let Some(rest) = line.strip_prefix("data:") else {
            return;
        };
        let payload = rest.trim();
        if payload.is_empty() {
            return;
        }
        if payload == "[DONE]" {
            self.saw_done = true;
            return;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
            return;
        };
        if let Some(usage) = v.get("usage").and_then(|u| u.as_object()) {
            let total = usage
                .get("total_tokens")
                .and_then(|t| t.as_u64())
                .or_else(|| {
                    let p = usage.get("prompt_tokens").and_then(|t| t.as_u64());
                    let c = usage.get("completion_tokens").and_then(|t| t.as_u64());
                    match (p, c) {
                        (Some(p), Some(c)) => Some(p.saturating_add(c)),
                        (Some(p), None) => Some(p),
                        (None, Some(c)) => Some(c),
                        (None, None) => None,
                    }
                });
            if let Some(t) = total {
                self.usage_tokens = Some(t);
            }
        }
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                let delta = &choice["delta"];
                if let Some(s) = delta.get("content").and_then(|c| c.as_str()) {
                    self.delta_bytes = self.delta_bytes.saturating_add(s.len() as u64);
                }
                if let Some(s) = delta.get("reasoning_content").and_then(|c| c.as_str()) {
                    self.delta_bytes = self.delta_bytes.saturating_add(s.len() as u64);
                }
                if let Some(s) = delta.get("reasoning").and_then(|c| c.as_str()) {
                    self.delta_bytes = self.delta_bytes.saturating_add(s.len() as u64);
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(|t| t.as_array()) {
                    for tc in tcs {
                        if let Some(args) = tc
                            .get("function")
                            .and_then(|f| f.get("arguments"))
                            .and_then(|a| a.as_str())
                        {
                            self.delta_bytes = self.delta_bytes.saturating_add(args.len() as u64);
                        }
                    }
                }
            }
        }
    }

    /// Resolve token count: prefer upstream `usage` tokens, falling back to
    /// accumulated streamed content delta byte count.
    fn resolved_tokens(&self) -> u64 {
        self.usage_tokens.unwrap_or(self.delta_bytes)
    }

    /// Returns true if the stream emitted `[DONE]`, usage telemetry, or any content delta.
    fn has_activity(&self) -> bool {
        self.saw_done || self.usage_tokens.is_some() || self.delta_bytes > 0
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct ProviderBook {
    channels: BTreeMap<String, ChannelState>,
}

fn is_channel_expiring_soon(height: u64, expiry_height: u64) -> bool {
    height.saturating_add(EXPIRY_MARGIN_BLOCKS) >= expiry_height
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
        save_book_atomic_impl(&self.state_path, book, false)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("save state: {e}")))
    }

    async fn settle_and_save(
        &self,
        guard: &mut InFlightGuard,
        cid: &str,
        fetched: &ChannelState,
        tokens: u64,
    ) {
        let mut g = self.inner.lock().await;
        let ch = g
            .book
            .channels
            .entry(cid.to_string())
            .or_insert_with(|| fetched.clone());
        let est_units = tokens.div_ceil(ch.ai_tokens_per_credit.max(1)).max(1);
        guard.settle_locked(ch, Some(est_units));
        if let Err((_, msg)) = self.save(&g.book) {
            tracing::error!(channel = %cid, error = %msg, "failed to persist settled streaming state");
        }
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
    if is_channel_expiring_soon(height, fetched.expiry_height) {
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

    // Phase 3: stage and persist verified payment BEFORE mutating in-memory book, then reserve prepaid units.
    let (mut guard, ai_tokens_per_credit) = {
        let mut g = p.inner.lock().await;
        let mut staged = g
            .book
            .channels
            .get(&cid)
            .cloned()
            .unwrap_or_else(|| fetched.clone());
        let mut did_update_payment = false;
        if let Some(t) = verified_token {
            if paid > staged.paid_units {
                staged.paid_units = paid;
                staged.token = Some(t);
                did_update_payment = true;
            }
        }
        let min_required_paid = staged.consumed_units.saturating_add(1);
        let paid_units = staged.paid_units;
        let credits = staged.credits;
        let consumed_units = staged.consumed_units;
        if did_update_payment {
            let mut next_book = g.book.clone();
            next_book.channels.insert(cid.clone(), staged.clone());
            p.save(&next_book)?;
            g.book = next_book;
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
        g.book.channels.entry(cid.clone()).or_insert(staged);
        InFlightGuard::reserve_locked(p.inner.clone(), &mut g.book, cid.clone(), 4)
            .ok_or_else(|| err(StatusCode::PAYMENT_REQUIRED, "pay for next unit before requesting"))?
    };

    let want_stream = body["stream"].as_bool().unwrap_or(false);

    // Cap request strictly to the reserved prepaid budget (strip amplification fields).
    let cap_tokens = guard.reserved_units.saturating_mul(ai_tokens_per_credit);
    let asked = body["max_tokens"].as_u64().unwrap_or(cap_tokens);
    let capped = asked.min(cap_tokens);
    body["max_tokens"] = capped.into();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("n");
        obj.remove("best_of");
        obj.remove("max_completion_tokens");
    }
    body["model"] = upstream_model.into();
    body["stream"] = want_stream.into();
    if want_stream {
        ensure_stream_include_usage(&mut body);
    }

    let resp = p
        .http
        .post(format!("{}/chat/completions", p.upstream))
        .timeout(std::time::Duration::from_secs(120))
        .json(&body)
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("upstream: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        let out: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("upstream: {e}")))?;
        return Ok((StatusCode::BAD_GATEWAY, Json(out)).into_response());
    }

    if want_stream {
        let prov = p.clone();
        let cid_stream = cid.clone();
        let fetched_stream = fetched.clone();
        let mut upstream_stream = resp.bytes_stream();
        let sse_stream = async_stream::stream! {
            let mut guard = guard;
            let tracker = Arc::new(std::sync::Mutex::new(SseUsageTracker::default()));
            guard.mark_tracker(tracker.clone(), prov.state_path.clone());
            let mut stream_err = false;
            let mut settled_done = false;

            while let Some(item) = upstream_stream.next().await {
                match item {
                    Ok(chunk) => {
                        let done_tokens = {
                            let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
                            tr.push_bytes(&chunk);
                            if tr.saw_done && !settled_done {
                                Some(tr.resolved_tokens())
                            } else {
                                None
                            }
                        };
                        if let Some(toks) = done_tokens {
                            settled_done = true;
                            prov.settle_and_save(&mut guard, &cid_stream, &fetched_stream, toks)
                                .await;
                        }
                        yield Ok::<bytes::Bytes, std::io::Error>(chunk);
                    }
                    Err(e) => {
                        stream_err = true;
                        let partial_tokens = {
                            let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
                            tr.flush();
                            tr.has_activity().then(|| tr.resolved_tokens())
                        };
                        if let Some(toks) = partial_tokens {
                            if !settled_done {
                                settled_done = true;
                                prov.settle_and_save(&mut guard, &cid_stream, &fetched_stream, toks)
                                    .await;
                            }
                        }
                        yield Err(std::io::Error::new(std::io::ErrorKind::Other, e));
                        break;
                    }
                }
            }

            if !stream_err && !settled_done {
                let final_tokens = {
                    let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
                    tr.flush();
                    tr.has_activity().then(|| tr.resolved_tokens())
                };
                if let Some(toks) = final_tokens {
                    prov.settle_and_save(&mut guard, &cid_stream, &fetched_stream, toks)
                        .await;
                }
            }
            // On early client disconnect (drop mid-stream), `InFlightGuard::drop` settles any
            // recorded partial SSE activity before releasing `in_flight_units` (P3-02).
        };

        return Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
            .header(axum::http::header::CACHE_CONTROL, "no-cache")
            .header("x-compute-channel", cid)
            .body(Body::from_stream(sse_stream))
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("build stream response: {e}")));
    }

    let mut out: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("upstream: {e}")))?;
    let mut g = p.inner.lock().await;
    let mut next_book = g.book.clone();
    let ch = next_book.channels.entry(cid.clone()).or_insert(fetched);
    let tokens = out["usage"]["total_tokens"].as_u64().unwrap_or(0);
    let est_units = tokens.div_ceil(ch.ai_tokens_per_credit.max(1)).max(1);
    let units = guard.settle_locked(ch, Some(est_units));
    let credits = ch.credits;
    let consumed = ch.consumed_units;
    if let Err(e) = p.save(&next_book) {
        guard.settled = false;
        return Err(e);
    }
    g.book = next_book;
    out["penumbra_compute"] = serde_json::json!({
        "channel": cid,
        "request_units": units,
        "consumed_units": consumed,
        "credits": credits,
    });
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
    let mut next_book = g.book.clone();
    let ch = next_book
        .channels
        .get_mut(&cid)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown channel"))?;
    if paid > ch.paid_units {
        ch.paid_units = paid;
        ch.token = Some(token);
    }
    let v = serde_json::json!({ "channel": cid, "paid_units": ch.paid_units, "consumed_units": ch.consumed_units });
    p.save(&next_book)?;
    g.book = next_book;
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

async fn health(State(p): State<Prov>) -> Json<serde_json::Value> {
    let models_served: Vec<&str> = p.serve.keys().map(String::as_str).collect();
    Json(serde_json::json!({
        "ok": true,
        "provider_id": p.provider_id,
        "models_served": models_served,
    }))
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
        .route("/health", get(health))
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

    fn make_inner(cid: &str, ch: ChannelState) -> Arc<Mutex<Inner>> {
        let mut book = ProviderBook::default();
        book.channels.insert(cid.to_string(), ch);
        Arc::new(Mutex::new(Inner { book }))
    }

    #[tokio::test]
    async fn test_inflight_guard_drop_releases_without_charging() {
        let cid = "ch_drop_test";
        let inner = make_inner(cid, sample_channel(100, 4));
        {
            let mut g = inner.lock().await;
            let (guard, tpc) =
                InFlightGuard::reserve_locked(inner.clone(), &mut g.book, cid.to_string(), 4)
                    .expect("reservation should succeed");
            assert_eq!(tpc, 100);
            assert_eq!(guard.reserved_units, 4);
            assert_eq!(g.book.channels[cid].in_flight_units, 4);
            assert_eq!(g.book.channels[cid].consumed_units, 0);
            drop(g); // release lock before guard drops (simulates aborted stream)
            drop(guard);
        }
        let g = inner.lock().await;
        let ch = &g.book.channels[cid];
        assert_eq!(ch.in_flight_units, 0);
        assert_eq!(ch.consumed_units, 0);
    }

    #[tokio::test]
    async fn test_inflight_guard_explicit_settlement_updates_consumed_and_clears_inflight() {
        let cid = "ch_settle_test";
        let inner = make_inner(cid, sample_channel(100, 6));
        let (mut guard1, mut guard2) = {
            let mut g = inner.lock().await;
            let (g1, _) =
                InFlightGuard::reserve_locked(inner.clone(), &mut g.book, cid.to_string(), 4)
                    .expect("first reservation");
            let (g2, _) =
                InFlightGuard::reserve_locked(inner.clone(), &mut g.book, cid.to_string(), 4)
                    .expect("second reservation");
            assert_eq!(g.book.channels[cid].in_flight_units, 6);
            (g1, g2)
        };

        // Explicit settlement charges guard1 and clears only guard1's reserved units.
        assert_eq!(guard1.settle(Some(2)).await, Some((2, 2)));
        assert!(guard1.settled);
        // Second call is a no-op.
        assert_eq!(guard1.settle(Some(3)).await, None);
        drop(guard1); // Must not double-release guard2's in_flight_units.
        {
            let g = inner.lock().await;
            assert_eq!(g.book.channels[cid].consumed_units, 2);
            assert_eq!(g.book.channels[cid].in_flight_units, 2);
        }

        // Settling guard2 with None releases remaining in_flight without extra charge.
        assert_eq!(guard2.settle(None).await, Some((0, 2)));
        drop(guard2);
        let g = inner.lock().await;
        assert_eq!(g.book.channels[cid].consumed_units, 2);
        assert_eq!(g.book.channels[cid].in_flight_units, 0);
    }

    #[test]
    fn test_sse_usage_extraction_and_done_marker() {
        let mut tracker = SseUsageTracker::default();
        // Split across arbitrary chunk boundaries, include SSE comment and null usage.
        let part1 = b": keep-alive\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Hel";
        let part2 = b"lo\"}}],\"usage\":null}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\r\n\r\n";
        let part3 = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n";
        let part4 = b"data: [DONE]\n\n";
        tracker.push_bytes(part1);
        assert_eq!(tracker.usage_tokens, None);
        assert_eq!(tracker.delta_bytes, 0);
        tracker.push_bytes(part2);
        assert_eq!(tracker.delta_bytes, 6);
        assert!(!tracker.saw_done);
        tracker.push_bytes(part3);
        assert_eq!(tracker.usage_tokens, Some(15));
        assert_eq!(tracker.resolved_tokens(), 15);
        tracker.push_bytes(part4);
        assert!(tracker.saw_done);
        assert!(tracker.has_activity());

        // Fallback when `total_tokens` is omitted but prompt + completion are present.
        let mut t2 = SseUsageTracker::default();
        t2.push_bytes(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":4}}\ndata: [DONE]\n");
        assert_eq!(t2.usage_tokens, Some(11));
        assert_eq!(t2.resolved_tokens(), 11);
        assert!(t2.saw_done);
    }

    #[test]
    fn test_sse_delta_byte_fallback_when_usage_omitted() {
        let mut tracker = SseUsageTracker::default();
        tracker.push_bytes(
            b"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"think \"}}]}\n\
              data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\
              data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"{}\"}}]}}]}\n\
              data: [DONE]",
        );
        // Trailing `[DONE]` without newline is parsed on flush.
        assert!(!tracker.saw_done);
        tracker.flush();
        assert!(tracker.saw_done);
        assert_eq!(tracker.usage_tokens, None);
        // "think " (6) + "hello" (5) + "{}" (2) = 13 bytes
        assert_eq!(tracker.delta_bytes, 13);
        assert_eq!(tracker.resolved_tokens(), 13);
        assert!(tracker.has_activity());
    }

    #[test]
    fn test_ensure_stream_include_usage_injection() {
        let mut v1 = serde_json::json!({"model": "m", "stream": true});
        ensure_stream_include_usage(&mut v1);
        assert_eq!(v1["stream_options"], serde_json::json!({"include_usage": true}));

        let mut v2 = serde_json::json!({"stream": true, "stream_options": {"foo": "bar"}});
        ensure_stream_include_usage(&mut v2);
        assert_eq!(
            v2["stream_options"],
            serde_json::json!({"foo": "bar", "include_usage": true})
        );

        let mut v3 = serde_json::json!({"stream": true, "stream_options": {"include_usage": false}});
        ensure_stream_include_usage(&mut v3);
        assert_eq!(v3["stream_options"], serde_json::json!({"include_usage": false}));
    }

    #[tokio::test]
    async fn test_health_endpoint_payload() {
        let mut serve = BTreeMap::new();
        serve.insert("model-a".to_string(), "upstream-a".to_string());
        serve.insert("model-b".to_string(), "upstream-b".to_string());
        let p = Prov {
            inner: Arc::new(Mutex::new(Inner {
                book: ProviderBook::default(),
            })),
            state_path: PathBuf::from("/tmp/unused-compute-provider-test.json"),
            provider_id: "prov123".to_string(),
            pq_rpc: "http://127.0.0.1:1".to_string(),
            upstream: "http://127.0.0.1:2".to_string(),
            serve,
            http: reqwest::Client::new(),
        };
        let Json(payload) = health(State(p)).await;
        assert_eq!(
            payload,
            serde_json::json!({
                "ok": true,
                "provider_id": "prov123",
                "models_served": ["model-a", "model-b"],
            })
        );
    }

    #[tokio::test]
    async fn test_inflight_guard_drop_settles_partial_sse_activity_and_persists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("provider_state.json");
        let cid = "ch_sse_partial_drop";
        let mut ch = sample_channel(100, 4);
        ch.ai_tokens_per_credit = 10;
        let inner = make_inner(cid, ch);

        {
            let mut g = inner.lock().await;
            let (mut guard, _) =
                InFlightGuard::reserve_locked(inner.clone(), &mut g.book, cid.to_string(), 4)
                    .expect("reservation");
            let tracker = Arc::new(std::sync::Mutex::new(SseUsageTracker::default()));
            // Simulate partial SSE content streamed before abrupt disconnect (no [DONE], no trailing newline).
            {
                let mut tr = tracker.lock().unwrap();
                tr.push_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"12345678901234567890123\"}}]}");
            }
            guard.mark_tracker(tracker, state_path.clone());
            drop(g); // release mutex so Drop takes the synchronous try_lock path
            drop(guard);
        }

        // 23 bytes / 10 ai_tokens_per_credit rounded up = 3 units settled.
        let g = inner.lock().await;
        assert_eq!(g.book.channels[cid].in_flight_units, 0);
        assert_eq!(g.book.channels[cid].consumed_units, 3);
        let disk_book: ProviderBook =
            serde_json::from_slice(&std::fs::read(&state_path).expect("state file written"))
                .expect("valid json");
        assert_eq!(disk_book.channels[cid].consumed_units, 3);
        assert_eq!(disk_book.channels[cid].in_flight_units, 0);
    }

    #[tokio::test]
    async fn test_pay_save_failure_does_not_mutate_in_memory_book_and_expiry_saturates() {
        assert!(is_channel_expiring_soon(u64::MAX, u64::MAX));
        assert!(is_channel_expiring_soon(u64::MAX - 10, u64::MAX));
        assert!(!is_channel_expiring_soon(100, 200));

        let dir = tempfile::tempdir().expect("tempdir");
        // Point state_path inside a non-existent directory so atomic tmp creation fails.
        let bad_state_path = dir.path().join("missing_parent").join("state.json");
        let seed = [0x44u8; 32];
        let credits = 50u64;
        let root_hex = hex::encode(chain_hash(&seed, credits));
        let tok2 = hex::encode(payword_token(&seed, credits, 2));
        let cid = "ch_save_fail";
        let mut ch = sample_channel(credits, 0);
        ch.hash_root = root_hex;
        let inner = make_inner(cid, ch);

        let prov = Prov {
            inner: inner.clone(),
            state_path: bad_state_path,
            provider_id: "prov1".to_string(),
            pq_rpc: "http://127.0.0.1:1".to_string(),
            upstream: "http://127.0.0.1:2".to_string(),
            serve: BTreeMap::new(),
            http: reqwest::Client::new(),
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-compute-channel", cid.parse().unwrap());
        headers.insert("x-compute-paid-units", "2".parse().unwrap());
        headers.insert("x-compute-token", tok2.parse().unwrap());

        let res = pay(State(prov), headers).await;
        assert!(res.is_err());
        let g = inner.lock().await;
        assert_eq!(g.book.channels[cid].paid_units, 0);
        assert!(g.book.channels[cid].token.is_none());
    }
}
