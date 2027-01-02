//! `pcli pq compute gateway`: a local OpenAI- / OpenRouter-compatible endpoint that pays penumbra-2
//! compute providers from this wallet. Point any OpenAI client at `http://127.0.0.1:8787/v1`.
//!
//! For each request: resolve `model` (a model id, or a local `--alias`, with optional `:cheapest`
//! or `:fastest` routing modifiers; hub names are not unique and never route) and optional
//! `models: [...]` fallback list to provider SKUs; rank them by this gateway's private local
//! reputation record (strikes, failures, EWMA TTFT/throughput) and price; reuse an open channel or
//! mint credits and open one (small and short for providers it has no history with); send the
//! request with a PayWord token for all units paid so far, failing over across ranked candidates.
//!
//! When `"stream": true` is requested, SSE chunks are forwarded via `axum::body::Body::from_stream`
//! while counting streamed content delta bytes for the byte-level BPE upper bound and settling exact
//! PayWord units when the stream completes (or if the client disconnects).
//!
//! The gateway never pays for more than it can bound: every request carries `max_tokens`, and the
//! billable tokens are capped at what the bytes allow (byte-level BPE: a token is at least one byte)
//! plus template slack. A provider claiming more gets a strike in the private reputation file and
//! loses the channel. Reputation and EWMA telemetry never leave this machine.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures::StreamExt;
use penumbra_pq_pool::compute::{
    chain_hash, channel_id_from_nonce, channel_nft_asset_id, credit_asset_id, credit_denom,
    payword_token,
};
use penumbra_pq_pool::{asset_id_from_denom, ExternalValueFlow, PqWalletFile, SecurityProfile};
use tokio::sync::{mpsc, Mutex};

use super::{parse_id, BuyerChannel, ComputeBook, Ctx, UM};

#[path = "anthropic.rs"]
pub mod anthropic;
#[path = "prepay.rs"]
pub mod prepay;

/// Unknown providers get channels of at most this many credits ...
const PROBATION_CREDITS: u64 = 10;
/// ... lasting at most this many blocks, until this many good requests.
const PROBATION_BLOCKS: u64 = 3_600;
const PROBATION_REQUESTS: u64 = 5;
/// Default and upper bound for `max_tokens` when the client sends none.
const DEFAULT_MAX_TOKENS: u64 = 1_024;
/// Prompt tokens allowed beyond the message bytes: chat template and default system prompt.
const PROMPT_SLACK_TOKENS: u64 = 256;
const PER_MESSAGE_SLACK_TOKENS: u64 = 16;
/// Maximum ranked provider attempts per chat request (failover across transport errors, timeouts,
/// 429, 5xx, and refused channels).
const MAX_FAILOVER_ATTEMPTS: usize = 4;
/// Timeout waiting for provider response headers (before streaming body begins).
const PROVIDER_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout waiting for a complete non-streaming response body.
const PROVIDER_BODY_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum accepted local gateway HTTP request body size (4 MiB).
const MAX_GATEWAY_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingMode {
    Balanced,
    Cheapest,
    Fastest,
}

#[derive(Default, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProviderRecord {
    #[serde(default)]
    pub ok: u64,
    /// Reported more usage than the bytes allow, or demanded payment we do not owe.
    #[serde(default)]
    pub strikes: u64,
    /// Refused or failed requests.
    #[serde(default)]
    pub failures: u64,
    /// Local EWMA time-to-first-token in milliseconds (never leaves this machine).
    #[serde(default)]
    pub ewma_ttft_ms: u64,
    /// Local EWMA throughput in tokens/second scaled by 10 (never leaves this machine).
    #[serde(default)]
    pub ewma_tps_x10: u64,
    /// Unix epoch seconds of the last failure or strike.
    #[serde(default)]
    pub last_failure_epoch_s: u64,
}

impl ProviderRecord {
    /// Update local EWMA latency and throughput (alpha = 1/4). Zero samples are ignored so a
    /// missing measurement does not overwrite prior history.
    pub fn record_timing(&mut self, ttft_ms: u64, tps_x10: u64) {
        if ttft_ms > 0 {
            self.ewma_ttft_ms = if self.ewma_ttft_ms == 0 {
                ttft_ms
            } else {
                (self.ewma_ttft_ms.saturating_mul(3).saturating_add(ttft_ms)) / 4
            };
        }
        if tps_x10 > 0 {
            self.ewma_tps_x10 = if self.ewma_tps_x10 == 0 {
                tps_x10
            } else {
                (self.ewma_tps_x10.saturating_mul(3).saturating_add(tps_x10)) / 4
            };
        }
    }

    pub fn record_failure(&mut self, now_epoch_s: u64) {
        self.failures += 1;
        self.last_failure_epoch_s = now_epoch_s;
    }

    pub fn record_strike(&mut self, now_epoch_s: u64) {
        self.strikes += 1;
        self.last_failure_epoch_s = now_epoch_s;
    }
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Default, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Reputation {
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderRecord>,
}

impl Reputation {
    fn load(p: &std::path::Path) -> Self {
        std::fs::read(p)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    fn save(&self, p: &std::path::Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        super::atomic_write_private(p, &bytes)
    }
}

pub struct Gw {
    pub aliases: BTreeMap<String, String>,
    pub rep_path: PathBuf,
    pub client: reqwest::Client,
    pub rpc: String,
    pub wallet_path: PathBuf,
    pub book_path: PathBuf,
    pub profile: SecurityProfile,
    pub channel_credits: u64,
    pub channel_blocks: u64,
}

struct Shared {
    gw: Gw,
    /// Outbound HTTP client for provider SKU endpoints with redirects disabled.
    provider_client: reqwest::Client,
    /// Optional Bearer auth token (`PENUMBRA_GATEWAY_TOKEN`).
    auth_token: Option<String>,
    /// Requests hold this lock across channel accounting and wallet writes so PayWord tokens and
    /// channel counters stay strictly sequential (including for active SSE streams).
    lock: Arc<Mutex<()>>,
}

fn is_loopback_host_header(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() {
        return false;
    }
    if let Some(rest) = h.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .and_then(|p| (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).then_some(p))
                .and_then(|p| p.parse::<u16>().ok())
                .is_some();
    }
    let (name, port_opt) = match h.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
            return false;
        }
    }
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff = core::hint::black_box(diff | (a[i] ^ b[i]));
    }
    core::hint::black_box(diff) == 0
}

fn check_gateway_request_auth(headers: &HeaderMap, expected_token: &Option<String>) -> bool {
    let is_cross_site_fetch = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("cross-site"))
        .unwrap_or(false);
    if is_cross_site_fetch {
        return false;
    }
    if let Some(expected) = expected_token.as_deref() {
        if headers.contains_key("origin") {
            return false;
        }
        let Some(val) = headers.get("authorization").and_then(|h| h.to_str().ok()) else {
            return false;
        };
        let Some(supplied) = val.strip_prefix("Bearer ") else {
            return false;
        };
        let supplied_h = blake3::hash(supplied.as_bytes());
        let expected_h = blake3::hash(expected.as_bytes());
        return ct_eq_32(supplied_h.as_bytes(), expected_h.as_bytes());
    }
    let Some(host_val) = headers.get("host").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if !is_loopback_host_header(host_val) {
        return false;
    }
    if headers.contains_key("origin") {
        return false;
    }
    const PROXY_HEADERS: &[&str] = &[
        "x-forwarded-for",
        "forwarded",
        "cf-connecting-ip",
        "x-real-ip",
        "true-client-ip",
    ];
    !PROXY_HEADERS.iter().any(|h| headers.contains_key(*h))
}

async fn gateway_auth_middleware(
    State(s): State<Arc<Shared>>,
    req: Request,
    next: Next,
) -> Response {
    if !check_gateway_request_auth(req.headers(), &s.auth_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": { "message": "unauthorized" } })),
        )
            .into_response();
    }
    next.run(req).await
}

fn allow_loopback_sku_endpoints() -> bool {
    std::env::var("PENUMBRA_GATEWAY_ALLOW_LOOPBACK")
        .ok()
        .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn validate_ipv4_for_ssrf(ip: std::net::Ipv4Addr, allow_loopback: bool) -> Result<()> {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    if ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_private()
        || is_cgnat
        || o == [100, 100, 100, 200]
    {
        bail!("blocked SKU endpoint IPv4 literal {ip}");
    }
    if ip.is_loopback() && !allow_loopback {
        bail!("blocked loopback SKU endpoint IPv4 literal {ip}");
    }
    Ok(())
}

fn validate_ip_for_ssrf(ip: std::net::IpAddr, allow_loopback: bool) -> Result<()> {
    match ip {
        std::net::IpAddr::V4(v4) => validate_ipv4_for_ssrf(v4, allow_loopback),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return validate_ipv4_for_ssrf(v4, allow_loopback);
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if v6.is_unspecified() || v6.is_multicast() || is_link_local || is_ula {
                bail!("blocked SKU endpoint IPv6 literal {v6}");
            }
            if v6.is_loopback() && !allow_loopback {
                bail!("blocked loopback SKU endpoint IPv6 literal {v6}");
            }
            Ok(())
        }
    }
}

/// Custom `reqwest::dns::Resolve` wrapper validating every resolved `IpAddr` against the SSRF
/// blocklist before connecting (prevents DNS rebinding / metadata pivot attacks).
struct SsrfGuardedResolver {
    allow_loopback: bool,
}

impl reqwest::dns::Resolve for SsrfGuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0u16))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("DNS resolution returned no addresses for {host}"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                validate_ip_for_ssrf(addr.ip(), allow_loopback).map_err(|e| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        e.to_string(),
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?;
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Validate a provider SKU endpoint URL before sending paid requests.
/// Blocks private, CGNAT, link-local, metadata, IPv6 ULA, and (unless `allow_loopback`) loopback.
fn validate_sku_endpoint_with_policy(endpoint: &str, allow_loopback: bool) -> Result<()> {
    let parsed = url::Url::parse(endpoint.trim())
        .map_err(|e| anyhow!("invalid SKU endpoint URL {endpoint:?}: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("SKU endpoint must not embed userinfo");
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        bail!("unsupported SKU endpoint scheme {scheme:?}");
    }
    let host = parsed
        .host()
        .ok_or_else(|| anyhow!("SKU endpoint missing host"))?;
    match host {
        url::Host::Ipv4(ip) => {
            validate_ipv4_for_ssrf(ip, allow_loopback)?;
            if scheme == "http" && !ip.is_loopback() {
                bail!("plaintext http SKU endpoint only allowed on loopback");
            }
        }
        url::Host::Ipv6(ip) => {
            validate_ip_for_ssrf(std::net::IpAddr::V6(ip), allow_loopback)?;
            let is_lb = ip.is_loopback() || ip.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false);
            if scheme == "http" && !is_lb {
                bail!("plaintext http SKU endpoint only allowed on loopback");
            }
        }
        url::Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "metadata.google.internal"
                || lower == "metadata.goog"
                || lower.ends_with(".metadata.google.internal")
            {
                bail!("blocked SKU endpoint metadata host {domain:?}");
            }
            if (lower == "localhost" || lower.ends_with(".localhost")) && !allow_loopback {
                bail!("blocked loopback SKU endpoint host {domain:?}");
            }
            if scheme == "http" && lower != "localhost" {
                bail!("plaintext http SKU endpoint only allowed on loopback");
            }
        }
    }
    Ok(())
}

fn validate_sku_endpoint(endpoint: &str) -> Result<()> {
    validate_sku_endpoint_with_policy(endpoint, allow_loopback_sku_endpoints())
}

fn count_json_utf8_bytes(v: &serde_json::Value) -> u64 {
    match v {
        serde_json::Value::String(s) => s.len() as u64,
        serde_json::Value::Array(items) => items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(count_json_utf8_bytes(item))),
        serde_json::Value::Object(map) => map
            .values()
            .fold(0u64, |acc, val| acc.saturating_add(count_json_utf8_bytes(val))),
        _ => 0,
    }
}

fn messages_prompt_bytes(msgs: &[serde_json::Value]) -> u64 {
    msgs.iter().fold(0u64, |acc, m| {
        let content = count_json_utf8_bytes(&m["content"]);
        let tool_calls = count_json_utf8_bytes(&m["tool_calls"]);
        let fn_call = count_json_utf8_bytes(&m["function_call"]);
        acc.saturating_add(content)
            .saturating_add(tool_calls)
            .saturating_add(fn_call)
    })
}

fn is_payment_required_strike(reason: &str, sent_paid_units: u64, consumed: u64) -> bool {
    reason.contains("pay for") && sent_paid_units > consumed
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Sku {
    model_id: String,
    sku_id: String,
    provider_id: String,
    endpoint: String,
    price_um: u64,
    tokens_per_credit: u64,
    available: u64,
}

/// Parse an OpenRouter-style routing modifier suffix (`:cheapest`, `:fastest`).
fn parse_model_spec(spec: &str) -> (&str, RoutingMode) {
    if let Some(base) = spec.strip_suffix(":cheapest") {
        (base, RoutingMode::Cheapest)
    } else if let Some(base) = spec.strip_suffix(":fastest") {
        (base, RoutingMode::Fastest)
    } else {
        (spec, RoutingMode::Balanced)
    }
}

/// Extract ordered, deduplicated model specs from `body["model"]` and optional `body["models"]`.
fn extract_model_specs(body: &serde_json::Value) -> Result<Vec<String>> {
    let mut specs = Vec::new();
    let mut push = |s: &str| {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !specs.iter().any(|x| x == trimmed) {
            specs.push(trimmed.to_string());
        }
    };
    if let Some(primary) = body["model"].as_str() {
        push(primary);
    }
    if let Some(fallbacks) = body["models"].as_array() {
        for item in fallbacks {
            if let Some(s) = item.as_str() {
                push(s);
            }
        }
    }
    if specs.is_empty() {
        bail!("request has no model");
    }
    Ok(specs)
}

/// Resolve a bare model name to a 64-hex model id via local `--alias` or direct id match.
/// Hub names are not unique and never route.
fn resolve_model_id(aliases: &BTreeMap<String, String>, model: &str) -> Result<String> {
    match aliases.get(model) {
        Some(id) => Ok(id.clone()),
        None if model.len() == 64 && hex::decode(model).is_ok() => Ok(model.to_ascii_lowercase()),
        None => bail!(
            "model {model:?} is not a model id or a local --alias (hub names are not unique, so they never route)"
        ),
    }
}

fn price_cmp(a: &Sku, b: &Sku) -> std::cmp::Ordering {
    (a.price_um as u128 * b.tokens_per_credit.max(1) as u128)
        .cmp(&(b.price_um as u128 * a.tokens_per_credit.max(1) as u128))
}

fn balanced_key(s: &Sku, r: &ProviderRecord) -> (bool, u64, u128) {
    // Compare normalized price per token scaled by a bounded latency factor. Unmeasured providers
    // share a neutral 500ms prior so all-unmeasured rankings reduce identically to price_cmp.
    let price_scaled = (s.price_um as u128 * 1_000_000) / s.tokens_per_credit.max(1) as u128;
    let ttft_factor = if r.ewma_ttft_ms > 0 {
        1_000 + r.ewma_ttft_ms.min(10_000) as u128
    } else {
        1_500
    };
    let score = price_scaled.saturating_mul(ttft_factor) / 1_000;
    (r.strikes > 0, r.failures.saturating_sub(r.ok), score)
}

fn fastest_key(r: &ProviderRecord) -> (bool, u64, u64, std::cmp::Reverse<u64>) {
    let ttft_rank = if r.ewma_ttft_ms > 0 {
        r.ewma_ttft_ms
    } else {
        u64::MAX / 2
    };
    (
        r.strikes > 0,
        r.failures.saturating_sub(r.ok),
        ttft_rank,
        std::cmp::Reverse(r.ewma_tps_x10),
    )
}

fn rank_skus(skus: &mut [Sku], rep: &Reputation, mode: RoutingMode) {
    let rec = |s: &Sku| rep.providers.get(&s.provider_id).cloned().unwrap_or_default();
    skus.sort_by(|a, b| {
        let (ra, rb) = (rec(a), rec(b));
        match mode {
            RoutingMode::Cheapest => (ra.strikes > 0)
                .cmp(&(rb.strikes > 0))
                .then_with(|| price_cmp(a, b))
                .then_with(|| ra.failures.saturating_sub(ra.ok).cmp(&rb.failures.saturating_sub(rb.ok)))
                .then_with(|| {
                    let ta = if ra.ewma_ttft_ms > 0 { ra.ewma_ttft_ms } else { u64::MAX / 2 };
                    let tb = if rb.ewma_ttft_ms > 0 { rb.ewma_ttft_ms } else { u64::MAX / 2 };
                    ta.cmp(&tb)
                })
                .then_with(|| rb.ewma_tps_x10.cmp(&ra.ewma_tps_x10)),
            RoutingMode::Fastest => fastest_key(&ra)
                .cmp(&fastest_key(&rb))
                .then_with(|| price_cmp(a, b)),
            RoutingMode::Balanced => balanced_key(a, &ra)
                .cmp(&balanced_key(b, &rb))
                .then_with(|| price_cmp(a, b))
                .then_with(|| rb.ewma_tps_x10.cmp(&ra.ewma_tps_x10)),
        }
    });
}

/// Resolve and rank SKUs across `specs` using a fetched `/compute/models` JSON registry and
/// local reputation snapshot. Rejects hub names immediately.
fn resolve_candidates_from_registry(
    registry: &serde_json::Value,
    aliases: &BTreeMap<String, String>,
    specs: &[String],
    rep: &Reputation,
) -> Result<Vec<Sku>> {
    let mut resolved = Vec::with_capacity(specs.len());
    for spec in specs {
        let (base, mode) = parse_model_spec(spec);
        let id = resolve_model_id(aliases, base)?;
        resolved.push((id, mode));
    }
    let models = registry["models"].as_array();
    let mut out = Vec::new();
    let mut seen_skus = BTreeSet::new();
    for (id, mode) in &resolved {
        let Some(m) = models.and_then(|a| a.iter().find(|m| m["model_id"] == id.as_str())) else {
            continue;
        };
        let mut group: Vec<Sku> = m["skus"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| {
                let endpoint = s["endpoint"].as_str()?.trim_end_matches('/').to_string();
                if let Err(e) = validate_sku_endpoint(&endpoint) {
                    tracing::warn!(endpoint = %endpoint, error = %e, "skipping SKU with invalid endpoint");
                    return None;
                }
                Some(Sku {
                    model_id: id.clone(),
                    sku_id: s["sku_id"].as_str()?.to_string(),
                    provider_id: s["provider_id"].as_str()?.to_string(),
                    endpoint,
                    price_um: s["price_um"].as_u64()?,
                    tokens_per_credit: s["ai_tokens_per_credit"].as_u64()?.max(1),
                    available: s["available_credits"].as_u64().unwrap_or(0),
                })
            })
            .collect();
        rank_skus(&mut group, rep, *mode);
        for sku in group {
            if seen_skus.insert(sku.sku_id.clone()) {
                out.push(sku);
            }
        }
    }
    if out.is_empty() {
        bail!("no provider with an endpoint serves {:?}", specs);
    }
    Ok(out)
}

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::PAYMENT_REQUIRED
        || status.is_server_error()
}

/// Bound what we owe: a token is at least one byte (byte-level BPE).
/// Returns `(paid_units, claimed_units, bound_units, over_reported)`.
fn compute_settlement_units(
    prompt_bound: u64,
    completion_bytes: u64,
    max_tokens: u64,
    tokens_per_credit: u64,
    claimed_units: Option<u64>,
) -> (u64, u64, u64, bool) {
    let bound_tokens = prompt_bound + (completion_bytes + 8).min(max_tokens);
    let bound_units = bound_tokens.div_ceil(tokens_per_credit.max(1));
    let claimed = claimed_units.unwrap_or(bound_units);
    let paid = claimed.min(bound_units);
    (paid, claimed, bound_units, claimed > bound_units)
}

fn estimate_tps_x10(completion_bytes: u64, reported_completion_tokens: Option<u64>, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    let est_tokens = reported_completion_tokens
        .filter(|&t| t > 0)
        .unwrap_or_else(|| completion_bytes.div_ceil(4));
    if est_tokens == 0 {
        return 0;
    }
    (est_tokens as u128 * 10_000 / elapsed_ms as u128).min(u64::MAX as u128) as u64
}

const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

/// Incremental parser for OpenAI-compatible SSE streams that counts content delta bytes across
/// arbitrary TCP chunk boundaries for byte-level BPE settlement caps.
#[derive(Default, Debug)]
struct SseByteCounter {
    line_buf: Vec<u8>,
    dropping_oversized_line: bool,
    pub content_bytes: u64,
    pub reported_total_tokens: Option<u64>,
    pub reported_completion_tokens: Option<u64>,
    pub first_token_seen: bool,
    pub saw_done: bool,
}

impl SseByteCounter {
    /// Feed a raw chunk of SSE bytes. Returns `true` on the call that sees the first non-empty
    /// content delta (for TTFT measurement).
    fn push(&mut self, chunk: &[u8]) -> bool {
        let mut saw_first = false;
        let mut remaining = chunk;
        while let Some(pos) = remaining.iter().position(|&b| b == b'\n') {
            let seg = &remaining[..pos];
            remaining = &remaining[pos + 1..];
            if self.dropping_oversized_line {
                self.dropping_oversized_line = false;
                self.line_buf.clear();
                continue;
            }
            if self.line_buf.len().saturating_add(seg.len()) > MAX_SSE_LINE_BYTES {
                self.line_buf.clear();
                continue;
            }
            self.line_buf.extend_from_slice(seg);
            let mut line = std::mem::take(&mut self.line_buf);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if self.process_line(&line) {
                saw_first = true;
            }
        }
        if !remaining.is_empty() && !self.dropping_oversized_line {
            if self.line_buf.len().saturating_add(remaining.len()) > MAX_SSE_LINE_BYTES {
                self.line_buf.clear();
                self.dropping_oversized_line = true;
            } else {
                self.line_buf.extend_from_slice(remaining);
            }
        }
        saw_first
    }

    /// Flush a trailing line that lacked a final newline.
    fn finish(&mut self) -> bool {
        if self.dropping_oversized_line || self.line_buf.is_empty() {
            self.dropping_oversized_line = false;
            self.line_buf.clear();
            return false;
        }
        let mut line = std::mem::take(&mut self.line_buf);
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        self.process_line(&line)
    }

    fn process_line(&mut self, line: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(line) else {
            return false;
        };
        let Some(payload) = text.strip_prefix("data:") else {
            return false;
        };
        let payload = payload.trim();
        if payload == "[DONE]" {
            self.saw_done = true;
            return false;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
            return false;
        };
        let mut delta_bytes = 0u64;
        if let Some(choices) = v["choices"].as_array() {
            for c in choices {
                if let Some(s) = c["delta"]["content"].as_str() {
                    delta_bytes = delta_bytes.saturating_add(s.len() as u64);
                }
                if let Some(s) = c["delta"]["reasoning_content"].as_str() {
                    delta_bytes = delta_bytes.saturating_add(s.len() as u64);
                }
                if let Some(s) = c["delta"]["reasoning"].as_str() {
                    delta_bytes = delta_bytes.saturating_add(s.len() as u64);
                }
                if let Some(tcs) = c["delta"]["tool_calls"].as_array() {
                    for tc in tcs {
                        if let Some(args) = tc["function"]["arguments"].as_str() {
                            delta_bytes = delta_bytes.saturating_add(args.len() as u64);
                        }
                    }
                }
            }
        }
        if let Some(t) = v["usage"]["total_tokens"].as_u64() {
            self.reported_total_tokens = Some(t);
        }
        if let Some(t) = v["usage"]["completion_tokens"].as_u64() {
            self.reported_completion_tokens = Some(t);
        }
        if delta_bytes > 0 {
            self.content_bytes = self.content_bytes.saturating_add(delta_bytes);
            if !self.first_token_seen {
                self.first_token_seen = true;
                return true;
            }
        }
        false
    }
}

/// Settle a completed request locally: update reputation (strike or ok + EWMA), advance channel
/// `consumed` units, and return an optional final PayWord payment when the channel is exhausted.
fn settle_local_record(
    rep: &mut Reputation,
    book: &mut ComputeBook,
    cid: &str,
    sku: &Sku,
    prompt_bound: u64,
    completion_bytes: u64,
    max_tokens: u64,
    claimed_units: Option<u64>,
    ttft_ms: u64,
    tps_x10: u64,
) -> Result<(u64, u64, u64, Option<(u64, [u8; 32])>)> {
    let (units, claimed, bound_units, over_reported) = compute_settlement_units(
        prompt_bound,
        completion_bytes,
        max_tokens,
        sku.tokens_per_credit,
        claimed_units,
    );
    let r = rep.providers.entry(sku.provider_id.clone()).or_default();
    if over_reported {
        r.record_strike(now_epoch_s());
        tracing::warn!(provider = %sku.provider_id, claimed, bound_units, "provider over-reported usage");
    } else {
        r.ok += 1;
        r.record_timing(ttft_ms, tps_x10);
    }
    let mut final_pay = None;
    if let Some(b) = book.channels.get_mut(cid) {
        b.consumed = (b.consumed + units).min(b.credits);
        if b.consumed == b.credits {
            // No later request will carry this payment: pay the last units now.
            b.done = true;
            final_pay = Some((b.consumed, payword_token(&parse_id(&b.seed)?, b.credits, b.consumed)));
        }
    }
    Ok((units, claimed, bound_units, final_pay))
}

async fn send_final_pay(client: &reqwest::Client, endpoint: &str, cid: &str, units: u64, token: [u8; 32]) {
    if validate_sku_endpoint(endpoint).is_err() {
        tracing::warn!(channel = %cid, %endpoint, "refusing to send final payment to invalid endpoint");
        return;
    }
    let r = client
        .post(format!("{endpoint}/v1/compute/pay"))
        .header("x-compute-channel", cid)
        .header("x-compute-paid-units", units.to_string())
        .header("x-compute-token", hex::encode(token))
        .send()
        .await;
    if let Err(e) = r.and_then(|r| r.error_for_status()) {
        tracing::warn!(channel = %cid, error = %e, "final payment not delivered");
    }
}

/// Wrap a single JSON chat completion into a minimal OpenAI SSE payload when a client requests
/// `stream: true` against a provider that returned non-streaming JSON.
fn json_completion_to_sse(v: &serde_json::Value) -> String {
    let content = v["choices"]
        .as_array()
        .and_then(|cs| cs.first())
        .and_then(|c| c["message"]["content"].as_str())
        .unwrap_or("");
    let finish_reason = v["choices"]
        .as_array()
        .and_then(|cs| cs.first())
        .and_then(|c| c["finish_reason"].as_str())
        .unwrap_or("stop");
    let chunk = serde_json::json!({
        "id": v["id"].as_str().unwrap_or("chatcmpl-penumbra"),
        "object": "chat.completion.chunk",
        "model": v["model"],
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "content": content },
            "finish_reason": finish_reason,
        }],
        "penumbra_gateway": v["penumbra_gateway"],
    });
    format!("data: {chunk}\n\ndata: [DONE]\n\n")
}

fn build_models_response(
    registry: &serde_json::Value,
    aliases: &BTreeMap<String, String>,
) -> serde_json::Value {
    let mut aliases_by_model: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (alias, id) in aliases {
        aliases_by_model
            .entry(id.to_ascii_lowercase())
            .or_default()
            .push(alias.clone());
    }
    let data: Vec<_> = registry["models"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|m| {
            let skus = m["skus"].as_array()?;
            if skus.is_empty() {
                return None;
            }
            let model_id = m["model_id"].as_str()?.to_string();
            let distinct_providers: BTreeSet<&str> = skus
                .iter()
                .filter_map(|s| s["provider_id"].as_str())
                .collect();
            let provider_count = if distinct_providers.is_empty() {
                skus.len()
            } else {
                distinct_providers.len()
            };
            let min_uum_per_token = skus
                .iter()
                .filter_map(|s| {
                    let price_um = s["price_um"].as_u64()?;
                    let tpc = s["ai_tokens_per_credit"].as_u64()?.max(1);
                    Some((price_um as f64) / (tpc as f64))
                })
                .min_by(|a, b| a.total_cmp(b))
                .unwrap_or(0.0);
            let model_aliases = aliases_by_model
                .get(&model_id.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default();
            Some(serde_json::json!({
                "id": model_id,
                "object": "model",
                "name": m["name"],
                "aliases": model_aliases,
                "providers": provider_count,
                "pricing": {
                    "prompt_uum_per_token": min_uum_per_token,
                    "completion_uum_per_token": min_uum_per_token,
                }
            }))
        })
        .collect();
    serde_json::json!({ "object": "list", "data": data })
}

fn build_providers_response(rep: &Reputation) -> serde_json::Value {
    let data: Vec<_> = rep
        .providers
        .iter()
        .map(|(provider_id, r)| {
            serde_json::json!({
                "provider_id": provider_id,
                "ok": r.ok,
                "strikes": r.strikes,
                "failures": r.failures,
                "ewma_ttft_ms": r.ewma_ttft_ms,
                "ewma_tps_x10": r.ewma_tps_x10,
                "last_failure_epoch_s": r.last_failure_epoch_s,
            })
        })
        .collect();
    serde_json::json!({ "object": "list", "private": true, "data": data })
}

impl Gw {
    fn cx(&self) -> Ctx<'_> {
        Ctx {
            client: &self.client,
            rpc: &self.rpc,
            wallet_path: &self.wallet_path,
            profile: self.profile,
        }
    }

    /// Provider SKUs for `specs` (model ids or local aliases with optional `:cheapest`/`:fastest`
    /// modifiers), ranked best first.
    async fn candidates(&self, specs: &[String]) -> Result<Vec<Sku>> {
        // Validate every spec before hitting the RPC so hub names always fail fast.
        for spec in specs {
            let (base, _) = parse_model_spec(spec);
            let _ = resolve_model_id(&self.aliases, base)?;
        }
        let v: serde_json::Value = self
            .client
            .get(format!("{}/compute/models", self.rpc))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let rep = Reputation::load(&self.rep_path);
        resolve_candidates_from_registry(&v, &self.aliases, specs, &rep)
    }

    fn credits_held(&self, sku_id: &str) -> Result<u64> {
        let wf = PqWalletFile::load(&self.wallet_path).map_err(|e| anyhow!("{e}"))?;
        let denom = credit_denom(&parse_id(sku_id)?);
        Ok(wf
            .notes
            .iter()
            .filter(|n| !n.spent && n.denom == denom)
            .map(|n| n.note.amount)
            .sum())
    }

    /// An open channel (id) to one of `cands`, opening one (and minting credits) if needed.
    async fn channel_for(&self, cands: &[Sku], book: &mut ComputeBook) -> Result<(String, Sku)> {
        // Reuse an open channel, but never one with a struck provider while a clean one exists.
        let rep = Reputation::load(&self.rep_path);
        let struck = |s: &Sku| rep.providers.get(&s.provider_id).map_or(false, |r| r.strikes > 0);
        let clean_exists = cands.iter().any(|s| !struck(s));
        for s in cands {
            if clean_exists && struck(s) {
                continue;
            }
            if let Some((id, _)) = book
                .channels
                .iter()
                .find(|(_, c)| c.sku == s.sku_id && !c.done && c.consumed < c.credits)
            {
                return Ok((id.clone(), s.clone()));
            }
        }
        let size_for = |s: &Sku| {
            let trusted = rep
                .providers
                .get(&s.provider_id)
                .map_or(false, |r| r.ok >= PROBATION_REQUESTS && r.strikes == 0);
            if trusted {
                (self.channel_credits, self.channel_blocks)
            } else {
                (
                    self.channel_credits.min(PROBATION_CREDITS),
                    self.channel_blocks.min(PROBATION_BLOCKS),
                )
            }
        };
        let n = size_for(&cands[0]).0;
        let held_by: Vec<u64> = cands
            .iter()
            .map(|s| self.credits_held(&s.sku_id).unwrap_or(0))
            .collect();
        let (i, s) = cands
            .iter()
            .enumerate()
            .find(|(i, s)| held_by[*i] >= n || s.available >= n - held_by[*i])
            .ok_or_else(|| anyhow!("no provider has capacity for {n} more credits"))?;
        let (n, blocks) = size_for(s);
        let cx = self.cx();
        let sid = parse_id(&s.sku_id)?;
        let um = asset_id_from_denom(UM);
        let credit = credit_asset_id(&sid);
        let denom = credit_denom(&sid);
        if held_by[i] < n {
            let need = n - held_by[i];
            let um_paid = need
                .checked_mul(s.price_um)
                .ok_or_else(|| anyhow!("amount overflows"))?;
            cx.run(
                &[(UM, um_paid)],
                vec![(denom.clone(), need, credit)],
                vec![ExternalValueFlow::ComputeCreditMint {
                    sku_id: sid,
                    um_asset_id: um,
                    credit_asset_id: credit,
                    credits: need,
                    um_paid,
                }],
            )
            .await?;
            tracing::info!(sku = %s.sku_id, need, um_paid, "minted credits");
        }
        let status = super::get_status(&self.client, &self.rpc).await?;
        let height = status.height;
        let chain_id = status
            .rest
            .get("chain_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let cid = channel_id_from_nonce(&super::random_32());
        let master_seed = super::random_32();
        let seed = super::derive_channel_payword_seed(&master_seed, &cid, chain_id);
        let nft = channel_nft_asset_id(&cid);
        cx.run(
            &[(&denom, n)],
            vec![(format!("computechannel_{}", hex::encode(cid)), 1, nft)],
            vec![ExternalValueFlow::ComputeChannelOpen {
                channel_id: cid,
                sku_id: sid,
                credit_asset_id: credit,
                credits: n,
                hash_root: chain_hash(&seed, n),
                expiry_height: height + blocks,
                channel_nft_id: nft,
            }],
        )
        .await?;
        let id = hex::encode(cid);
        book.channels.insert(
            id.clone(),
            BuyerChannel {
                sku: s.sku_id.clone(),
                credits: n,
                seed: hex::encode(seed),
                consumed: 0,
                done: false,
            },
        );
        book.save(&self.book_path)?;
        tracing::info!(channel = %id, sku = %s.sku_id, credits = n, "opened channel");
        Ok((id, s.clone()))
    }

    /// Execute `/v1/chat/completions` with automatic failover across up to `MAX_FAILOVER_ATTEMPTS`
    /// ranked candidate SKUs. Returns a ready HTTP `Response` (JSON or SSE stream) and releases
    /// `guard` only after settlement finishes.
    async fn chat(
        &self,
        mut body: serde_json::Value,
        provider_client: &reqwest::Client,
        guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<Response> {
        let specs = extract_model_specs(&body)?;
        let want_stream = body["stream"].as_bool().unwrap_or(false);
        let max_tokens = body["max_tokens"]
            .as_u64()
            .unwrap_or(DEFAULT_MAX_TOKENS)
            .clamp(1, DEFAULT_MAX_TOKENS * 32);
        body["max_tokens"] = max_tokens.into();
        if let Some(obj) = body.as_object_mut() {
            // Strip gateway-only fallback array before forwarding to provider.
            obj.remove("models");
        }
        let msgs = body["messages"].as_array().cloned().unwrap_or_default();
        let prompt_bytes = messages_prompt_bytes(&msgs);
        let prompt_bound = prompt_bytes + PROMPT_SLACK_TOKENS + PER_MESSAGE_SLACK_TOKENS * msgs.len() as u64;
        let cands = self.candidates(&specs).await?;

        let mut failed_skus = BTreeSet::new();
        let mut last_err = String::new();
        let mut channel_rollover_used = false;

        for attempt in 0..MAX_FAILOVER_ATTEMPTS {
            let eligible: Vec<Sku> = cands
                .iter()
                .filter(|s| !failed_skus.contains(&s.sku_id))
                .cloned()
                .collect();
            if eligible.is_empty() {
                break;
            }
            let mut book = ComputeBook::load(&self.book_path)?;
            let (cid, sku) = self.channel_for(&eligible, &mut book).await?;
            if let Err(e) = validate_sku_endpoint(&sku.endpoint) {
                last_err = format!("provider {} invalid endpoint: {e}", sku.provider_id);
                failed_skus.insert(sku.sku_id.clone());
                continue;
            }
            let ch = book.channels.get(&cid).cloned().expect("just found");

            let mut fwd_body = body.clone();
            fwd_body["model"] = sku.model_id.clone().into();

            // Advance upfront PayWord units on fresh/exhausted channels so the provider's
            // `paid_units >= consumed_units + 1` check passes cleanly (P3-04).
            let prompt_bound_toks = prompt_bytes;
            let max_toks = fwd_body["max_tokens"].as_u64().unwrap_or(1024);
            let tpc = sku.tokens_per_credit.max(1);
            let sent_paid_units = prepay::compute_upfront_prepay_units(
                ch.consumed,
                ch.credits,
                prompt_bound_toks,
                max_toks,
                tpc,
                4,
            );

            let mut req = provider_client
                .post(format!("{}/v1/chat/completions", sku.endpoint))
                .json(&fwd_body)
                .header("x-compute-channel", &cid)
                .header("x-compute-paid-units", sent_paid_units.to_string());
            if sent_paid_units > 0 {
                req = req.header(
                    "x-compute-token",
                    hex::encode(payword_token(
                        &parse_id(&ch.seed)?,
                        ch.credits,
                        sent_paid_units,
                    )),
                );
            }

            let started = Instant::now();
            let mut rep = Reputation::load(&self.rep_path);
            let resp = match tokio::time::timeout(PROVIDER_HEADER_TIMEOUT, req.send()).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("provider {} transport error: {e}", sku.provider_id);
                    tracing::warn!(attempt, sku = %sku.sku_id, error = %e, "provider transport error; failing over");
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
                Err(_) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("provider {} timed out waiting for headers", sku.provider_id);
                    tracing::warn!(attempt, sku = %sku.sku_id, "provider header timeout; failing over");
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
            };

            let status = resp.status();
            let request_units = resp
                .headers()
                .get("x-compute-request-units")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok());
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();

            if status == reqwest::StatusCode::PAYMENT_REQUIRED {
                let text = tokio::time::timeout(PROVIDER_BODY_TIMEOUT, resp.text())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                tracing::warn!(channel = %cid, reason = %text, "provider refused channel");
                let is_strike = is_payment_required_strike(&text, sent_paid_units, ch.consumed);
                let r = rep.providers.entry(sku.provider_id.clone()).or_default();
                if is_strike {
                    r.record_strike(now_epoch_s());
                } else {
                    r.record_failure(now_epoch_s());
                }
                if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                if let Some(c) = book.channels.get_mut(&cid) {
                    c.done = true;
                }
                book.save(&self.book_path)?;
                last_err = format!("provider {} refused channel: {text}", sku.provider_id);
                // On a strike always move to another provider. On a non-strike channel refusal
                // (exhausted/expired), fail over if another provider exists, or reopen once.
                if is_strike || eligible.len() > 1 || channel_rollover_used {
                    failed_skus.insert(sku.sku_id.clone());
                } else {
                    channel_rollover_used = true;
                }
                continue;
            }

            if !status.is_success() {
                let text = tokio::time::timeout(PROVIDER_BODY_TIMEOUT, resp.text())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                if is_retryable_status(status) {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("provider {} returned {status}: {text}", sku.provider_id);
                    tracing::warn!(attempt, sku = %sku.sku_id, %status, "retryable provider error; failing over");
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
                // Non-retryable 4xx (e.g., invalid client payload): return immediately.
                let v: serde_json::Value =
                    serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "error": text }));
                let code = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                return Ok((code, Json(v)).into_response());
            }

            // Streaming SSE path: forward chunks live and settle exact PayWord units when done.
            if want_stream && content_type.contains("text/event-stream") {
                let client = provider_client.clone();
                let rep_path = self.rep_path.clone();
                let book_path = self.book_path.clone();
                let provider_id = sku.provider_id.clone();
                let cid_header = cid.clone();
                let bound_ceiling = (prompt_bound + max_tokens).div_ceil(sku.tokens_per_credit.max(1));

                let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(16);
                tokio::spawn(async move {
                    let _guard = guard;
                    let mut upstream = resp.bytes_stream();
                    let mut counter = SseByteCounter::default();
                    let mut ttft_ms: u64 = 0;

                    while let Some(item) = upstream.next().await {
                        match item {
                            Ok(chunk) => {
                                if counter.push(&chunk) && ttft_ms == 0 {
                                    ttft_ms = started.elapsed().as_millis().max(1) as u64;
                                }
                                if tx.send(Ok(chunk)).await.is_err() {
                                    // Client disconnected; break so settlement still runs.
                                    break;
                                }
                            }
                            Err(e) => {
                                tracing::warn!(channel = %cid, error = %e, "upstream SSE stream error");
                                let _ = tx.send(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))).await;
                                break;
                            }
                        }
                    }
                    if counter.finish() && ttft_ms == 0 {
                        ttft_ms = started.elapsed().as_millis().max(1) as u64;
                    }
                    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
                    if ttft_ms == 0 {
                        ttft_ms = elapsed_ms;
                    }
                    let claimed_units = request_units.or_else(|| {
                        counter
                            .reported_total_tokens
                            .map(|t| t.div_ceil(sku.tokens_per_credit.max(1)))
                    });
                    let tps_x10 = estimate_tps_x10(
                        counter.content_bytes,
                        counter.reported_completion_tokens,
                        elapsed_ms,
                    );
                    let mut rep = Reputation::load(&rep_path);
                    let mut book = match ComputeBook::load(&book_path) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::error!(channel = %cid, error = %e, "failed to load compute book for SSE settlement");
                            return;
                        }
                    };
                    match settle_local_record(
                        &mut rep,
                        &mut book,
                        &cid,
                        &sku,
                        prompt_bound,
                        counter.content_bytes,
                        max_tokens,
                        claimed_units,
                        ttft_ms,
                        tps_x10,
                    ) {
                        Ok((units, claimed, bound_units, final_pay)) => {
                            if let Err(e) = rep.save(&rep_path) {
                                tracing::error!(error = %e, "failed to persist gateway reputation");
                            }
                            if let Err(e) = book.save(&book_path) {
                                tracing::error!(channel = %cid, error = %e, "failed to save compute book after SSE settlement");
                            }
                            tracing::debug!(channel = %cid, provider = %sku.provider_id, paid_units = units, claimed, bound_units, ttft_ms, tps_x10, "settled SSE stream");
                            if let Some((paid, token)) = final_pay {
                                send_final_pay(&client, &sku.endpoint, &cid, paid, token).await;
                            }
                        }
                        Err(e) => {
                            tracing::error!(channel = %cid, error = %e, "failed to settle SSE stream");
                        }
                    }
                });

                let body_stream = futures::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                });
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                    .header(header::CACHE_CONTROL, "no-cache")
                    .header("x-penumbra-provider", provider_id)
                    .header("x-penumbra-channel", cid_header)
                    .header("x-penumbra-bound-units", bound_ceiling.to_string())
                    .body(Body::from_stream(body_stream))?;
                return Ok(response);
            }

            // Non-streaming JSON path (also used when a provider ignores stream:true and replies JSON).
            let text = match tokio::time::timeout(PROVIDER_BODY_TIMEOUT, resp.text()).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("provider {} body read error: {e}", sku.provider_id);
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
                Err(_) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("provider {} timed out reading body", sku.provider_id);
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
            };
            let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
            let mut v: serde_json::Value =
                serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "error": text }));
            let completion_bytes: u64 = v["choices"]
                .as_array()
                .map(|cs| {
                    cs.iter()
                        .map(|c| {
                            let content = c["message"]["content"].as_str().map_or(0, |t| t.len() as u64);
                            let reasoning = c["message"]["reasoning_content"]
                                .as_str()
                                .map_or(0, |t| t.len() as u64);
                            let tool_calls = count_json_utf8_bytes(&c["message"]["tool_calls"]);
                            content + reasoning + tool_calls
                        })
                        .sum()
                })
                .unwrap_or(0);
            let reported_completion_tokens = v["usage"]["completion_tokens"].as_u64();
            let tps_x10 = estimate_tps_x10(completion_bytes, reported_completion_tokens, elapsed_ms);
            let (units, claimed, bound_units, final_pay) = settle_local_record(
                &mut rep,
                &mut book,
                &cid,
                &sku,
                prompt_bound,
                completion_bytes,
                max_tokens,
                request_units,
                elapsed_ms,
                tps_x10,
            )?;
            if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
            book.save(&self.book_path)?;
            if let Some((paid, token)) = final_pay {
                send_final_pay(provider_client, &sku.endpoint, &cid, paid, token).await;
            }
            v["penumbra_gateway"] = serde_json::json!({
                "provider": sku.provider_id,
                "paid_units": units,
                "claimed_units": claimed,
                "bound_units": bound_units,
            });
            if want_stream {
                let sse = json_completion_to_sse(&v);
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                    .header(header::CACHE_CONTROL, "no-cache")
                    .header("x-penumbra-provider", sku.provider_id)
                    .header("x-penumbra-channel", cid)
                    .header("x-penumbra-bound-units", bound_units.to_string())
                    .body(Body::from(sse))?;
                return Ok(response);
            }
            return Ok((StatusCode::OK, Json(v)).into_response());
        }

        if last_err.is_empty() {
            bail!("no eligible compute providers available");
        }
        bail!("all provider attempts failed (max {MAX_FAILOVER_ATTEMPTS}); last error: {last_err}")
    }
    async fn embeddings(
        &self,
        body: serde_json::Value,
        provider_client: &reqwest::Client,
        _guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<Response> {
        let specs = extract_model_specs(&body)?;
        let bound_bytes = prepay::embeddings_prompt_bytes(&body["input"]);
        let cands = self.candidates(&specs).await?;

        let mut failed_skus = BTreeSet::new();
        let mut last_err = String::from("all embeddings providers failed");
        let mut channel_rollover_used = false;

        for attempt in 0..MAX_FAILOVER_ATTEMPTS {
            let eligible: Vec<Sku> = cands
                .iter()
                .filter(|s| !failed_skus.contains(&s.sku_id))
                .cloned()
                .collect();
            if eligible.is_empty() {
                break;
            }
            let mut book = ComputeBook::load(&self.book_path)?;
            let (cid, sku) = self.channel_for(&eligible, &mut book).await?;
            if let Err(e) = validate_sku_endpoint(&sku.endpoint) {
                last_err = format!("provider {} invalid endpoint: {e}", sku.provider_id);
                failed_skus.insert(sku.sku_id.clone());
                continue;
            }
            let ch = book.channels.get(&cid).cloned().expect("just found");
            let bound_units = prepay::embeddings_bound_units(&body["input"], sku.tokens_per_credit);
            let prepay_step = bound_units.max(1);
            let sent_paid_units = ch
                .consumed
                .saturating_add(prepay_step)
                .min(ch.credits);

            let mut fwd = body.clone();
            fwd["model"] = serde_json::json!(sku.model_id);
            let mut req = provider_client
                .post(format!("{}/v1/embeddings", sku.endpoint))
                .json(&fwd)
                .header("x-compute-channel", &cid)
                .header("x-compute-paid-units", sent_paid_units.to_string());
            if sent_paid_units > 0 {
                req = req.header(
                    "x-compute-token",
                    hex::encode(payword_token(
                        &parse_id(&ch.seed)?,
                        ch.credits,
                        sent_paid_units,
                    )),
                );
            }

            let started = Instant::now();
            let mut rep = Reputation::load(&self.rep_path);
            let resp = match tokio::time::timeout(PROVIDER_HEADER_TIMEOUT, req.send()).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("embeddings transport error: {e}");
                    tracing::warn!(attempt, sku = %sku.sku_id, error = %e, "embeddings transport error; failing over");
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
                Err(_) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("embeddings provider {} timed out waiting for headers", sku.provider_id);
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
            };

            let status = resp.status();
            let request_units = resp
                .headers()
                .get("x-compute-request-units")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok());

            if status == reqwest::StatusCode::PAYMENT_REQUIRED {
                let text = tokio::time::timeout(PROVIDER_BODY_TIMEOUT, resp.text())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                let is_strike = is_payment_required_strike(&text, sent_paid_units, ch.consumed);
                let r = rep.providers.entry(sku.provider_id.clone()).or_default();
                if is_strike {
                    r.record_strike(now_epoch_s());
                } else {
                    r.record_failure(now_epoch_s());
                }
                if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                if let Some(c) = book.channels.get_mut(&cid) {
                    c.done = true;
                }
                book.save(&self.book_path)?;
                last_err = format!("embeddings provider {} refused channel: {text}", sku.provider_id);
                if is_strike || eligible.len() > 1 || channel_rollover_used {
                    failed_skus.insert(sku.sku_id.clone());
                } else {
                    channel_rollover_used = true;
                }
                continue;
            }

            if !status.is_success() {
                let text = tokio::time::timeout(PROVIDER_BODY_TIMEOUT, resp.text())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                if is_retryable_status(status) {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("embeddings HTTP {status}: {text}");
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
                let v: serde_json::Value =
                    serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "error": text }));
                let code = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                return Ok((code, Json(v)).into_response());
            }

            let text = match tokio::time::timeout(PROVIDER_BODY_TIMEOUT, resp.text()).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("embeddings body read error: {e}");
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
                Err(_) => {
                    rep.providers
                        .entry(sku.provider_id.clone())
                        .or_default()
                        .record_failure(now_epoch_s());
                    if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
                    last_err = format!("embeddings provider {} timed out reading body", sku.provider_id);
                    failed_skus.insert(sku.sku_id.clone());
                    continue;
                }
            };
            let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
            let mut v: serde_json::Value =
                serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "error": text }));
            let (units, claimed, settled_bound_units, final_pay) = settle_local_record(
                &mut rep,
                &mut book,
                &cid,
                &sku,
                bound_bytes,
                0,
                0,
                request_units,
                elapsed_ms,
                0,
            )?;
            if let Err(e) = rep.save(&self.rep_path) {
                tracing::error!(error = %e, "failed to persist gateway reputation");
            }
            book.save(&self.book_path)?;
            if let Some((paid, token)) = final_pay {
                send_final_pay(provider_client, &sku.endpoint, &cid, paid, token).await;
            }
            v["penumbra_gateway"] = serde_json::json!({
                "provider": sku.provider_id,
                "channel": cid,
                "paid_units": units,
                "claimed_units": claimed,
                "bound_bytes": bound_bytes,
                "bound_units": settled_bound_units.max(bound_units),
            });
            return Ok((StatusCode::OK, Json(v)).into_response());
        }

        bail!("all embeddings provider attempts failed (max {MAX_FAILOVER_ATTEMPTS}); last error: {last_err}")
    }
}

async fn chat(State(s): State<Arc<Shared>>, Json(body): Json<serde_json::Value>) -> Response {
    let guard = s.lock.clone().lock_owned().await;
    match s.gw.chat(body, &s.provider_client, guard).await {
        Ok(resp) => resp,
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": { "message": format!("{e:#}") } })),
        )
            .into_response(),
    }
}

async fn models(State(s): State<Arc<Shared>>) -> impl IntoResponse {
    let v: serde_json::Value = match s
        .gw
        .client
        .get(format!("{}/compute/models", s.gw.rpc))
        .send()
        .await
    {
        Ok(r) => r.json().await.unwrap_or_default(),
        Err(_) => serde_json::Value::Null,
    };
    Json(build_models_response(&v, &s.gw.aliases))
}

async fn providers(State(s): State<Arc<Shared>>) -> impl IntoResponse {
    let rep = Reputation::load(&s.gw.rep_path);
    Json(build_providers_response(&rep))
}

async fn health(State(s): State<Arc<Shared>>) -> impl IntoResponse {
    let rep = Reputation::load(&s.gw.rep_path);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "aliases": s.gw.aliases.len(),
            "tracked_providers": rep.providers.len(),
            "max_failover_attempts": MAX_FAILOVER_ATTEMPTS,
        })),
    )
}

async fn anthropic_messages(
    State(s): State<Arc<Shared>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let want_stream = body["stream"].as_bool().unwrap_or(false);
    let model = body["model"].as_str().unwrap_or("").to_string();
    let mut oai_req = anthropic::anthropic_to_openai_request(&body);
    oai_req["stream"] = serde_json::json!(false);
    let _g = s.lock.clone().lock_owned().await;
    match s.gw.chat(oai_req, &s.provider_client, _g).await {
        Ok(resp) => {
            if !resp.status().is_success() {
                return resp;
            }
            let bytes = match axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024).await {
                Ok(b) => b,
                Err(e) => {
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(serde_json::json!({ "error": { "message": e.to_string() } })),
                    )
                        .into_response();
                }
            };
            let oai_json: serde_json::Value =
                serde_json::from_slice(&bytes).unwrap_or_default();
            let ant = anthropic::openai_to_anthropic_response(&oai_json, &model);
            if want_stream {
                let payload = anthropic::anthropic_sse_events_from_response(&ant).join("");
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .header(header::CACHE_CONTROL, "no-cache")
                    .body(Body::from(payload))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            } else {
                (StatusCode::OK, Json(ant)).into_response()
            }
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": { "message": format!("{e:#}") } })),
        )
            .into_response(),
    }
}

async fn embeddings(
    State(s): State<Arc<Shared>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let guard = s.lock.clone().lock_owned().await;
    match s.gw.embeddings(body, &s.provider_client, guard).await {
        Ok(resp) => resp,
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": { "message": format!("{e:#}") } })),
        )
            .into_response(),
    }
}

fn build_provider_http_client() -> Result<reqwest::Client> {
    let allow_loopback = allow_loopback_sku_endpoints();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SsrfGuardedResolver { allow_loopback }))
        .timeout(PROVIDER_BODY_TIMEOUT)
        .build()
        .map_err(|e| anyhow!("build provider HTTP client: {e}"))
}

fn ensure_bind_auth(bind: SocketAddr, auth_token: Option<&str>) -> Result<()> {
    if !bind.ip().is_loopback() && auth_token.is_none() {
        bail!(
            "refusing to bind compute gateway on non-loopback address {bind} without PENUMBRA_GATEWAY_TOKEN"
        );
    }
    Ok(())
}

fn build_gateway_router(gw: Gw, auth_token: Option<String>) -> Result<Router> {
    let provider_client = build_provider_http_client()?;
    let shared = Arc::new(Shared {
        gw,
        provider_client,
        auth_token,
        lock: Arc::new(Mutex::new(())),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/messages", post(anthropic_messages))
        .route("/v1/embeddings", post(embeddings))
        .route("/v1/models", get(models))
        .route("/v1/providers", get(providers))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_GATEWAY_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            shared.clone(),
            gateway_auth_middleware,
        ))
        .with_state(shared);
    Ok(app)
}

pub async fn serve(gw: Gw, bind: SocketAddr) -> Result<()> {
    let auth_token = std::env::var("PENUMBRA_GATEWAY_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    ensure_bind_auth(bind, auth_token.as_deref())?;
    println!("penumbra-2 compute gateway on http://{bind}/v1 (OpenAI/OpenRouter/Anthropic-compatible)");
    let app = build_gateway_router(gw, auth_token)?;
    axum::serve(tokio::net::TcpListener::bind(bind).await?, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_id(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn mk_sku(model_id: &str, sku_id: &str, provider_id: &str, price_um: u64, tpc: u64) -> Sku {
        Sku {
            model_id: model_id.to_string(),
            sku_id: sku_id.to_string(),
            provider_id: provider_id.to_string(),
            endpoint: format!("https://{provider_id}.example"),
            price_um,
            tokens_per_credit: tpc,
            available: 1_000,
        }
    }

    #[test]
    fn parse_model_spec_modifiers() {
        assert_eq!(parse_model_spec("llama:cheapest"), ("llama", RoutingMode::Cheapest));
        assert_eq!(parse_model_spec("llama:fastest"), ("llama", RoutingMode::Fastest));
        assert_eq!(parse_model_spec("llama"), ("llama", RoutingMode::Balanced));
        let id = mk_id(0xab);
        let id_fast = format!("{id}:fastest");
        assert_eq!(parse_model_spec(&id_fast), (id.as_str(), RoutingMode::Fastest));
        assert_eq!(parse_model_spec("foo:unknown"), ("foo:unknown", RoutingMode::Balanced));
    }

    #[test]
    fn extract_and_resolve_fallback_models() {
        let id_a = mk_id(0x01);
        let id_b = mk_id(0x02);
        let mut aliases = BTreeMap::new();
        aliases.insert("fast-a".to_string(), id_a.clone());
        aliases.insert("cheap-b".to_string(), id_b.clone());

        let body = serde_json::json!({
            "model": "fast-a:fastest",
            "models": ["fast-a:fastest", "cheap-b:cheapest", id_b]
        });
        let specs = extract_model_specs(&body).unwrap();
        assert_eq!(specs, vec!["fast-a:fastest", "cheap-b:cheapest", id_b.as_str()]);

        let body_only_models = serde_json::json!({
            "models": ["cheap-b:cheapest"]
        });
        assert_eq!(
            extract_model_specs(&body_only_models).unwrap(),
            vec!["cheap-b:cheapest"]
        );

        assert!(extract_model_specs(&serde_json::json!({})).is_err());

        // Hub names are rejected even with a modifier.
        let hub_err = resolve_candidates_from_registry(
            &serde_json::json!({ "models": [] }),
            &aliases,
            &["meta-llama/Llama-3:cheapest".to_string()],
            &Reputation::default(),
        );
        assert!(hub_err.is_err());

        let registry = serde_json::json!({
            "models": [
                {
                    "model_id": id_a,
                    "name": "Model A",
                    "skus": [
                        { "sku_id": "sku-a1", "provider_id": "p1", "endpoint": "https://p1", "price_um": 50, "ai_tokens_per_credit": 100, "available_credits": 100 }
                    ]
                },
                {
                    "model_id": id_b,
                    "name": "Model B",
                    "skus": [
                        { "sku_id": "sku-b1", "provider_id": "p2", "endpoint": "https://p2", "price_um": 10, "ai_tokens_per_credit": 100, "available_credits": 100 },
                        { "sku_id": "sku-b2", "provider_id": "p3", "endpoint": "https://p3", "price_um": 5, "ai_tokens_per_credit": 100, "available_credits": 100 }
                    ]
                }
            ]
        });
        let cands = resolve_candidates_from_registry(&registry, &aliases, &specs, &Reputation::default()).unwrap();
        // Primary model A first, then fallback model B sorted :cheapest (sku-b2 before sku-b1), deduplicated.
        let ids: Vec<&str> = cands.iter().map(|s| s.sku_id.as_str()).collect();
        assert_eq!(ids, vec!["sku-a1", "sku-b2", "sku-b1"]);
    }

    #[test]
    fn rank_skus_respects_strikes_and_ewma_speed() {
        let model = mk_id(0x0a);
        let mut rep = Reputation::default();
        rep.providers.insert(
            "struck_cheap_fast".to_string(),
            ProviderRecord { ok: 10, strikes: 1, failures: 0, ewma_ttft_ms: 50, ewma_tps_x10: 900, last_failure_epoch_s: 100 },
        );
        rep.providers.insert(
            "cheap_slow".to_string(),
            ProviderRecord { ok: 5, strikes: 0, failures: 0, ewma_ttft_ms: 2_000, ewma_tps_x10: 150, last_failure_epoch_s: 0 },
        );
        rep.providers.insert(
            "mid_fast".to_string(),
            ProviderRecord { ok: 5, strikes: 0, failures: 0, ewma_ttft_ms: 120, ewma_tps_x10: 700, last_failure_epoch_s: 0 },
        );
        rep.providers.insert(
            "mid_faster".to_string(),
            ProviderRecord { ok: 5, strikes: 0, failures: 0, ewma_ttft_ms: 120, ewma_tps_x10: 1_200, last_failure_epoch_s: 0 },
        );

        let base = vec![
            mk_sku(&model, "s-struck", "struck_cheap_fast", 1, 1_000),
            mk_sku(&model, "s-cheap-slow", "cheap_slow", 100, 1_000),
            mk_sku(&model, "s-mid-fast", "mid_fast", 120, 1_000),
            mk_sku(&model, "s-mid-faster", "mid_faster", 120, 1_000),
        ];

        // :cheapest picks cheap_slow first, struck provider always last.
        let mut cheap = base.clone();
        rank_skus(&mut cheap, &rep, RoutingMode::Cheapest);
        let cheap_ids: Vec<&str> = cheap.iter().map(|s| s.sku_id.as_str()).collect();
        assert_eq!(cheap_ids, vec!["s-cheap-slow", "s-mid-faster", "s-mid-fast", "s-struck"]);

        // :fastest picks lowest TTFT then highest TPS, struck provider always last.
        let mut fast = base.clone();
        rank_skus(&mut fast, &rep, RoutingMode::Fastest);
        let fast_ids: Vec<&str> = fast.iter().map(|s| s.sku_id.as_str()).collect();
        assert_eq!(fast_ids, vec!["s-mid-faster", "s-mid-fast", "s-cheap-slow", "s-struck"]);

        // Balanced penalizes slow TTFT (2000ms vs 120ms), struck provider always last.
        let mut bal = base.clone();
        rank_skus(&mut bal, &rep, RoutingMode::Balanced);
        let bal_ids: Vec<&str> = bal.iter().map(|s| s.sku_id.as_str()).collect();
        assert_eq!(bal_ids, vec!["s-mid-faster", "s-mid-fast", "s-cheap-slow", "s-struck"]);
    }

    #[test]
    fn sse_byte_counter_and_bpe_cap() {
        let mut counter = SseByteCounter::default();
        // Split a single SSE line across two arbitrary TCP chunks + CRLF ending.
        assert!(!counter.push(b"data: {\"choices\":[{\"delta\":{\"con"));
        assert!(counter.push(b"tent\":\"Hello\"}}]}\r\n\r\n"));
        // Second content chunk must NOT re-trigger first_token_seen.
        assert!(!counter.push(
            b"data: {\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\
              data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"!\"}}],\"usage\":{\"total_tokens\":42,\"completion_tokens\":10}}\n\
              data: [DONE]"
        ));
        assert!(!counter.finish());
        assert!(counter.saw_done);
        // "Hello" (5) + " world" (6) + "!" (1) = 12 bytes
        assert_eq!(counter.content_bytes, 12);
        assert_eq!(counter.reported_total_tokens, Some(42));
        assert_eq!(counter.reported_completion_tokens, Some(10));

        // BPE upper bound: prompt_bound (300) + min(12 + 8, max_tokens=100) = 320 -> ceil(320 / 100) = 4 units.
        let (paid, claimed, bound, over) = compute_settlement_units(300, 12, 100, 100, Some(9));
        assert_eq!((paid, claimed, bound, over), (4, 9, 4, true));

        let (paid_ok, claimed_ok, bound_ok, over_ok) = compute_settlement_units(300, 12, 100, 100, Some(3));
        assert_eq!((paid_ok, claimed_ok, bound_ok, over_ok), (3, 3, 4, false));
    }

    #[test]
    fn provider_record_legacy_json_deserialization_and_ewma() {
        let legacy = r#"{
            "providers": {
                "p_old": { "ok": 7, "strikes": 1, "failures": 2 },
                "p_new": { "ok": 3, "strikes": 0, "failures": 1, "ewma_ttft_ms": 200, "ewma_tps_x10": 500, "last_failure_epoch_s": 1700000000 }
            }
        }"#;
        let mut rep: Reputation = serde_json::from_str(legacy).expect("legacy JSON must deserialize");
        let old = rep.providers.get_mut("p_old").unwrap();
        assert_eq!(old.ok, 7);
        assert_eq!(old.strikes, 1);
        assert_eq!(old.failures, 2);
        assert_eq!(old.ewma_ttft_ms, 0);
        assert_eq!(old.ewma_tps_x10, 0);
        assert_eq!(old.last_failure_epoch_s, 0);

        // First timing initializes EWMA directly; second smooths with alpha=1/4.
        old.record_timing(400, 800);
        assert_eq!(old.ewma_ttft_ms, 400);
        assert_eq!(old.ewma_tps_x10, 800);
        old.record_timing(800, 400);
        assert_eq!(old.ewma_ttft_ms, 500);
        assert_eq!(old.ewma_tps_x10, 700);
        // Zero sample leaves EWMA unchanged.
        old.record_timing(0, 0);
        assert_eq!(old.ewma_ttft_ms, 500);
        assert_eq!(old.ewma_tps_x10, 700);

        let new_rec = rep.providers.get("p_new").unwrap();
        assert_eq!(new_rec.ewma_ttft_ms, 200);
        assert_eq!(new_rec.ewma_tps_x10, 500);
        assert_eq!(new_rec.last_failure_epoch_s, 1_700_000_000);
    }

    #[test]
    fn discovery_models_and_providers_json() {
        let id = mk_id(0x42);
        let mut aliases = BTreeMap::new();
        aliases.insert("default".to_string(), id.clone());
        let registry = serde_json::json!({
            "models": [
                {
                    "model_id": id,
                    "name": "TestModel",
                    "skus": [
                        { "provider_id": "p1", "price_um": 200, "ai_tokens_per_credit": 1000 },
                        { "provider_id": "p2", "price_um": 50, "ai_tokens_per_credit": 1000 }
                    ]
                },
                {
                    "model_id": mk_id(0x99),
                    "name": "NoProviders",
                    "skus": []
                }
            ]
        });
        let out = build_models_response(&registry, &aliases);
        let arr = out["data"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], id);
        assert_eq!(arr[0]["providers"], 2);
        assert_eq!(arr[0]["aliases"], serde_json::json!(["default"]));
        assert_eq!(arr[0]["pricing"]["prompt_uum_per_token"], 0.05);
        assert_eq!(arr[0]["pricing"]["completion_uum_per_token"], 0.05);

        let mut rep = Reputation::default();
        rep.providers.insert(
            "p1".to_string(),
            ProviderRecord { ok: 4, strikes: 0, failures: 1, ewma_ttft_ms: 150, ewma_tps_x10: 620, last_failure_epoch_s: 123 },
        );
        let pout = build_providers_response(&rep);
        assert_eq!(pout["private"], true);
        assert_eq!(pout["data"][0]["provider_id"], "p1");
        assert_eq!(pout["data"][0]["ewma_ttft_ms"], 150);
    }

    #[test]
    fn p3_04_upfront_prepay_and_non_strike_on_unpaid_402() {
        // Fresh channel advances >= ch.consumed + 1, capped at ch.credits.
        let sent_fresh = prepay::compute_upfront_prepay_units(0, 10, 500, 1024, 256, 4);
        assert!(sent_fresh >= 1 && sent_fresh <= 10);
        assert_eq!(sent_fresh, 4);

        let sent_tight = prepay::compute_upfront_prepay_units(3, 4, 500, 1024, 256, 4);
        assert_eq!(sent_tight, 4);

        // Exhausted channel yields sent_paid_units == ch.consumed; "pay for" 402 MUST NOT strike.
        let sent_exhausted = prepay::compute_upfront_prepay_units(5, 5, 500, 1024, 256, 4);
        assert_eq!(sent_exhausted, 5);
        assert!(!is_payment_required_strike(
            "pay for at least 6 units upfront",
            sent_exhausted,
            5
        ));
        assert!(is_payment_required_strike(
            "pay for at least 6 units upfront",
            sent_fresh,
            0
        ));
    }

    #[test]
    fn p3_26_multimodal_prompt_bytes_and_endpoint_validation() {
        let msgs = vec![
            serde_json::json!({
                "role": "user",
                "content": [
                    { "type": "text", "text": "hello" },
                    { "type": "image_url", "image_url": { "url": "https://img/a" } }
                ]
            }),
            serde_json::json!({
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    { "id": "c1", "type": "function", "function": { "name": "fn", "arguments": "{\"k\":1}" } }
                ]
            }),
        ];
        // Ensure nested multimodal text/url and tool_calls bytes are counted (non-zero, > "hello").
        let bytes = messages_prompt_bytes(&msgs);
        assert!(bytes > 30, "expected recursive byte sum, got {bytes}");

        // Valid endpoints (loopback explicitly enabled for local dev/test).
        assert!(validate_sku_endpoint_with_policy("https://provider.example", false).is_ok());
        assert!(validate_sku_endpoint_with_policy("http://127.0.0.1:8080", true).is_ok());
        assert!(validate_sku_endpoint_with_policy("http://localhost:8080", true).is_ok());
        assert!(validate_sku_endpoint_with_policy("http://[::1]:8080", true).is_ok());

        // Loopback MUST be blocked when allow_loopback=false (default).
        for lb in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://localhost.:8080",
            "http://[::1]:8080",
            "https://127.0.0.1:8443",
        ] {
            assert!(
                validate_sku_endpoint_with_policy(lb, false).is_err(),
                "expected loopback reject for {lb}"
            );
        }

        // Rejected schemes, private/CGNAT/ULA/metadata/link-local literals, trailing dot, userinfo, and plaintext remote http.
        for bad in [
            "http://provider.example",
            "file:///etc/passwd",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:169.254.169.254]",
            "https://[fe80::1]:8080",
            "https://[fc00::1]:8080",
            "https://[fd12:3456::1]:8080",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://100.64.0.1",
            "https://metadata.google.internal",
            "https://metadata.google.internal.",
            "https://user:pass@provider.example",
            "https://0.0.0.0:443",
            "https://100.100.100.200",
        ] {
            assert!(
                validate_sku_endpoint_with_policy(bad, true).is_err(),
                "expected reject for {bad}"
            );
        }
    }

    #[test]
    fn p3_r2_13_non_loopback_bind_requires_auth_token() {
        let public: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        assert!(ensure_bind_auth(public, None).is_err());
        assert!(ensure_bind_auth(public, Some("secret-token")).is_ok());
        assert!(ensure_bind_auth(loopback, None).is_ok());
    }

    #[test]
    fn p3_r2_14_atomic_write_private_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("compute_book.json");
        let book = ComputeBook::default();
        book.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600, got {:04o}", mode);
        }
    }

    #[test]
    fn p3_r2_15_channel_payword_seed_domain_separated() {
        let master = [0x42u8; 32];
        let c1 = [0x01u8; 32];
        let c2 = [0x02u8; 32];
        let s1a = super::super::derive_channel_payword_seed(&master, &c1, "penumbra-2-a");
        let s1b = super::super::derive_channel_payword_seed(&master, &c1, "penumbra-2-b");
        let s2a = super::super::derive_channel_payword_seed(&master, &c2, "penumbra-2-a");
        assert_ne!(s1a, master);
        assert_ne!(s1a, s1b);
        assert_ne!(s1a, s2a);
    }

    #[test]
    fn p3_r2_20_sse_line_cap_and_reasoning_tool_calls() {
        let mut c = SseByteCounter::default();
        // Oversized incomplete line (> 1 MiB) is dropped and subsequent line still parses.
        let huge = vec![b'x'; MAX_SSE_LINE_BYTES + 128];
        assert!(!c.push(&huge));
        assert!(c.line_buf.is_empty());
        assert!(c.dropping_oversized_line);
        assert!(!c.push(b"data: {\"choices\":[{\"delta\":{\"content\":\"ignored\"}}]}\n"));
        assert!(!c.dropping_oversized_line);

        // Reasoning and tool_calls arguments count toward content_bytes.
        let line = b"data: {\"choices\":[{\"delta\":{\"reasoning\":\"think\",\"tool_calls\":[{\"function\":{\"arguments\":\"{\\\"a\\\":1}\"}}]}}]}\n";
        assert!(c.push(line));
        assert_eq!(c.content_bytes, ("think".len() + "{\"a\":1}".len()) as u64);
    }

    #[tokio::test]
    async fn p3_15_gateway_auth_host_origin_and_body_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let make_gw = || Gw {
            aliases: BTreeMap::new(),
            rep_path: dir.path().join("rep.json"),
            client: reqwest::Client::new(),
            rpc: "http://127.0.0.1:1".to_string(),
            wallet_path: dir.path().join("wallet.json"),
            book_path: dir.path().join("book.json"),
            profile: SecurityProfile::Classical100,
            channel_credits: 10,
            channel_blocks: 100,
        };

        // Tokenless mode enforces loopback Host and rejects Origin / Sec-Fetch-Site: cross-site.
        let router_open = build_gateway_router(make_gw(), None).expect("router");
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let t1 = tokio::spawn(async move {
            let _ = axum::serve(l1, router_open).await;
        });

        let c = reqwest::Client::new();
        assert_eq!(c.get(format!("http://{a1}/health")).send().await.unwrap().status(), reqwest::StatusCode::OK);
        assert_eq!(
            c.get(format!("http://{a1}/health"))
                .header("host", "evil.example")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            c.get(format!("http://{a1}/health"))
                .header("origin", "https://evil.example")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            c.get(format!("http://{a1}/health"))
                .header("sec-fetch-site", "cross-site")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        t1.abort();

        // Bearer token mode rejects unauthenticated calls and caps body size at MAX_GATEWAY_BODY_BYTES.
        let router_tok = build_gateway_router(make_gw(), Some("gw-secret".to_string())).expect("router");
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let t2 = tokio::spawn(async move {
            let _ = axum::serve(l2, router_tok).await;
        });
        assert_eq!(
            c.get(format!("http://{a2}/health")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            c.get(format!("http://{a2}/health"))
                .bearer_auth("gw-secret")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let huge = format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_GATEWAY_BODY_BYTES + 1024));
        assert_eq!(
            c.post(format!("http://{a2}/v1/embeddings"))
                .bearer_auth("gw-secret")
                .header("content-type", "application/json")
                .body(huge)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::PAYLOAD_TOO_LARGE
        );
        t2.abort();
    }

    #[tokio::test]
    async fn p3_26_embeddings_routes_through_payword_channel_and_disables_redirects() {
        let dir = tempfile::tempdir().expect("tempdir");
        let model_id = mk_id(0x77);
        let sku_id = mk_id(0x88);
        let cid = mk_id(0x99);
        let seed_hex = mk_id(0xaa);

        // Mock provider checks PayWord headers and returns embedding JSON.
        let seen_paid = Arc::new(std::sync::Mutex::new(None::<(String, u64, String)>));
        let seen_paid_c = seen_paid.clone();
        let prov_app = Router::new()
            .route(
                "/v1/embeddings",
                post(move |headers: HeaderMap, Json(_body): Json<serde_json::Value>| {
                    let seen_paid_c = seen_paid_c.clone();
                    async move {
                        let ch = headers
                            .get("x-compute-channel")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let paid: u64 = headers
                            .get("x-compute-paid-units")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let tok = headers
                            .get("x-compute-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        *seen_paid_c.lock().unwrap() = Some((ch, paid, tok));
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({ "data": [{ "embedding": [0.1, 0.2] }] })),
                        )
                    }
                }),
            )
            .route(
                "/redir",
                get(|| async { axum::response::Redirect::temporary("/v1/embeddings") }),
            );
        let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pa = pl.local_addr().unwrap();
        let pt = tokio::spawn(async move {
            let _ = axum::serve(pl, prov_app).await;
        });

        // Verify provider HTTP client disables redirects.
        let pclient = build_provider_http_client().unwrap();
        let redir_resp = pclient.get(format!("http://{pa}/redir")).send().await.unwrap();
        assert!(redir_resp.status().is_redirection());

        // Mock RPC serving /compute/models with our local loopback provider SKU.
        let model_id_c = model_id.clone();
        let sku_id_c = sku_id.clone();
        let rpc_app = Router::new().route(
            "/compute/models",
            get(move || {
                let model_id_c = model_id_c.clone();
                let sku_id_c = sku_id_c.clone();
                async move {
                    Json(serde_json::json!({
                        "models": [{
                            "model_id": model_id_c,
                            "name": "embed-test",
                            "skus": [{
                                "sku_id": sku_id_c,
                                "provider_id": "prov-emb",
                                "endpoint": format!("http://{pa}"),
                                "price_um": 10,
                                "ai_tokens_per_credit": 4,
                                "available_credits": 100
                            }]
                        }]
                    }))
                }
            }),
        );
        let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ra = rl.local_addr().unwrap();
        let rt = tokio::spawn(async move {
            let _ = axum::serve(rl, rpc_app).await;
        });

        let book_path = dir.path().join("book.json");
        let mut book = ComputeBook::default();
        book.channels.insert(
            cid.clone(),
            BuyerChannel {
                sku: sku_id.clone(),
                credits: 20,
                seed: seed_hex,
                consumed: 0,
                done: false,
            },
        );
        book.save(&book_path).unwrap();

        let gw = Gw {
            aliases: BTreeMap::new(),
            rep_path: dir.path().join("rep.json"),
            client: reqwest::Client::new(),
            rpc: format!("http://{ra}"),
            wallet_path: dir.path().join("wallet.json"),
            book_path: book_path.clone(),
            profile: SecurityProfile::Classical100,
            channel_credits: 20,
            channel_blocks: 100,
        };
        let prev_allow = std::env::var("PENUMBRA_GATEWAY_ALLOW_LOOPBACK").ok();
        std::env::set_var("PENUMBRA_GATEWAY_ALLOW_LOOPBACK", "1");
        let router = build_gateway_router(gw, None).unwrap();
        let gl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ga = gl.local_addr().unwrap();
        let gt = tokio::spawn(async move {
            let _ = axum::serve(gl, router).await;
        });

        // "hello world" = 11 bytes / 4 tpc = ceil(11/4) = 3 units.
        let resp = reqwest::Client::new()
            .post(format!("http://{ga}/v1/embeddings"))
            .json(&serde_json::json!({ "model": model_id, "input": "hello world" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let out: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(out["penumbra_gateway"]["channel"], cid);
        assert_eq!(out["penumbra_gateway"]["paid_units"], 3);
        assert_eq!(out["penumbra_gateway"]["bound_bytes"], 11);

        let captured = seen_paid.lock().unwrap().clone().expect("provider received headers");
        assert_eq!(captured.0, cid);
        assert_eq!(captured.1, 3);
        assert_eq!(captured.2.len(), 64);

        let updated_book = ComputeBook::load(&book_path).unwrap();
        assert_eq!(updated_book.channels[&cid].consumed, 3);

        gt.abort();
        rt.abort();
        pt.abort();
        match prev_allow {
            Some(v) => std::env::set_var("PENUMBRA_GATEWAY_ALLOW_LOOPBACK", v),
            None => std::env::remove_var("PENUMBRA_GATEWAY_ALLOW_LOOPBACK"),
        }
    }
}
