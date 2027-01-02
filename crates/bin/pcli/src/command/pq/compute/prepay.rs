//! Upfront PayWord SSE prepayment & embeddings prompt-byte BPE metering helpers (Z6).

/// Compute the bounded upfront PayWord unit advance so long streaming requests are never starved
/// by `pd compute-provider`'s `reserve_prepaid_units` check on fresh channels.
pub fn compute_upfront_prepay_units(
    paid_so_far: u64,
    channel_credits: u64,
    prompt_bound_tokens: u64,
    max_tokens: u64,
    tokens_per_credit: u64,
    max_prepay_units: u64,
) -> u64 {
    if tokens_per_credit == 0 || paid_so_far >= channel_credits {
        return paid_so_far.min(channel_credits);
    }
    let remaining = channel_credits - paid_so_far;
    let est_tokens = prompt_bound_tokens.saturating_add(max_tokens);
    let est_units = est_tokens.div_ceil(tokens_per_credit).max(1);
    let capped = est_units.min(max_prepay_units).min(remaining);
    paid_so_far.saturating_add(capped)
}

/// Conservative byte-level BPE upper bound on embedding prompt tokens (1 token >= 1 byte).
pub fn embeddings_prompt_bytes(input: &serde_json::Value) -> u64 {
    match input {
        serde_json::Value::String(s) => s.len() as u64,
        serde_json::Value::Array(items) => items.iter().fold(0u64, |acc, v| match v {
            serde_json::Value::String(s) => acc.saturating_add(s.len() as u64),
            serde_json::Value::Array(nums) => acc.saturating_add(nums.len() as u64),
            serde_json::Value::Number(_) => acc.saturating_add(1),
            _ => acc,
        }),
        _ => 0,
    }
}

/// Convert embedding prompt bytes into billable PayWord units (minimum 1 unit if non-empty).
pub fn embeddings_bound_units(input: &serde_json::Value, tokens_per_credit: u64) -> u64 {
    if tokens_per_credit == 0 {
        return 0;
    }
    let bytes = embeddings_prompt_bytes(input);
    if bytes == 0 {
        0
    } else {
        bytes.div_ceil(tokens_per_credit).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upfront_prepay_respects_credits_and_cap() {
        assert_eq!(compute_upfront_prepay_units(0, 100, 500, 1024, 256, 4), 4);
        assert_eq!(compute_upfront_prepay_units(2, 5, 500, 1024, 256, 10), 5);
        assert_eq!(compute_upfront_prepay_units(5, 5, 500, 1024, 256, 10), 5);
        assert_eq!(compute_upfront_prepay_units(0, 50, 100, 100, 500, 10), 1);
        assert_eq!(compute_upfront_prepay_units(0, 50, 100, 100, 0, 10), 0);
    }

    #[test]
    fn embeddings_metering_handles_string_and_batch_arrays() {
        let s = serde_json::json!("hello world");
        assert_eq!(embeddings_prompt_bytes(&s), 11);
        assert_eq!(embeddings_bound_units(&s, 4), 3);

        let arr = serde_json::json!(["abcd", "efghij"]);
        assert_eq!(embeddings_prompt_bytes(&arr), 10);
        assert_eq!(embeddings_bound_units(&arr, 100), 1);
        assert_eq!(embeddings_bound_units(&serde_json::json!(""), 100), 0);

        // Flat token-ID arrays (numbers) count 1 byte/token per element (P3-R2-18).
        let ids = serde_json::json!([101, 202, 303, 404, 505]);
        assert_eq!(embeddings_prompt_bytes(&ids), 5);
        assert_eq!(embeddings_bound_units(&ids, 4), 2);
    }
}
