//! Anthropic Messages API (`POST /v1/messages`) <-> OpenAI Chat Completions translator (Z6).

use serde_json::{json, Value};

/// Translate an Anthropic `/v1/messages` request body into an OpenAI `/v1/chat/completions` body.
pub fn anthropic_to_openai_request(req: &Value) -> Value {
    let mut messages = Vec::new();
    if let Some(sys) = req.get("system") {
        if let Some(s) = sys.as_str() {
            if !s.is_empty() {
                messages.push(json!({ "role": "system", "content": s }));
            }
        } else if let Some(blocks) = sys.as_array() {
            let joined: String = blocks
                .iter()
                .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
            if !joined.is_empty() {
                messages.push(json!({ "role": "system", "content": joined }));
            }
        }
    }
    if let Some(msgs) = req.get("messages").and_then(|m| m.as_array()) {
        for m in msgs {
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("user");
            let content = match m.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(blocks)) => blocks
                    .iter()
                    .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            };
            messages.push(json!({ "role": role, "content": content }));
        }
    }
    let mut out = json!({
        "model": req.get("model").cloned().unwrap_or(json!("")),
        "messages": messages,
    });
    if let Some(mt) = req.get("max_tokens") {
        out["max_tokens"] = mt.clone();
    }
    if let Some(st) = req.get("stream") {
        out["stream"] = st.clone();
    }
    if let Some(temp) = req.get("temperature") {
        out["temperature"] = temp.clone();
    }
    out
}

/// Translate an OpenAI `/v1/chat/completions` JSON response into an Anthropic `/v1/messages` response.
pub fn openai_to_anthropic_response(resp: &Value, model: &str) -> Value {
    let text = resp["choices"]
        .as_array()
        .and_then(|cs| cs.first())
        .and_then(|c| c["message"]["content"].as_str())
        .unwrap_or("")
        .to_string();
    let stop_reason = match resp["choices"]
        .as_array()
        .and_then(|cs| cs.first())
        .and_then(|c| c["finish_reason"].as_str())
    {
        Some("length") => "max_tokens",
        _ => "end_turn",
    };
    let input_tokens = resp["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
    let output_tokens = resp["usage"]["completion_tokens"].as_u64().unwrap_or(0);
    let id = resp["id"].as_str().unwrap_or("msg_penumbra");
    let mut out = json!({
        "id": id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{ "type": "text", "text": text }],
        "stop_reason": stop_reason,
        "stop_sequence": Value::Null,
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        }
    });
    if let Some(gw) = resp.get("penumbra_gateway") {
        out["penumbra_gateway"] = gw.clone();
    }
    out
}

/// Format a non-streaming Anthropic message into standard Anthropic SSE events.
pub fn anthropic_sse_events_from_response(msg: &Value) -> Vec<String> {
    let text = msg["content"][0]["text"].as_str().unwrap_or("");
    let start = json!({
        "type": "message_start",
        "message": {
            "id": msg["id"],
            "type": "message",
            "role": "assistant",
            "model": msg["model"],
            "content": [],
            "stop_reason": Value::Null,
            "usage": { "input_tokens": msg["usage"]["input_tokens"], "output_tokens": 0 }
        }
    });
    let blk_start = json!({
        "type": "content_block_start",
        "index": 0,
        "content_block": { "type": "text", "text": "" }
    });
    let delta = json!({
        "type": "content_block_delta",
        "index": 0,
        "delta": { "type": "text_delta", "text": text }
    });
    let blk_stop = json!({ "type": "content_block_stop", "index": 0 });
    let msg_delta = json!({
        "type": "message_delta",
        "delta": { "stop_reason": msg["stop_reason"], "stop_sequence": Value::Null },
        "usage": { "output_tokens": msg["usage"]["output_tokens"] }
    });
    let msg_stop = json!({ "type": "message_stop" });
    vec![
        format!("event: message_start\ndata: {start}\n\n"),
        format!("event: content_block_start\ndata: {blk_start}\n\n"),
        format!("event: content_block_delta\ndata: {delta}\n\n"),
        format!("event: content_block_stop\ndata: {blk_stop}\n\n"),
        format!("event: message_delta\ndata: {msg_delta}\n\n"),
        format!("event: message_stop\ndata: {msg_stop}\n\n"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anthropic_request_response_and_sse_roundtrip() {
        let req = json!({
            "model": "llama",
            "system": "Be concise.",
            "max_tokens": 128,
            "messages": [
                { "role": "user", "content": [{ "type": "text", "text": "hi" }] }
            ]
        });
        let oai = anthropic_to_openai_request(&req);
        assert_eq!(oai["model"], "llama");
        assert_eq!(oai["max_tokens"], 128);
        assert_eq!(oai["messages"][0]["role"], "system");
        assert_eq!(oai["messages"][1]["content"], "hi");

        let oai_resp = json!({
            "id": "chatcmpl-1",
            "choices": [{ "message": { "content": "hello!" }, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 3 }
        });
        let ant = openai_to_anthropic_response(&oai_resp, "llama");
        assert_eq!(ant["type"], "message");
        assert_eq!(ant["content"][0]["text"], "hello!");
        assert_eq!(ant["stop_reason"], "end_turn");
        assert_eq!(ant["usage"]["input_tokens"], 12);
        assert_eq!(ant["usage"]["output_tokens"], 3);

        let sse = anthropic_sse_events_from_response(&ant);
        assert_eq!(sse.len(), 6);
        assert!(sse[0].starts_with("event: message_start\n"));
        assert!(sse[2].contains("hello!"));
        assert!(sse[5].starts_with("event: message_stop\n"));
    }
}
