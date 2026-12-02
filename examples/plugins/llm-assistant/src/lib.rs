//! An example ferrixd plugin (ABI 4): a bot that answers when it is mentioned
//! or messaged privately, by asking an OpenAI-compatible chat-completions API.
//!
//! Server configuration:
//!
//! ```toml
//! [plugins.grants]
//! llm-assistant = ["bot", "http"]
//!
//! [plugins.http]
//! llm-assistant = ["api.openai.com"]
//!
//! [plugins.bots.llm-assistant]
//! nick = "helper"
//! channels = ["#help"]
//!
//! [plugins.config.llm-assistant]
//! model = "<your model>"
//! api_key = "$env:OPENAI_API_KEY"   # read from the server's environment
//! ```
//!
//! The server does the networking (asynchronously, allow-listed, bounded);
//! this module only builds the request and turns the reply into IRC lines.

use std::cell::RefCell;
use std::collections::HashMap;

use serde_json::{Value, json};

#[link(wasm_import_module = "ferrix")]
unsafe extern "C" {
    fn log_at(level: i32, ptr: *const u8, len: i32);
    fn config_get(kptr: *const u8, klen: i32, out: *mut u8, cap: i32) -> i32;
    fn now_ms() -> i64;
    fn http_request(ptr: *const u8, len: i32) -> i32;
    fn bot_say(ptr: *const u8, len: i32) -> i32;
}

/// Where an answer goes once the API responds.
struct Pending {
    target: String,
    reply_to: Option<String>,
}

thread_local! {
    static PENDING: RefCell<HashMap<i32, Pending>> = RefCell::new(HashMap::new());
    static LAST_ASK: RefCell<HashMap<String, i64>> = RefCell::new(HashMap::new());
}

/// The host writes event payloads into memory it obtains from here.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(size: i32) -> i32 {
    let mut buf = Vec::<u8>::with_capacity(size.max(0) as usize);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr as i32
}

fn payload(ptr: i32, len: i32) -> Option<Value> {
    // SAFETY: the host wrote `len` bytes at `ptr`, which `alloc` handed out.
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len.max(0) as usize) };
    serde_json::from_slice(bytes).ok()
}

fn log(level: i32, text: &str) {
    // SAFETY: a valid UTF-8 buffer for the duration of the call.
    unsafe { log_at(level, text.as_ptr(), text.len() as i32) };
}

fn setting(key: &str) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: key and buffer are valid for the call; the host bounds writes.
    let n = unsafe {
        config_get(
            key.as_ptr(),
            key.len() as i32,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if n < 0 || n as usize > buf.len() {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

fn say(target: &str, text: &str, reply_to: Option<&str>) {
    let msg = json!({"target": target, "text": text, "reply_to": reply_to}).to_string();
    // SAFETY: a valid buffer for the duration of the call.
    unsafe { bot_say(msg.as_ptr(), msg.len() as i32) };
}

/// Someone mentioned the bot, or messaged it privately.
#[unsafe(no_mangle)]
pub extern "C" fn ferrix_on_bot_message(ptr: i32, len: i32) -> i32 {
    let Some(event) = payload(ptr, len) else {
        return 0;
    };
    let source = event["source"].as_str().unwrap_or_default().to_owned();
    let private = event["private"].as_bool().unwrap_or(false);
    let target = if private {
        source.clone()
    } else {
        event["channel"].as_str().unwrap_or_default().to_owned()
    };
    let reply_to = event["msgid"].as_str().map(str::to_owned);
    // Drop a leading "helper:" / "helper," address.
    let text = event["text"].as_str().unwrap_or_default();
    let question = match text.split_once([':', ',']) {
        Some((first, rest)) if !first.contains(' ') && !private => rest.trim(),
        _ => text.trim(),
    };
    if question.is_empty() {
        return 0;
    }

    // Per-user cooldown, so one person cannot run up the API bill.
    let cooldown = setting("cooldown_secs")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(10)
        * 1000;
    // SAFETY: a plain host call without pointers.
    let now = unsafe { now_ms() };
    let allowed = LAST_ASK.with(|m| {
        let mut m = m.borrow_mut();
        let ok = m.get(&source).is_none_or(|t| now - t >= cooldown);
        if ok {
            m.insert(source.clone(), now);
        }
        ok
    });
    if !allowed {
        return 0;
    }

    let (Some(model), Some(key)) = (setting("model"), setting("api_key")) else {
        log(
            2,
            "llm-assistant: set `model` and `api_key` in [plugins.config.llm-assistant]",
        );
        return 0;
    };
    let endpoint = setting("endpoint")
        .unwrap_or_else(|| "https://api.openai.com/v1/chat/completions".to_owned());
    let system = setting("system_prompt").unwrap_or_default();
    let max_tokens = setting("max_tokens")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(300);
    let body = json!({
        "model": model,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": format!("{source} asks: {question}")},
        ],
    })
    .to_string();
    let request = json!({
        "method": "POST",
        "url": endpoint,
        "headers": {"Authorization": format!("Bearer {key}"), "Content-Type": "application/json"},
        "body": body,
    })
    .to_string();
    // SAFETY: a valid buffer for the duration of the call.
    let id = unsafe { http_request(request.as_ptr(), request.len() as i32) };
    if id > 0 {
        PENDING.with(|p| p.borrow_mut().insert(id, Pending { target, reply_to }));
    } else {
        log(
            2,
            &format!("llm-assistant: request refused by the host ({id})"),
        );
    }
    0
}

/// The API answered (or the request failed).
#[unsafe(no_mangle)]
pub extern "C" fn ferrix_on_http_response(ptr: i32, len: i32) -> i32 {
    let Some(response) = payload(ptr, len) else {
        return 0;
    };
    let id = response["id"].as_i64().unwrap_or(0) as i32;
    let Some(pending) = PENDING.with(|p| p.borrow_mut().remove(&id)) else {
        return 0;
    };
    let answer = (response["status"].as_u64() == Some(200))
        .then(|| serde_json::from_str::<Value>(response["body"].as_str().unwrap_or_default()).ok())
        .flatten()
        .and_then(|body| {
            body["choices"][0]["message"]["content"]
                .as_str()
                .map(str::to_owned)
        });
    match answer {
        Some(text) => say(&pending.target, text.trim(), pending.reply_to.as_deref()),
        None => {
            log(
                2,
                &format!(
                    "llm-assistant: API call failed: {}",
                    response["error"].as_str().unwrap_or("bad response")
                ),
            );
            say(
                &pending.target,
                "Sorry, I could not reach the assistant right now.",
                pending.reply_to.as_deref(),
            );
        }
    }
    0
}
