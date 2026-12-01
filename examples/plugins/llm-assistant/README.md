# llm-assistant — example ferrixd plugin

A bot that answers when it is mentioned (`helper: what is a lifetime?`) or
messaged privately, by calling an OpenAI-compatible chat-completions API.
It shows the Plugin ABI 4 building blocks: a **manifest**, the **`bot`**
pseudo-client, and allow-listed **outbound HTTP**.

```sh
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/llm_assistant.wasm /etc/ferrixd/plugins/llm-assistant.wasm
cp llm-assistant.plugin.toml /etc/ferrixd/plugins/
ferrixd plugin inspect /etc/ferrixd/plugins/llm-assistant.wasm
```

Then grant and configure it (see `src/lib.rs` for the full block) and set
`OPENAI_API_KEY` in the server's environment. Any OpenAI-compatible
endpoint works (a local model server, a proxy): change `endpoint` and the
`[plugins.http]` allowlist together.

The server performs the HTTP request asynchronously, bounded (30 s, 256 KiB,
4 in flight per plugin) and only to allow-listed hosts; the plugin never
touches the network itself. A per-user cooldown keeps one person from
running up the bill.
