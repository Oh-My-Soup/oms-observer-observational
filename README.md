# oms-observer-observational

Observer for [OMS](https://github.com/Oh-My-Soup/oms-next) that streams session activity to a WebSocket server you choose over verified `wss://` TLS (or direct loopback `ws://`).

## Use

```bash
oms-next module enable observational --apply
```

- It is on by default when compiled in. Set `observer = "off"` in the `config.toml` of `oms-next`, or pass `--observer off`, to disable it.
- Set the server address with `observer_ws_url` in the same file, or with `OMS_OBSERVER_WS_URL`. The config key wins.
- Without an address nothing is sent.
- On exit the observer waits up to the shutdown limit of the program (2 seconds in `oms-next`) for the server to acknowledge the events it still holds. It does not wait if the server cannot be reached.
- Remote endpoints require verified `wss://` TLS (`rustls` + `webpki-roots`). Plaintext `ws://` is rejected for non-loopback endpoints unless explicitly opted in, and all connections enforce IPv4/IPv6/hostname SSRF validation, anti-DNS-rebinding pinning, embedded credential rejection, and `RedirectPolicy::DenyAll` (HTTP `3xx` upgrade rejection).

What is sent to that address: a session label, your prompts, assistant replies and reasoning, tool calls with their arguments, and tool results. Before WebSocket serialization and egress, every payload passes through:
1. Pre-egress `oms-redaction-kernel` secret scrubbing (`mask::scrub_item_secrets`), scrubbing complete and truncated PEM private keys, provider API tokens, 3-segment JWTs, `Bearer`/`Basic`/`Token` headers, JSON/KV secrets, and arbitrary-scheme URL userinfo.
2. Deterministic 3-word OS-username masking across all JSON string values and object keys.

The observer writes nothing to disk. It holds up to 1024 unacknowledged events in memory (512 without an address) and drops the oldest when full.

## Lost events

Every lost event is counted by cause. `ObservationalObserver::metrics_snapshot` returns the counts at any time, and `shutdown` returns the final ones.

| Counter | Cause |
| --- | --- |
| `dropped_overflow` | The outbox was full |
| `dropped_rejected` | The server refused the event |
| `dropped_closed` | The event came after the observer was closed |
| `dropped_shutdown` | The server had not acknowledged the event when the observer closed |
| `dropped_unencodable` | The event could not be scrubbed or encoded as JSON |

## Permissions

- Network: the manifest declares `wss://observational.local` with redirects denied (`RedirectPolicy::DenyAll`).

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-engine` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
