# oms-observer-observational

Observer for [OMS](https://github.com/Oh-My-Soup/oms-next) that streams session activity to a WebSocket server you choose.

## Use

```bash
oms-next module enable observational --apply
```

- It is on by default when compiled in. Set `observer = "off"` in the `config.toml` of `oms-next`, or pass `--observer off`, to disable it.
- Set the server address with `observer_ws_url` in the same file, or with `OMS_OBSERVER_WS_URL`. The config key wins.
- Without an address nothing is sent.
- On exit the observer waits up to the shutdown limit of the program (2 seconds in `oms-next`) for the server to acknowledge the events it still holds. It does not wait if the server cannot be reached.
- Use a `ws://` address. No TLS support is built in, so traffic is unencrypted. With a `wss://` address `oms-next` leaves the observer off. The terminal UI and `oms-next doctor` say so.

What is sent to that address: a session label, your prompts, assistant replies and reasoning, tool calls with their arguments, and tool results. Your username (from `USER` or `LOGNAME`, on Windows from the system) is replaced with a placeholder, and the active provider's key is redacted if it came from an environment variable or `models.yml`. Other sensitive content, such as file contents or other secrets, is sent as is.

The observer writes nothing to disk. It holds up to 1024 unacknowledged events in memory (512 without an address) and drops the oldest when full.

## Lost events

Every lost event is counted by cause. `ObservationalObserver::metrics_snapshot` returns the counts at any time, and `shutdown` returns the final ones.

| Counter | Cause |
| --- | --- |
| `dropped_overflow` | The outbox was full |
| `dropped_rejected` | The server refused the event |
| `dropped_closed` | The event came after the observer was closed |
| `dropped_shutdown` | The server had not acknowledged the event when the observer closed |
| `dropped_unencodable` | The event could not be encoded as JSON |

## Permissions

- Network: the manifest declares `wss://observational.local` with redirects denied. The address actually contacted is the one you configure.

## Development

Requires Rust 1.100.1. Clone `oms-contracts` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
