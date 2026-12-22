# oms-observer-observational

Observer for [OMS](https://github.com/Oh-My-Soup/oms-next) that streams session activity to a WebSocket server you choose.

## Use

```bash
oms-next module enable observational --apply
```

- It is on by default when compiled in. Set `observer = "off"` in `~/.config/oms-next/config.toml`, or pass `--observer off`, to disable it.
- Set the server address with `observer_ws_url` in the same file, or with `OMS_OBSERVER_WS_URL`. The config key wins.
- Without an address nothing is sent. Events not yet sent when `oms-next` exits are lost.
- Use a `ws://` address. No TLS support is built in, so traffic is unencrypted. With a `wss://` address `oms-next` leaves the observer off. The terminal UI and `oms-next doctor` say so.

What is sent to that address: a session label, your prompts, assistant replies and reasoning, tool calls with their arguments, and tool results. Your username (from `USER` or `LOGNAME`) is replaced with a placeholder, and the active provider's key is redacted if it came from an environment variable or `models.yml`. Other sensitive content, such as file contents or other secrets, is sent as is.

The observer writes nothing to disk. It holds up to 1024 unacknowledged events in memory (512 without an address) and drops the oldest when full.

## Permissions

- Network: the manifest declares `wss://observational.local` with redirects denied. The address actually contacted is the one you configure.

## Development

Requires Rust 1.100.1. Clone `oms-contracts` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
