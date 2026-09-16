# Mini Hyprland Agent Realms: Protocol v1 (frozen)

The reference implementation is the `mini-hypr-protocol` crate
(`crates/protocol`). Its tests (`crates/protocol/tests/schema.rs`) define the
exact wire format. If this document and the tests disagree, the tests win and
this document is fixed.

## 1. Transport and framing

- CLI to daemon, and supervisor to `realm-init`: a Unix stream socket in a mode-0700 runtime directory.
- Each message is a frame: a 4-byte **big-endian** `u32` payload length, then a UTF-8 JSON payload.
- A payload larger than **33554432** bytes is rejected with `frame_too_large`, both when encoding and when reading the header.
- The MCP adapter uses `rmcp` stdio and turns tool calls into the same requests.

## 2. Envelopes

```json
{"version": 1, "id": 42, "request": {"op": "list"}}
{"version": 1, "id": 42, "outcome": {"ok": {"kind": "realms", "realms": []}}}
{"version": 1, "id": 42, "outcome": {"error": {"code": "realm_not_found", "realm": "dev"}}}
```

- `version` must equal `1`. Otherwise the error is `unsupported_version {expected, actual}`. The version is checked before the request is validated.
- `id` is a `u64` chosen by the caller and echoed in the response.
- Unknown fields and unknown `op` values are rejected while parsing (the server reports `malformed`).
- Receivers must call `RequestEnvelope::validate()` before acting on a request.

## 3. Requests (`op`)

| op | fields |
|----|--------|
| `create` | `realm`, `options?` |
| `list` | none |
| `status` | `realm` |
| `exec` | `realm`, `exec: ExecRequest` |
| `launch` | `realm`, `launch: LaunchRequest` |
| `windows` | `realm` |
| `capture` | `realm` |
| `click` | `realm`, `x`, `y`, `button` (`left`, `right`, `middle`) |
| `type` | `realm`, `text` |
| `key` | `realm`, `chord: {modifiers?: [shift, ctrl, alt, super], key}` |
| `pause`, `resume`, `takeover`, `stop` | `realm` |

`realm` is a string that must be a valid realm id (see SPEC section 6). An
invalid id fails while parsing.

`options` (every field optional):

```json
{"display": "wayland", "network": "pasta_nat", "gpu": false,
 "limits": {"cpu_percent": 200, "memory_mib": 2048, "pids_max": 512}}
```

`display` is `wayland` or `xwayland_experimental`. `network` is only `pasta_nat`.

### ExecRequest

```json
{"argv": ["python3", "main.py"], "cwd": "proj", "env": {"LANG": "C.UTF-8"},
 "timeout_ms": 30000, "max_output_bytes": 1048576}
```

`argv` is required and must be an array; a single string is rejected. `cwd` and
`env` are optional and left out of the output when unset. `timeout_ms` and
`max_output_bytes` get their defaults when missing. The request never runs
through a shell.

### LaunchRequest

Takes `argv`, `cwd?` and `env?` with the same rules as `exec`. It does not wait
for the program, and the response is `launched {pid}`.

## 4. Responses (`kind`)

| kind | fields |
|------|--------|
| `realm` | `realm: RealmSummary` (answer to `create` and `status`) |
| `realms` | `realms: [RealmSummary]` |
| `exec` | `result: ExecResult` |
| `launched` | `pid` (the PID inside the sandbox) |
| `windows` | `windows: [{address, class, title, x, y, width, height}]` |
| `captured` | `width`, `height`, `png_path` (written by the trusted supervisor under the state directory) |
| `ack` | none (answer to `click`, `type`, `key`, `pause`, `resume`, `takeover`, `stop`) |

`RealmSummary`: `{id, state, options, input_blocked}`.

`ExecResult`: `{exit_code: i32|null, signal: i32|null, timed_out, duration_ms,
stdout, stderr, stdout_truncated, stderr_truncated}`. Output is decoded as UTF-8
with invalid bytes replaced.

## 5. Errors (`code`)

| code | fields |
|------|--------|
| `unsupported_version` | `expected`, `actual` |
| `malformed` | `message` |
| `frame_too_large` | `max`, `actual` |
| `invalid_realm_id` | `reason`: `empty`, `too_long`, `invalid_start`, `invalid_char`, `trailing_hyphen`, `consecutive_hyphens` |
| `invalid_request` | `detail: ValidationError` |
| `realm_not_found` | `realm` |
| `realm_already_exists` | `realm` |
| `realm_limit_reached` | `max` |
| `invalid_transition` | `from`, `to` |
| `realm_not_ready` | `realm`, `state` |
| `input_blocked` | `realm` |
| `feature_unavailable` | `feature`, `message` |
| `internal` | `message` |

`ValidationError` (`reason`): `empty_argv`, `too_many_args {max}`,
`empty_program`, `arg_too_long {index, max}`, `arg_contains_nul {index}`,
`cwd_empty`, `cwd_too_long {max}`, `cwd_contains_nul`, `cwd_absolute`,
`cwd_parent_traversal`, `too_many_env {max}`, `invalid_env_name {name}`,
`reserved_env_name {name}`, `env_value_too_long {name, max}`,
`env_value_contains_nul {name}`, `out_of_range {field, min, max, actual}`,
`text_empty`, `text_too_long {max}`, `text_contains_nul`, `invalid_key {key}`,
`duplicate_modifier {modifier}`.

`out_of_range.field` is one of `timeout_ms`, `max_output_bytes`, `cpu_percent`,
`memory_mib`, `pids_max`, `x`, `y`.

Validation order for commands: argv count, empty program, each argument (length
then NUL), cwd, env count, then each env entry in sorted name order (name,
reserved, value length, value NUL), then timeout, then output limit. Only the
first failure is reported.

## 6. Lifecycle states

`preparing`, `starting`, `ready`, `paused`, `stopping`, `stopped`,
`cleaning_up`, `failed`. The transition table is in SPEC section 4.

## 7. Versioning

Any change that breaks the wire format increments `PROTOCOL_VERSION`. v1 peers
reject every other version. Adding a variant counts as a breaking change,
because parsing rejects unknown values.
