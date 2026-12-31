# MCP bridge

Each entry in `conauth.yaml` becomes a Streamable HTTP endpoint at `/mcp/{server_id}`. Implementation lives in `conauth/mcp/`.

## Config

```yaml
mcp_servers:
  demo:
    command: python3
    args: ["-m", "conauth.demo_mcp"]
    env: {}

  remote:
    url: http://127.0.0.1:9000/mcp
    headers:
      Authorization: "Bearer ${UPSTREAM_TOKEN}"
```

If `transport` is omitted, `command` means stdio and `url` means HTTP. `${VAR}` in `env` and `headers` is expanded from the ConAuth process environment. A missing variable fails config load. `CONAUTH_ADMIN_PASSWORD`, `CONAUTH_SECRET_KEY`, `CONAUTH_STATIC_TOKEN`, `CONAUTH_DATABASE_URL`, and `POSTGRES_PASSWORD` are not expanded unless `CONAUTH_ALLOW_SECRET_EXPANSION=true`.

HTTP upstream URLs must be HTTPS, or HTTP on loopback (`localhost`, `127.0.0.1`, `::1`). Userinfo, fragments, and backslashes are rejected.

The alias `servers:` is accepted in place of `mcp_servers:`.

## stdio supervisor

`conauth/mcp/stdio.py` starts the command as a subprocess and keeps it running.

- Environment is limited to `PATH`, locale, `TZ`, an isolated `HOME`/`TMPDIR` for that server, plus the configured `env` map. The ConAuth user's `HOME` is not passed through. Other host variables, including `CONAUTH_*` secrets, are not inherited. `PYTHONPATH` is set from the ConAuth interpreter so `python -m` servers can still import installed packages.
- The default working directory is a private per-server directory under the process temp dir, mode `0700`. A YAML `cwd` overrides that path.
- If the ConAuth process is root, the child drops to `conauth-mcp` or `nobody` when that user exists. On Linux the child also applies a best-effort landlock ruleset that allows runtime paths, the work directory, and files named by an absolute path in `command` or `args`. ConAuth's own working directory is left out, because it can hold `.env`, `conauth.yaml`, and the database. A server that needs other files next to its script needs a `cwd`. ConAuth logs a warning when the kernel has no landlock.
- On start it sends `initialize`, `notifications/initialized`, and `tools/list`.
- If the process exits or closes its output, the supervisor restarts it with backoff from 0.5s to 8s.
- JSON-RPC ids from HTTP clients are rewritten to upstream ids, then restored on the response. A cancellation is forwarded only for a request of the same client session.
- A message can be up to 16 MiB. A larger one is dropped and only that call fails.
- Child stderr is redacted and logged at debug. It is not copied into client errors or admin `last_error`.

Configured MCP commands are part of the trusted computing base. Environment filtering and the extra isolation above reduce accidental secret inheritance. They do not make an untrusted third-party server safe.

The bundled demo server is `python3 -m conauth.demo_mcp`. Tools: `echo`, `add`, `ping`.

## HTTP upstream

`conauth/mcp/http.py` posts JSON-RPC to the configured URL with `Accept: application/json, text/event-stream`. It stores the upstream `Mcp-Session-Id` and can parse JSON or SSE responses. Caller OAuth tokens are not forwarded. Upstream auth belongs in `headers`. Redirects are not followed. Upstream HTTP error bodies stay in server logs after redaction; clients receive a generic failure.

All clients of a server id share one upstream session. When the upstream restarts and forgets that session, ConAuth opens a new one and sends the refused request once more, so clients do not need to reconnect. A lost session is a `404`, as the MCP specification requires, or a `400` whose body mentions the session or says the server is not initialized, as servers built on the official TypeScript SDK answer. After such a `400`, ConAuth first checks with a `ping` that the session is really gone, because the text may quote what one client sent. Other failures, including timeouts and `5xx`, are never replayed, because the tool may already have run. State the upstream kept in the old session is lost.

If the live upstream session refuses a second `initialize`, ConAuth answers the client with the result of its own `initialize`.

Status is `error` when the upstream is down at startup, unreachable, answers `502` or `503`, or cannot open a session. It returns to `running` on the next request or admin refresh that succeeds.

## Streamable HTTP endpoint

`conauth/mcp/routes.py` handles `POST`, `GET`, and `DELETE` on `/mcp/{server_id}`.

- `POST` accepts one JSON-RPC object or a batch array.
- If `Accept` includes `application/json`, the response is JSON. If the client accepts only `text/event-stream`, the response is SSE.
- Notifications with no JSON-RPC request return `202`.
- `GET` with `Accept: text/event-stream` opens a keepalive SSE stream. It does not replay missed events.
- `DELETE` closes the ConAuth session when the caller matches the session binding.

`initialize` returns `Mcp-Session-Id`. The session is bound to the creating client id and token hash. Later requests without that header get `400`. An unknown, closed, idle, or mismatched session gets `404`. Idle sessions expire after `CONAUTH_MCP_SESSION_IDLE_SECONDS` (default 1800).

The bridge forwards only `initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, and `tools/call`. Other methods return JSON-RPC method-not-found.

Supported initialize protocol versions in `conauth/mcp/protocol.py`: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`. The bridge forwards the client method to the upstream; it does not rewrite the upstream initialize result except to restore the client JSON-RPC id. See [HTTP upstream](#http-upstream) for the case where the upstream refuses a second `initialize`.

A token must be issued for that exact `/mcp/{server_id}` resource.

## Limits

- Legacy HTTP+SSE (`GET` that returns an `endpoint` event) is not implemented.
- GET SSE is a keepalive, not a resumable event log.
- One stdio process is shared by all clients of that server id.
- The default Docker image runs ConAuth as non-root `conauth`, so stdio children usually share that uid. Full OS-user isolation needs a runtime that can drop privileges. Landlock is best-effort and is skipped when the kernel does not support it.
- The bridge does not implement MCP resources, prompts, or sampling. Those methods are rejected.
