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

If `transport` is omitted, `command` means stdio and `url` means HTTP. `${VAR}` in `env` and `headers` is expanded from the ConAuth process environment.

The alias `servers:` is accepted in place of `mcp_servers:`.

## stdio supervisor

`conauth/mcp/stdio.py` starts the command as a subprocess and keeps it running.

- Environment is limited to `PATH`, locale, `HOME`, `USER`, `TMPDIR`, `TZ`, plus the configured `env` map. Other host variables are not inherited.
- On start it sends `initialize`, `notifications/initialized`, and `tools/list`.
- If the process exits, the supervisor restarts it with backoff from 0.5s to 8s.
- JSON-RPC ids from HTTP clients are rewritten to upstream ids, then restored on the response.

The bundled demo server is `python3 -m conauth.demo_mcp`. Tools: `echo`, `add`, `ping`.

## HTTP upstream

`conauth/mcp/http.py` posts JSON-RPC to the configured URL with `Accept: application/json, text/event-stream`. It stores the upstream `Mcp-Session-Id` and can parse JSON or SSE responses. Caller OAuth tokens are not forwarded. Upstream auth belongs in `headers`.

If the upstream is down at startup, the server stays in `error` until a later request or admin refresh succeeds.

## Streamable HTTP endpoint

`conauth/mcp/routes.py` handles `POST`, `GET`, and `DELETE` on `/mcp/{server_id}`.

- `POST` accepts one JSON-RPC object or a batch array.
- If `Accept` includes `application/json`, the response is JSON. If the client accepts only `text/event-stream`, the response is SSE.
- Notifications with no JSON-RPC request return `202`.
- `GET` with `Accept: text/event-stream` opens a keepalive SSE stream. It does not replay missed events.
- `DELETE` closes the ConAuth session.

`initialize` returns `Mcp-Session-Id`. Later requests without that header get `400`. An unknown or closed session gets `404`.

Supported initialize protocol versions in `conauth/mcp/protocol.py`: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`. The bridge forwards the client method to the upstream; it does not rewrite the upstream initialize result except to restore the client JSON-RPC id.

## Limits

- Legacy HTTP+SSE (`GET` that returns an `endpoint` event) is not implemented.
- GET SSE is a keepalive, not a resumable event log.
- One stdio process is shared by all clients of that server id.
- The bridge does not implement MCP resources, prompts, or sampling beyond forwarding whatever the upstream returns for the requested method.
