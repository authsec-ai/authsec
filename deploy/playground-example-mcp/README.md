# Playground sample MCP server

A small "Tasks" MCP server that every workspace's Playground gets in
Applications, so there is a real, protected MCP server to try with nothing to
set up. It runs as its own service next to AuthSec and checks every token with
AuthSec's `/oauth/introspect`, the way a customer's MCP server does.

## How it fits together

1. AuthSec registers the server for each workspace, at
   `PLAYGROUND_EXAMPLE_MCP_URL/w/<workspace id>/mcp`: an application named
   "Sample MCP · Tasks" with scopes `tasks:read`, `tasks:write` and
   `tasks:delete`, its four tools mapped to them, a `viewer` and an `editor`
   role, activated. This happens at sign-up, or on the first Playground visit
   for older workspaces.
2. AuthSec sends the server that application's id and introspection secret
   (`PUT /admin/tenants/<workspace id>`, with `PLAYGROUND_EXAMPLE_MCP_ADMIN_KEY`).
   If the server forgets a workspace, AuthSec rotates the secret and sends it
   again within a few minutes.
3. The Playground's sample agent connects like any agent: it registers (an
   admin approves it in the app's **Connections** tab), gets an ID-JAG and an
   access token, then calls `initialize`, `tools/list` and `tools/call`.

## Run it

Locally, next to `make run`:

```sh
make run-sample-mcp
```

Elsewhere, build the image (`docker build -f deploy/playground-example-mcp/Dockerfile .`)
and set:

| Server variable | Meaning |
| --- | --- |
| `ADMIN_KEY` | Shared with AuthSec's `PLAYGROUND_EXAMPLE_MCP_ADMIN_KEY`. Required. |
| `AUTHSEC_URL` | Where the server reaches AuthSec's `/oauth/introspect`. |
| `AUTHSEC_HOST` | The Host header for those calls, when `AUTHSEC_URL` is an internal address. |
| `PUBLIC_URL` | The server's public address (in its metadata). |
| `PORT`, `DATA_FILE` | Listen port (7480) and where registered workspaces are kept. |

On AuthSec, set `PLAYGROUND_EXAMPLE_MCP_URL` (the server's address; HTTPS
except on localhost) and `PLAYGROUND_EXAMPLE_MCP_ADMIN_KEY`. Without them the
Playground has no sample server. AuthSec's agent may reach this address even on
a private network, because the operator configured it; other MCP servers must
be public.
