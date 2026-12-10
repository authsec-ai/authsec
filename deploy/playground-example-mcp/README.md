# Playground sample MCP servers

Two small MCP servers, "Notes" and "Tasks", that every workspace's Playground
gets in Applications, so there are real, protected MCP servers to try with
nothing to set up. One process serves both. It runs as its own service next to AuthSec and checks every token with
AuthSec's `/oauth/introspect`, the way a customer's MCP server does.

## How it fits together

1. AuthSec registers both for each workspace, as applications set up the way
   a customer sets theirs up (scopes, four tools mapped to them, a `viewer`
   and an `editor` role, activated):
   - "Sample MCP · Notes" at `PLAYGROUND_EXAMPLE_MCP_URL/w/<workspace id>/notes/mcp`,
     scopes `notes:read`, `notes:write`, `notes:delete`;
   - "Sample MCP · Tasks" at `PLAYGROUND_EXAMPLE_MCP_URL/w/<workspace id>/mcp`,
     scopes `tasks:read`, `tasks:write`, `tasks:delete`.

   This happens at sign-up, or on the first Playground visit for older
   workspaces.
2. AuthSec sends the server each application's id and introspection secret
   (`PUT /admin/tenants/<workspace id>` for Tasks, `.../<workspace id>/notes`
   for Notes, with `PLAYGROUND_EXAMPLE_MCP_ADMIN_KEY`).
   If the server forgets a workspace, AuthSec rotates the secret and sends it
   again within a few minutes.
3. In the Playground chat, the person chooses which servers the sample agent
   may use. For each one it connects like any agent: it registers (an admin
   approves it in the app's **Connections** tab), gets an ID-JAG and an access
   token, then calls `initialize`, `tools/list` and `tools/call`.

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
