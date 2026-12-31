# AuthSec agent gateway

A policy enforcement point you run next to your agents. It proxies MCP tool
calls (Streamable HTTP) and model calls (OpenAI-compatible and Anthropic
APIs), asks AuthSec over the OpenID AuthZEN Authorization API 1.0 whether
each call is allowed, enforces the answer, and forwards allowed calls with
**your** credentials. Spec: `.claude/specs/SPEC-agent-runtime-gateway.md`.

What reaches AuthSec: the agent's gateway id and selector attributes, the MCP
server and tool name or the provider and model, a SHA-256 digest of the tool
arguments, the tool definition hash, the decision, latency, HTTP status and
token counts. Never prompts, completions, tool arguments or results, or MCP
credentials. Provider keys are held by AuthSec only when you add them there
(the default `provider_keys: authsec`, section 2); with `provider_keys: local`
they never leave your environment.

## 1. Register the gateway in AuthSec

```sh
curl -X POST https://api.authsec.ai/api/iga/v1/agent-runtime/gateways \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"prod-cluster-1"}'
# -> data.credential = agw_...   (shown once; store it as a Secret)
```

Write tool policies (`/api/iga/v1/agent-runtime/tool-policies`) and choose
the workspace mode (`PUT /gateway-settings {"mode":"observe"|"enforce"}`;
observe allows what no policy decides, enforce denies it). Try a policy
without traffic with `POST /tool-policies/evaluate`.

## 2. Configure and run

Keys live in AuthSec (W6). Add each provider key once with
`POST /api/iga/v1/agent-runtime/gateway-provider-keys {"name","provider","key"}`
(stored in AuthSec's Vault; only a fingerprint is ever shown); the gateway
fetches it with its credential and keeps it in memory only. Issue each agent
its key with `POST /gateway-agent-keys {"name","spiffe_id"|"workload_id"}`
(shown once): the gateway accepts it only from that workload identity.
`provider_keys: local` (keys from api_key_env) and `legacy_agent_keys: true`
(locally generated keys, `agent-gateway gen-key`) remain for migration only.

```sh
cp config.example.yaml config.yaml   # edit
docker build -f deploy/agent-gateway/Dockerfile -t authsec/agent-gateway:dev .
docker run -p 8080:8080 -v $PWD/config.yaml:/etc/agent-gateway/config.yaml:ro \
  -e AUTHSEC_GATEWAY_CREDENTIAL=agw_... authsec/agent-gateway:dev
```

Kubernetes: `values.yaml` is a minimal values file for a generic
Deployment/Service chart (Secrets for the credential and keys, a ConfigMap
for `config.yaml`, a small volume for tool pins, non-root, read-only root
filesystem). Keep the Service internal.

## 3. Point agents at it

| Agent uses | Set |
|---|---|
| OpenAI SDK | `base_url=http://agent-gateway:8080/llm/openai/v1`, `api_key=agk_...` |
| Anthropic SDK | `base_url=http://agent-gateway:8080/llm/anthropic`, `api_key=agk_...` |
| MCP client | server URL `http://agent-gateway:8080/mcp/<name>`, header `X-AuthSec-Agent-Key: agk_...` |

With mTLS (`tls.client_ca_file`), a client certificate's SPIFFE ID names the
agent instead of a key.

## Behaviour

- **Denied tool call**: JSON-RPC error `-31001` with `data.reason`
  (`policy_deny`, `not_allowlisted`, `default_deny`, `rate_limited`,
  `tool_definition_changed`, `tool_definition_suspicious`, `tool_not_pinned`,
  `pdp_unavailable`).
- **Denied model call**: HTTP 403 in the provider's error format.
- **Header mismatch** (`Mcp-Method`/`Mcp-Name` vs body): 400, JSON-RPC `-32020`.
- **Tool definition changed** since it was pinned: calls refused until
  approved: `curl -X POST 127.0.0.1:9091/admin/pins/approve -H "Authorization:
  Bearer $AGENT_GATEWAY_ADMIN_TOKEN" -d '{"server":"github","tool":"create_issue"}'`.
- **Tool definition looks poisoned** (`tool_scan`, per MCP server): the name,
  description and schema of every listed tool are checked for hidden text,
  instructions to ignore other instructions or to keep something from the user,
  prompt markup, and requests to hand over credential files. `report` (default)
  logs the tool and the rules it matched; `block` also removes it from
  `tools/list` and refuses calls to it (`tool_definition_suspicious`); `off`
  does nothing. Start with `report`, then turn on `block`. A refused definition
  is saved in the pin store, so it stays refused after a restart; the warning
  and `GET /admin/pins` (`flagged`, `pending`) give its hash. To accept a tool
  you have reviewed, approve it (`/admin/pins/approve`, as above) or put the
  hash in `pins`; the next listing shows it again. In `report` and `off` the
  scan refuses nothing, but with `pin_tools` a definition refused before it was
  ever pinned still needs an approval. A tool that was refused from the start and
  then lists a clean definition is pinned as usual. The rules know common
  techniques, not every wording, and do not read tool results, prompts or
  resources: keep an allowlist of tools as the main control.
- **AuthSec unreachable** (`fail_mode`): `auto` (default) denies tools and
  models covered by a deny policy, and everything in enforce mode; `closed`
  denies all; `open` allows all. Every such decision is logged and uploaded
  when AuthSec is back.
- Decisions are cached for the TTL AuthSec returns (workspace
  `cache_ttl_seconds`, default 30 s; never for rate-limited policies).
