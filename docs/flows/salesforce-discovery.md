# Salesforce discovery (Agentforce agents)

AuthSec lists the Agentforce agents of a Salesforce org in the agent inventory,
next to the agents found in cloud accounts, clusters and repositories. It only
reads. It never changes anything in Salesforce, and it does not read agent
instructions or conversations.

> Built from Salesforce's API and tested against a simulated org. It has not
> been run against a real Agentforce org yet.

## Set up in Salesforce

1. Create an External Client App (or connected app) with the OAuth scope
   `api` and turn on the **client credentials flow**.
2. Choose the user the app runs as. It needs API access and **View Setup and
   Configuration**. A read-only integration user is enough.
3. Copy the consumer key and secret, and the org's My Domain address
   (`acme.my.salesforce.com`).

## Connect

```
POST /authsec/discovery/salesforce/orgs          discovery:admin
{ "display_name": "Acme", "my_domain": "acme.my.salesforce.com",
  "client_id": "…", "client_secret": "…" }
```

The credential is checked against Salesforce first, then kept in Vault only.
The agents are read straight away: the answer holds the `source` and either
`sync` or `sync_error`. Connecting the same org again replaces its credential.

`POST /authsec/discovery/salesforce/orgs/:id/sync` reads the org again now.
Listing, renaming, turning off and deleting work as for any source
(`/authsec/discovery/sources`, kind `salesforce`). Deleting removes the org's
agents from the inventory and its credential from Vault.

## What is listed

| Item | From |
|---|---|
| Agent name, type, active version | `BotDefinition`, `BotVersion` |
| The user it runs as, its permission sets, and whether it can read or change all data | `User`, `PermissionSetAssignment` |
| Topics and actions, and which actions ask a person first | `GenAiPlannerDefinition`, `GenAiPluginDefinition`, `GenAiFunctionDefinition`; library ones through `GenAiPlannerFunctionDef` and `GenAiPluginFunctionDef` (Tooling API) |

Classic Einstein Bots follow a script. They are counted, not listed.

Salesforce ties an agent version to its plan only by name: `<agent>_<version>`,
the agent's name for `v1`, or a chain such as `<agent>_v2_v3`. When none, or
more than one, fits, no plan is guessed. An attached topic or action that has no
definition in the org is named in `last_error` and not counted.

If a part cannot be read, the agents are still listed, the source's status is
`partial` and `last_error` says what is missing. Rights that could not be read
are left out of the agent, never shown as "no".

## Status of an agent

- `unknown`: active in Salesforce. Whether it ran is not known.
- `stopped`: it has no active version.
- `gone`: a complete list no longer has it.

If Salesforce suddenly lists no agents at all, they become `unknown`, not
`gone`: the app's user may have lost access. A failed read changes no agent.

## Schedule

Every org is read again after `SALESFORCE_DISCOVERY_INTERVAL` (default `12h`;
`0` turns the schedule off). A failed org is tried again after an hour.

Code: `internal/salesforce`, `services/salesforce_discovery.go`,
`controllers/platform/salesforce_discovery_controller.go`, migration 577.
