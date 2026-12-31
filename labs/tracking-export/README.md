# Tracking training export

How to take AuthSec's tracking export (`tracking_features/1`), join it to a lab
run's scenarios, and check that it is the manifest you expect. The manifest is
`docs/tracking-features-v1.md`.

## 1. Export

`GET /api/iga/v1/agent-runtime/tracking/export?from=<RFC 3339 UTC>&to=<RFC 3339 UTC>`

- Permission `discovery:admin`; the workspace is the one in your token.
- `from` and `to` are required, in UTC (`Z`), `from` before `to`, at most 31
  days apart; anything else is 400 `invalid_parameter`. Without the decisions
  table (migration 475) the answer is 503 `decisions_unavailable`; without
  the reference key in Vault it is 503 `export_ref_key_unavailable`.
- The answer is NDJSON (`application/x-ndjson`), streamed. Line 1 is
  `{"meta": {...}}`; every other line is one event; a stream that failed part
  way ends with `{"error":{"code":"export_incomplete","rows":N}}`.

```sh
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$AUTHSEC/api/iga/v1/agent-runtime/tracking/export?from=2026-12-01T00:00:00Z&to=2026-12-22T00:00:00Z" \
  -o export.ndjson
tail -n 1 export.ndjson | grep -q '"export_incomplete"' && echo "INCOMPLETE: export again"
```

Rows carry no raw identifiers: `ws`, `ident` and `event_ref` are keyed
references (the full HMAC-SHA256 as 64 lowercase hex digits -- 12 hex before
2026-12-22, a deliberate change (AS-363) -- under a per-workspace key derived
from a platform secret AuthSec holds in Vault; `meta.ref_scheme`,
`meta.ref_key_version`). They are stable across exports while the key version
holds, and cannot be recomputed without the key. `baseline` is AuthSec's stored shadow disposition, for comparison only: it
is not a feature and must not be used as one. `label` comes from analysts'
alert outcomes at export time (`true_positive` -> `suspicious`, `benign` ->
`notable`, `false_positive` -> `routine`, the highest when several); it is
`""` when no analyst outcome exists, and always `""` on TEST rows.

## 2. Validate the manifest

The checksum is the SHA-256 of the ordered feature names joined with `\n`
(no trailing newline). Check the meta line against itself and against the
version you trained on:

```sh
head -n 1 export.ndjson | jq -j '.meta.names | join("\n")' | sha256sum
head -n 1 export.ndjson | jq -r '.meta.checksum, .meta.features_version'
```

The two hashes must be equal, and both must equal
`91637159fd86aacab3050754105ee65659706ac50ad6a46ba74839fc1b43baf5` for
`tracking_features/1`. Every row's `x` has exactly `len(meta.names)` entries,
in that order; `null` means "not established" (see the manifest), not zero.

```python
import hashlib, json
lines = open("export.ndjson").read().splitlines()
meta = json.loads(lines[0])["meta"]
assert hashlib.sha256("\n".join(meta["names"]).encode()).hexdigest() == meta["checksum"]
assert meta["features_version"] == "tracking_features/1"
rows = [json.loads(l) for l in lines[1:] if not l.startswith('{"error"')]
assert all(len(r["x"]) == len(meta["names"]) for r in rows)
```

## 3. Join a lab run's scenarios

`scenarios.yaml` (in this folder) is a TEMPLATE: copy it per lab run and fill
`event_refs` with the refs of the run's events. A ref cannot be computed
outside AuthSec (it is keyed): ask AuthSec for the refs of the run's
CloudTrail eventIDs (`discovery:admin`, 1 to 100 per call), and record the
key version beside them:

```sh
curl -sS -H "Authorization: Bearer $TOKEN"   "$AUTHSEC/api/iga/v1/agent-runtime/tracking/export/refs?event_id=$EVENT_ID_1&event_id=$EVENT_ID_2"
# {"data":{"ref_scheme":"hmac-sha256.ws-derived.v2-full","ref_key_version":1,"ws":"...","event_refs":{"<id>":"<ref>"},"idents":{}}}
#
# principals.yaml (aws_event/1 lab): ask for the ident refs of the lab's
# principals by ARN or identity name, and keep only the aliases and refs:
#   .../tracking/export/refs?principal=<arn or name>&principal=...
#   -> "idents": {"<principal>": ["<64-hex ident>"]}   ([] when unknown)
# The aws_event/1 export (?features=aws_event/1) is described in
# docs/aws-event-1-availability.md.
```

Join only exports whose `meta.ref_key_version` equals the version the refs
were taken under.

Then join on `event_ref`:

```python
import yaml
scen = yaml.safe_load(open("scenarios-run-1.yaml"))
assert scen["features_checksum"] == meta["checksum"]
by_ref = {r["event_ref"]: r for r in rows}
for s in scen["scenarios"]:
    for ref in s["event_refs"]:
        r = by_ref.get(ref)
        print(s["scenario"], ref, "missing" if r is None else (r["baseline"], r["label"]))
```

Keep the scenario file out of the export and out of AuthSec: it is the lab's
own record. Never write raw event ids, ARNs, account ids or names into it.

## Notes

- `sampling` is `all`: every decided event of the window is exported.
- TEST rows (GuardDuty samples) are exported with `test: true` and never
  labelled; drop them from training.
- `historical: true` rows are activity from before monitoring started; their
  AI label feature is `null` (it was decided after the event).
- `event_ref` and `ident` are keyed per workspace: the same CloudTrail event
  in two workspaces gets two different refs, so exports of different
  workspaces cannot be joined. A key rotation (a new `ref_key_version`)
  changes every ref.
