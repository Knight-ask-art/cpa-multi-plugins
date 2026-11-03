# Changelog

This fork tracks upstream mmqz/cpa-multi-plugins. The 0.8.69/0.8.70 sections
below are upstream's release notes; this tree carries them plus the earlier
upstream work (0.8.64 queue ticket, 0.8.65 truncation witness, 0.8.66
window-anchored check-in, 0.8.67 region-scoped identity, 0.8.68 queue budget)
merged onto the local 0.8.79 line, which already had its own RESOURCE_LIMIT
(10605) pair cooling and stream parking. This fork's own release notes follow
the upstream sections. Bundled here: 0.8.73 (issue #68, `auth.parse` carries the
operator fields) and a numeric 0.8.81 section that folds upstream 0.8.71/0.8.72
into the local resource_limit line (this tree jumps from 0.8.80 to 0.8.81).

## 0.8.81 (this fork)

### Upstream 0.8.71/0.8.72 folded in: the "nobody ahead" ticket stops costing a minute (field report 2026-10-29)

The CN/Intl gateways answer a throttled model with the same shape every time —
`isQueued: true`, `queueType: p3`, `retryAfterSeconds: 30` — and some of those
tickets also say `queueCount: 0`. Upstream 0.8.71 (#67) measured that such a
ticket means head of the queue: the third consecutive probe from one credential
answered 200 with a full stream, so the 30 seconds is the gate's boilerplate,
not a real wait.

This tree does not run upstream's retry ladder (0.8.79 deliberately parks the
stream and moves scheduling to the sibling account instead of sleeping), so the
fold takes the equivalent form rather than importing `queue_retry.go`:

- `resourceLimitQueueDepth` / `resourceLimitQueueEmpty` read the depth out of
  the (double-wrapped) body, accepting the numeric and quoted-string shapes;
- `resourceLimitRetryAfter` returns `resourceLimitEmptyQueueCooldown` (12s — one
  ladder window) for a head-of-queue ticket; a ticket with a real depth, no
  depth, or a `null` depth keeps the quoted wait;
- upstream 0.8.72's review catch is carried over as the null rule: null is
  'not reported', never a numeric zero.

The error copy and the pair-cooldown reason are unchanged; the pair still leaves
the per-credential catalog while cooling, so the other region takes the traffic.

## 0.8.73

### The auth.parse response carries the operator fields (issue #68)

Same fix as workbuddy 0.9.82: after #25 the file kept proxy_url, but the
host's in-memory record (panel display + per-auth outbound proxy) is rebuilt
from the auth.parse response, and the host's loader paths do not re-read the
operator fields from the file. `applyHostOwnedAuthFields` (new,
`host_owned_fields.go`) re-injects the #25 whitelist into the AuthData —
proxy_url/prefix ride the dedicated fields, all keys ride Metadata so the
host's persist path writes them back. Unit + end-to-end handleParseAuth
tests pin the behaviour.

## 0.8.80 (this fork)

### Upstream 0.8.64-0.8.69 merged onto the local 0.8.79 line

The local 0.8.79 already handled 10605 RESOURCE_LIMIT (pair cooling for the
upstream-quoted wait, stream park before hand-off, status-less errors so the
host does not bootstrap-retry a 4xx). Upstream had meanwhile shipped six
releases this tree never absorbed; they are additive to that work:

- **0.8.65 truncated-stream witness**: `pumpUpstreamStream` and
  `collectUpstreamStreamQoder` now require a non-empty `finish_reason` or the
  `[DONE]` sentinel before reporting success — an upstream that closes the SSE
  stream early used to be published as a complete answer, so an agent loop
  stopped mid-turn with no error. `cleanChunkJSON` also scrubs the leaked
  tool-XML tag vocabulary (`</invoke>`, `｜tool_calls｜`, …) from
  `reasoning_content` and drops content deltas that are nothing but remnants.
- **0.8.66 window-anchored auto check-in**: `nextCheckinTime` now unions a
  10:05 UTC+8 anchor (the round-open timezone itself, so a Docker container on
  UTC no longer fires "10:00" at 18:00 Beijing) with the local compensation
  ticks, and `checkinWithWindowRetry`'s budget grew 3 → 16 retries
  (~24 min, the whole [10:00,10:30) visibility-lag margin). The panel's
  `schedule` field renders the real cadence instead of the stale
  `["09:00","21:00"]`, and `labelForAuth` tags intl accounts `[Intl]` instead
  of the hardcoded `[CN]`.
- **0.8.67 region-scoped device identity**: Qoder CN offers its daily 100
  Credits only to requests carrying Qoder CN's OWN device identity, so the
  whole ladder is per region now — the bridge's environment argument (0 for
  CN, 3 for intl, both the clients' own values), the npm package
  (`@qodercn-ai/qoderclicn` vs `@qoder-ai/qodercli`), the install dirs
  (`umid/cn` vs `umid/intl`), the cooldowns, and the `QD_UMID_REGISTRY`
  mirror. Cosy-Version moves to 1.1.69 (the desktop worker runtime).
  This fork keeps its own sgsdk.dll companion handling on top (upstream does
  not ship it), so the pair is still health-checked and repaired.
- **0.8.68 workspace-quota classification**: "Workspace allocated quota
  exceeded" is a per-workspace cap, not account credit exhaustion — it no
  longer cools the credential.
- **0.8.69 oneOf-of-objects mend**: an untyped `oneOf` whose branches are all
  objects (directly or through local `#/...` $ref chains) gains
  `"type": "object"`, which is what kmodel (Kimi K3.1 Pro) needs to stop
  answering 502 to dsh's REA tools. Applied on a decoded copy at
  `buildQoderBody`'s single tools-forwarding point.

`queue_retry.go` / `queueLimitLine` (0.8.64's own queue ticket machinery) is
NOT absorbed: this tree replaced that path with `resource_limit.go`, which
classifies the same 10605 family by body and already reads the upstream's
`retryAfterSeconds` / `queueType` / `modelKey`.

## 0.8.70

### CALL_COUNT_LIMIT queue metadata survives the nested envelope (PR #65, sabercomo)

Qoder can answer 10605 with the sub-code `CALL_COUNT_LIMIT` on the outer envelope while the actionable metadata (`retryAfterSeconds`, `modelKey`, `queueType`) rides the JSON-string child WITHOUT repeating `RESOURCE_LIMIT`. The queue parser recognized the outer code but only collected metadata from objects that themselves carried the identification — so a 17-second upstream hint fell back to the default 30-second wait, the model/queue fields vanished from logs, and the rendered line hard-coded `subCode=RESOURCE_LIMIT` with a "capacity limit, unrelated to the account" reading that a call-count ticket cannot support.

- `queue_retry.go`: the walk now threads an `inQueue` flag down the `message`/`details` carriers of an IDENTIFIED envelope, collecting sub-code and metadata from its descendants; an unrelated sibling hanging off an unidentified layer cannot overwrite the ticket. `queueLimitLine` renders the actual sub-code (omitting it when absent, never inventing one) and cause-neutral guidance instead of the account-unrelated claim.
- The `queue_limit` marker and the existing queue budget / wait cap / attempt limit / marker-keyed short (auth, model) cooldown are untouched.
- Tests: nested CALL_COUNT_LIMIT metadata through both carriers, unrelated-sibling isolation, no-invented-sub-code — all three red on 0.8.69, green here (discriminability verified during review).

## 0.8.69

### A oneOf of objects with no type gets type:object — kmodel 502 fix (magpie qoder 0.2.35, #378)

Absorbed from magpie-community/plugins `ebe3555` (qoder 0.2.35, 2026-10-25): Qoder CN's kmodel (Kimi K3.1 Pro) fails a chat whose tools hold a oneOf with no type — even when every branch is an object, directly or through a chain of local $refs (dsh's REA tools, a 502 here) — and takes the same request with `"type": "object"` beside each such oneOf (200 in a real dsh run). The same rule the workbuddy plugin absorbed from workbuddy 0.1.33.

- New `schema_typeunions.go`: `mendToolSchemasRaw` decodes the client's OpenAI tools payload, gives every untyped all-object oneOf inside each tool's parameters the type "object" (branches resolved through local `#/...` $ref chains, cycles broken, ≤16 hops; only schema keywords walked — SUB_ONE/SUB_LIST/SUB_MAP, depth ≤64), and re-encodes. Unions of other or mixed types, anyOf, and missing/external/circular $refs are left as they came. **Done on a decoded copy** — the caller's raw payload bytes are never touched (magpie's structuredClone discipline).
- Wired at the single tools-forwarding point in `buildQoderBody` (covers both execute and execute_stream paths); null / empty / non-array / nothing-to-mend payloads round-trip byte-for-byte.
- Tests (`schema_typeunions_test.go`): the issue's literal shapes — the minimal $ref → oneOf, the REA $ref-branch chain (with the lone-$ref-stays-untyped pin), the left-alone matrix (typed sibling / mixed / anyOf / missing / external / circular / examples — byte-for-byte round-trip), and the pass-through set. Full qoder suite green under `-race`.
