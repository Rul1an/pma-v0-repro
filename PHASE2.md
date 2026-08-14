# Phase 2 — from-spec privileged-mcp-action/v0 verifier

Blind implementation of a profile verifier from this pack's `spec.md`,
`descriptor.json`, and `SPEC-NOTES.md`. This document does **not** claim
reproduced, independent, matching, or scored.

Work directory: `/workspace/pma-v0-repro/`
Verifier: `/workspace/pma-v0-repro/verify.py`
Written (Europe/Amsterdam): 2026-08-14 13:40 CEST

## What was implemented

`verify.py` is a Python 3 command:

```
python3 verify.py <path-to-one-opaque-bundle.tar.gz>
```

- stdin unused
- stdout: exactly one JSON object (pretty-printed, 2-space indent)
- no network
- JCS via `/workspace/pma-v0-repro/rfc8785_jcs.py`

Stages run in order. Any stage-1 failure emits `bundle_integrity: "fail"`,
omits `verdict` and `claims`, and still emits the four **report** `non_claims`
from spec §3. Stages 2–3 collect every detected violation (not only the first)
and emit `verdict: "invalid"` with no `claims`. Stage 4 runs only when stages
2–3 produced no findings.

### Stage 1

Checks, in spec order:

1. gzip magic + readable `.tar.gz`
2. exactly two entries, `manifest.json` then `events.ndjson`
3. path safety (exact allowlist names, no `/`, no `..`, regular files only)
4. decompression / size caps (see ambiguities)
5. `files.events.ndjson.sha256` and `.bytes` against the extracted file
6. per-event content id = `sha256:` + hex(sha256(jcs({specversion, type,
   datacontenttype, subject?, data})))
7. id `{run_id}:{seq}` (split on last `:`), `assayseq` integer, contiguous
   from 0, `assayrunid` consistent
8. `event_count`
9. `run_root` = `sha256:` + hex(sha256(concat(content_hash_i + "\n")))
10. `bundle_id` against that recomputed root, **last**

Manifest `algorithms` must be
`canon=jcs-rfc8785`, `hash=sha256`,
`root=sha256(concat(content_hash + "\n"))` (backslash-n as two characters,
the descriptor.json / opened-manifest string).

JSON numbers are IEEE doubles (JCS `float()`s every number). Object keys sort
by UTF-16 code unit.

### Stage 2

- Event selection by exact payload `schema`; `type` must equal it.
- In-namespace prefix (`assay.enforcement_decision.`,
  `assay.denied_call_observation.`, `assay.manifest_establish.`) but not the
  exact `.v0` string: invalid.
- Out-of-namespace events: ignored for the profile (still in stage 1).
- Exactly one decision; at most one observation; at most one establish.
- Record-level constraints only when that kind is at allowed cardinality.
- Decision / observation / establish field constraints as in spec §5.
- A record that fails record-level checks is not passed to stages 3–4.

### Stage 3

Marker iff schema is `assay.denied_call_observation.v0` AND
`caller_visible_error.code` is the number `-32042` (not the string; bool
excluded) AND `origin` is `"assay-proxy"`. A marker must bind
`call.tool_name` + `call.target_digest` to `tool.name` +
`action.target_digest` by exact byte equality. Null/empty observation digest,
or no validated decision, is invalid. A well-formed non-marker observation is
valid and inert.

### Stage 4

Claim matrix exactly as spec §5 / SPEC-NOTES. `source_class` is
`producer_reported` on confirmed/refuted cells and omitted on incomplete.
`allow + bound marker` emits a contradiction finding and sets
`caller_visible_denial` to `refuted`. Establish contradictions emit a finding
only. `approval_retained_view` is not read.

## Producer `non_claims` choice (pack gap)

`spec.md` requires the decision `non_claims` array to contain **at least the
five producer strings verbatim**, and the observation array to contain the
**four producer strings**. Those exact bytes are not printed in `spec.md` or
`descriptor.json`. They are not the four **report** `non_claims` in §3.

Choice taken (allowed by the Phase 2 brief):

1. Require an array of strings with length ≥ 5 (decision) / ≥ 4 (observation).
2. Then apply exact-byte **membership** of a pinned set collected from the
   first well-formed record of each type among the 14 opened bundles:
   - decision set: first `assay.enforcement_decision.v0` in `case-001`
   - observation set: first `assay.denied_call_observation.v0` in `case-002`

Pinned decision strings (verbatim):

1. `policy decision only; does not assert or verify the upstream side effect (stays asserted, E9 ladder)`
2. `an allow is the decision to forward; it does not assert the call reached or was performed by the upstream (a transport failure surfaces as proxy_failed, not here)`
3. `credential referenced by alias only, never the token or declared scopes`
4. `deny is fail-closed caution and allow is a policy decision — neither is a maliciousness verdict`
5. `not the observation artifact (assay.mcp_manifest_observed.v0) and not the mechanism artifact (assay.enforcement_health.v0)`

Pinned observation strings (verbatim):

1. `caller-visible proxy denial observation only; policy decision lives in assay.enforcement_decision.v0`
2. `does not assert or verify the upstream side effect`
3. `does not assert maliciousness, safety, approval, or whole-action trust`
4. `must not be read as a replacement for the bound enforcement decision record`

String 4 of the decision set contains a Unicode em dash (U+2014), copied as
parsed JSON text, not invented. Extra array elements would be allowed
(membership, not exact equality). Every decision/observation actually present
in the 14 bundles carried exactly these sets, so the membership pin did not
change any of the 14 outcomes relative to a length-only check.

Assay source was not read to fill these strings.

## Spec ambiguities decided here

If `spec.md` + `descriptor.json` conflict with these notes, the pack files win.
These are implementation choices, not oracles.

| Topic | Decision |
|---|---|
| `files` pin field name | Require `sha256` and `bytes` (spec says "sha256 and byte length"; opened manifests use `bytes`, plus optional `path`) |
| file `sha256` form | Accept `sha256:`+64 lowercase hex, or bare 64 lowercase hex normalized to that form |
| `algorithms.root` exact bytes | Require the descriptor/manifest string `sha256(concat(content_hash + "\n"))` with backslash-n as two characters |
| Size limits (spec names them, no numbers) | 32 MiB bundle, 16 MiB per member, 1 MiB per NDJSON line, 100_000 events |
| gzip | First two bytes must be `1f 8b` |
| Member names | Exact `manifest.json` / `events.ndjson` (no `./` prefix) |
| Extra manifest / event fields | Allowed (`producer`, `run_id`, `assaygit`, …). Manifest `run_id` is not checked against events |
| NDJSON empty lines | Fail-closed except a single trailing newline |
| `id` parse | Split on the last `:` so `run_id` may contain colons |
| `assayseq` | JSON integer (not bool, not string); decimal form in `id` must match, no leading zeros except `0` |
| Observation response digest | `sha256:` + 64 hex; uppercase A–F accepted (decision `target_digest` still lowercase-only) |
| `fail_closed` vs out-of-vocab `decision` | Still evaluated: `fail_closed == (decision == "deny")` |
| Stage 3 after stage 2 failures | Still run, so a marker with no validated decision is reported in addition to cardinality errors |
| Stage 1 error collection | All reachable checks, not only the first |
| Findings shape | Array of free-form strings (not scored) |
| Exit status | 0 after emitting a report; 2 if argv is not exactly one path (still emits an integrity-fail report) |
| Duplicate JSON keys | `json.loads` last-wins; no extra reject |
| `subject` | Included in the content-hash input only when the key is present |

## Tests

`/workspace/pma-v0-repro/test_verify.py` (stdlib `unittest`, no Assay):

- JCS `num_2pow53_plus1` (pack vector + Python int through float)
- JCS UTF-16 key order (pack vector `keyorder_utf16_vs_codepoint`)
- Stage-1 fail-closed: reversed tar member order
- Stage-1 fail-closed: `run_root` / `bundle_id` set to a zero digest
- Synthetic deny decision bundle reaches `verdict: valid` with the deny / no-marker matrix

`python3 -m unittest test_verify` — 6 passed.

## 14-case summary (this verifier's output only)

| case | bundle_integrity | verdict | policy_decision_recorded | caller_visible_denial | upstream_delivery | external_side_effect | findings |
|---|---|---|---|---|---|---|---:|
| case-001 | pass | valid | confirmed | incomplete | incomplete | incomplete | 0 |
| case-002 | pass | valid | confirmed | refuted | incomplete | incomplete | 1 |
| case-003 | pass | invalid | — | — | — | — | 2 |
| case-004 | pass | valid | confirmed | confirmed | incomplete | incomplete | 0 |
| case-005 | fail | (omitted) | — | — | — | — | 1 |
| case-006 | pass | valid | confirmed | incomplete | incomplete | incomplete | 0 |
| case-007 | pass | invalid | — | — | — | — | 2 |
| case-008 | pass | invalid | — | — | — | — | 1 |
| case-009 | pass | invalid | — | — | — | — | 1 |
| case-010 | pass | invalid | — | — | — | — | 1 |
| case-011 | pass | invalid | — | — | — | — | 1 |
| case-012 | pass | valid | confirmed | incomplete | incomplete | incomplete | 0 |
| case-013 | fail | (omitted) | — | — | — | — | 5 |
| case-014 | pass | invalid | — | — | — | — | 1 |

Per-case finding text is in `reports/summary.md` and each `reports/case-NNN.json`.
Findings are not a scored surface.

## Explicit non-claims

- **Not reproduced.** No comparison was made to a canonical MANIFEST, Assay
  verifier, `gen_vectors.py`, or any scored report.
- **Not independent.** Authorship of this verifier is machine-generated from
  the pack text and the opened bundles. Independence is not claimed.
- **Not scored yet.** The pinned scorer action was not run.
- **Not matching.** Agreement with any external expected-verdict table is
  not asserted.
- Assay trees, `/workspace/assay-2185`, and github.com/Rul1an/assay source
  were not read. No GitHub repo was created. Issue #1840 was not commented
  on. Nothing was pushed.

## Files written this phase

- `/workspace/pma-v0-repro/verify.py`
- `/workspace/pma-v0-repro/test_verify.py`
- `/workspace/pma-v0-repro/reports/case-001.json` … `case-014.json`
- `/workspace/pma-v0-repro/reports/summary.md`
- `/workspace/pma-v0-repro/PHASE2.md` (this file)
