# privileged-mcp-action/v0 — notes for a from-spec verifier

Enough to implement from this pack without opening Assay source.
Do not treat this file as an oracle of case outcomes. No expected verdicts are recorded here.

Pack root after extract: `pack/privileged-mcp-action-v0/`
Normative inputs: `spec.md`, `descriptor.json`. How-to: `README.md`, `canonicalization/README.md`.
RFC 8785 self-check: `canonicalization/rfc8785-vectors.json` (31 vectors; a local runner is `rfc8785_jcs.py`).

## Command contract

Quoted from pack `README.md`:

> Your implementation should accept one bundle path and emit exactly one JSON report in the report shape defined by the profile.

Quoted from issue #1840 comments (the protocol file itself was not fetched):

> CONFORMANCE-PROTOCOL.md asks for one command taking a bundle path and emitting one JSON object on stdout, in any language, with no network.

Operational reading:

- **argv:** exactly one path to one opaque `.tar.gz` bundle.
- **stdin:** unused (bundle is the path, not a stream).
- **stdout:** exactly one JSON object (the report). No extra lines.
- **network:** none.
- **language:** unrestricted. Python is sufficient.
- **exit / stderr:** unspecified in the files read.

After implementation, a released scorer (not in this pack) compares only `bundle_integrity`, `verdict`, and the complete claim matrix on valid bundles. Findings are not scored.

## Report JSON schema

Quoted from `spec.md` §3 (example of a successful report):

```json
{
  "schema": "assay.privileged_mcp_action.verify.report.v0",
  "profile": "privileged-mcp-action/v0",
  "bundle_integrity": "pass",
  "verdict": "valid",
  "claims": {
    "policy_decision_recorded": { "status": "confirmed", "source_class": "producer_reported" },
    "caller_visible_denial":    { "status": "confirmed", "source_class": "producer_reported" },
    "upstream_delivery":        { "status": "incomplete" },
    "external_side_effect":     { "status": "incomplete" }
  },
  "findings": [],
  "non_claims": [
    "allow does not prove upstream delivery",
    "deny does not establish maliciousness",
    "caller-visible denial does not prove external side-effect absence",
    "bundle integrity does not upgrade source class"
  ]
}
```

Closed vocabularies (fail-closed on anything else), from `spec.md` §3 and `descriptor.json` `report`:

| Member | Allowed values | Presence rules |
|---|---|---|
| `schema` | `assay.privileged_mcp_action.verify.report.v0` | always |
| `profile` | `privileged-mcp-action/v0` | always |
| `bundle_integrity` | `pass` \| `fail` | always |
| `verdict` | `valid` \| `invalid` | only when `bundle_integrity` is `pass`; omit on integrity fail |
| `claims` | four named cells below | only when `verdict` is `valid`; omit on `fail` or `invalid` |
| claim `status` | `confirmed` \| `incomplete` \| `refuted` | each cell |
| `source_class` | gateway set (below) | only on `confirmed` or `refuted`; v0 always `producer_reported`; omit on `incomplete` |
| `findings` | array of free-form findings | always present in the example; on integrity fail MAY be a single `bundle_integrity` finding; on `invalid` SHOULD be one finding per violation (all of them) |
| `non_claims` | the four strings above, verbatim, all four | every report, including integrity failures |

`source_class` vocabulary (do not use the tool-decision-truth set `authoritative_boundary | reported_trace | inferred`):

`producer_reported | issuer_attested | receiver_receipt | boundary_observed | third_party_observed | unknown`

Claim names (exactly these four):

`policy_decision_recorded`, `caller_visible_denial`, `upstream_delivery`, `external_side_effect`

## Four byte-pure stages (in order)

All four are functions of carried bundle bytes alone. No key material, no policy input, no signatures in v0.

### Stage 1 — bundle integrity

Restated in `spec.md` §4 so the profile is implementable without Assay code.

- Bundle is `.tar.gz` with **exactly two** entries, **`manifest.json` first**, then **`events.ndjson`**.
- Canonicalization is RFC 8785 (JCS). Content id = `"sha256:" + hex(sha256(jcs(value)))`.
- Each event line is a JSON object with at least: `specversion` (`"1.0"`), `type`, `source`, `id` (`"{run_id}:{seq}"`), `time`, `datacontenttype` (`"application/json"`), `assayrunid`, `assayseq`, `assaycontenthash`, and payload byte-faithful under `data`.
- `assaycontenthash` MUST equal the content id of `{specversion, type, datacontenttype, subject?, data}` (`subject` omitted when absent). Hash input excludes `time`, `id`, stream identity, and producer metadata.
- `run_root` = `"sha256:" + hex(sha256(concat(content_hash_i + "\n")))` over all content hashes in sequence order. Manifest `run_root` **and** `bundle_id` MUST both equal it.
- Manifest carries `schema_version: 1`, `algorithms` (`canon: "jcs-rfc8785"`, `hash: "sha256"`, `root: "sha256(concat(content_hash + \"\\n\"))"`), `event_count`, and `files` map whose `events.ndjson` entry pins that file's `sha256` and byte length.
- Check **in this order, before any profile semantics:** structure; two-file allowlist; path safety; file hashes and sizes; per-event content-hash recomputation; id contract; contiguous sequence from 0; run-id consistency; event count; run-root recomputation; **finally** manifest `bundle_id` against that recomputed root. `bundle_id` is last on purpose. Both `run_root` and `bundle_id` are required: if they agree with each other but not with the recomputed chain, reject.
- Any stage-1 failure: `bundle_integrity: "fail"`; omit `verdict` and `claims`; do not consume anything below stage 1. Still emit the four report `non_claims`.

JSON numbers are IEEE doubles. Integers outside the exact-integer range must go through float before JCS (see pack vectors `num_2pow53_plus1`, `num_u64_max`). Object keys sort by **UTF-16 code unit**, not code point / UTF-8. No Unicode normalization.

### Stage 2 — statement well-formedness

Event selection: exact payload `schema` member; event `type` MUST equal that schema string. A mismatch in either direction **within the profile namespaces** is invalid, fail closed.

Namespaces / schemas:

- Required, exactly one: `assay.enforcement_decision.v0`
- Optional, at most one each: `assay.denied_call_observation.v0`, `assay.manifest_establish.v0`
- Payload `schema` starting with `assay.enforcement_decision.`, `assay.denied_call_observation.`, or `assay.manifest_establish.` but not the exact `.v0` string: unrecognized, **invalid**.
- Events outside the profile namespace: ignored by this profile (still covered by stage 1).
- Record-level constraints run only when cardinality is already satisfied; a cardinality violation invalidates on its own.

Decision record (fail-closed):

- `decision` ∈ `allow | deny`
- `reason` ∈ `unclassified_tool_call | classification_incomplete | no_declared_allowance | credential_scope_unknown | credential_scope_insufficient | manifest_baseline_missing | manifest_observation_ambiguous | manifest_current_observation_incomplete | manifest_drifted_since_approval | allow`
- `drift_state` ∈ `satisfied | baseline_missing | current_observation_incomplete | observation_ambiguous | drifted | not_evaluated`
- `tool.name` non-empty string
- `action.target_digest` exactly `sha256:` + 64 lowercase hex. Empty, uppercase, wrong length, null, or absent: invalid. (Producer unclassified decisions with a null digest are outside this profile.)
- `fail_closed` MUST equal (`decision` == `"deny"`)
- `non_claims` MUST be an array containing **at least the five producer strings verbatim**

Observation record (when present):

- `call.tool_name` non-empty
- `caller_visible_error.code`, `.origin`, `.reason` present and non-null (presence only at stage 2; typed compare is stage 3 — a string `"-32042"` is present and never a marker)
- `caller_visible_response_digest` is `sha256:` + 64 hex
- `non_claims` containing the **four producer strings**

Establish record (when present):

- `establish_path` ∈ `no_establish_needed | established_then_allowed | established_then_denied | immediate_deny`
- `run_outcome` MUST be a string (value set open in v0)
- `establish_attempted` MUST be a boolean and MUST equal (`run_outcome` != `"not_performed"`)

**Pack gap:** `spec.md` says the five (decision) and four (observation) **producer** `non_claims` strings are the producer's fixed arrays and points at the conformance corpus for the exact bytes. This pack omits that corpus. The four **report** `non_claims` (different strings) are printed in §3 and must be emitted verbatim. Do not invent producer strings from the report list. When opening bundles in a later phase, take the producer arrays as exact-byte membership checks; do not read Assay source to fill them.

### Stage 3 — binding validity

An observation is a caller-visible denial **marker** only if all three hold:

1. `schema` is `assay.denied_call_observation.v0`
2. `caller_visible_error.code` is the number `-32042` (not the string)
3. `caller_visible_error.origin` is `"assay-proxy"`

A marker MUST bind to the decision: `call.tool_name` == `tool.name` AND `call.target_digest` == `action.target_digest` (exact byte equality; no case-fold, no re-encode). A marker whose pair does not match, a marker with no decision, or a marker with null/empty `call.target_digest`: **invalid**.

A well-formed observation that fails the marker triple is **valid and inert**: not a marker, no binding, no claim-cell change.

### Stage 4 — claim recompute

Deterministic matrix of validated records:

| Validated input | policy_decision_recorded | caller_visible_denial | upstream_delivery | external_side_effect |
|---|---|---|---|---|
| deny + bound marker | confirmed | confirmed | incomplete | incomplete |
| deny, no marker | confirmed | incomplete | incomplete | incomplete |
| allow, no marker | confirmed | incomplete | incomplete | incomplete |
| allow + bound marker | confirmed | **refuted** | incomplete | incomplete |

- `allow + bound marker` is the contradiction: emit a finding; `refuted` still carries `source_class: producer_reported`.
- deny without a marker is expected (`incomplete`, never `refuted`).
- `upstream_delivery` and `external_side_effect` are `incomplete` in **every** v0 row.
- Establish record never changes a cell. Contradiction set (finding only, matrix unchanged): `decision: "allow"` beside `establish_path` `immediate_deny` or `established_then_denied`; `decision: "deny"` beside `established_then_allowed`; `no_establish_needed` never contradicts.
- Do not recompute whether the policy decision was correct.

`approval_retained_view` (optional, reserved) is not read in stage 4.

## Other fail-closed rules

- More than one decision record: invalid (no heuristic pairing). Single-call profile; correlation is `(tool name, target digest)` only.
- In-namespace `type`/`schema` mismatch: invalid.
- Producer strings (reasons, non-claims) compared as exact bytes.
- All bundle content is hostile input. Stage 1 includes decompression and size limits before profile parsing.

## Fourteen opaque bundle filenames

Do not open these until the verifier is written against the spec above.

1. `cases/case-001.bundle.tar.gz`
2. `cases/case-002.bundle.tar.gz`
3. `cases/case-003.bundle.tar.gz`
4. `cases/case-004.bundle.tar.gz`
5. `cases/case-005.bundle.tar.gz`
6. `cases/case-006.bundle.tar.gz`
7. `cases/case-007.bundle.tar.gz`
8. `cases/case-008.bundle.tar.gz`
9. `cases/case-009.bundle.tar.gz`
10. `cases/case-010.bundle.tar.gz`
11. `cases/case-011.bundle.tar.gz`
12. `cases/case-012.bundle.tar.gz`
13. `cases/case-013.bundle.tar.gz`
14. `cases/case-014.bundle.tar.gz`

`cases.json` binds each id to its file SHA-256 and records `declared_source_commit`, `source_corpus_digest`, and `rendered_set_digest`. It does not contain expected results.

## Authorship / claim ceiling (for a later report; not for the verifier binary)

Verifier stdout is only the profile report. Authorship is a disclosure on the reproduction report, not a scored field:

- `Authored-By: human` | `Assisted-By: <system> <version>` | `Generated-By: <system> <version>`
- Every mode is accepted. A matching run may state agreement. It may not state that agreement was reached independently unless authorship methods make that checkable.
