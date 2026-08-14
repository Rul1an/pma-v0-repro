# privileged-mcp-action/v0 verifier run (14 opaque bundles)

Verifier: `/workspace/pma-v0-repro/verify.py`
Input: `pack/privileged-mcp-action-v0/cases/case-*.bundle.tar.gz`
Each stdout object is stored as `reports/case-NNN.json`.

This table is what this verifier emitted. It is not a score, not a
reproduction claim, and not a comparison to any canonical oracle.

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

## Per-case findings (free-form, not scored)

### case-001

(none)

### case-002

- contradiction: decision allow with bound caller-visible denial marker

### case-003

- exactly one assay.enforcement_decision.v0 required, found 0
- binding: caller-visible denial marker present with no validated decision record

### case-004

(none)

### case-005

- manifest bundle_id does not equal recomputed run_root

### case-006

(none)

### case-007

- decision: decision must be allow|deny, found 'permit'
- decision: fail_closed must equal (decision == 'deny')

### case-008

- decision: action.target_digest is null or absent (invalid under this profile)

### case-009

- decision: fail_closed must equal (decision == 'deny')

### case-010

- event 1: unrecognized in-namespace schema 'assay.enforcement_decision.v1' (fail closed)

### case-011

- exactly one assay.enforcement_decision.v0 required, found 2

### case-012

(none)

### case-013

- events.ndjson sha256 does not match manifest pin
- events.ndjson byte length 2766 does not match manifest pin 2823
- event 0 assaycontenthash does not match recomputed content id
- manifest run_root does not equal recomputed run_root
- manifest bundle_id does not equal recomputed run_root

### case-014

- binding: marker (call.tool_name, call.target_digest) does not equal decision (tool.name, action.target_digest)

