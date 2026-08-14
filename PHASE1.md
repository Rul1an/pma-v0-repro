# Phase 1 — privileged-mcp-action/v0 clean-room pack intake

Blind from-spec intake of release `privileged-mcp-action-v0-candidate.4`.
This document does **not** claim reproduced, independent, or matching.

Work directory: `/workspace/pma-v0-repro/` (no Assay clone).

## Provenance

| Item | Value |
|---|---|
| GitHub repo | `Rul1an/assay` |
| Release tag | `privileged-mcp-action-v0-candidate.4` |
| Release title | Privileged MCP Action v0 clean-room conformance pack |
| Release URL | https://github.com/Rul1an/assay/releases/tag/privileged-mcp-action-v0-candidate.4 |
| Draft / prerelease | false / true |
| Publisher | github-actions[bot] |
| Created (UTC) | 2026-08-08 17:45:00 UTC |
| Created (Europe/Amsterdam) | 2026-08-08 19:45 CEST |
| Published (UTC) | 2026-08-08 17:45:02 UTC |
| Published (Europe/Amsterdam) | 2026-08-08 19:45 CEST |
| Downloaded / checksummed (Europe/Amsterdam) | 2026-08-14 11:27 CEST |
| This note written (Europe/Amsterdam) | 2026-08-14 11:31 CEST |
| Declared source commit (tag peels to) | `0c055ead5a2661569d544df4a0df40df90b98e18` |
| Source-corpus digest (record only; not reproduced here) | `sha256:cb58ce91863f52e0568742b977f0642158453ec11bbcd25821f9171dccd03342` |
| Rendered-set digest (from `cases.json`; record only) | `sha256:b2f715408c82346b0928852f0bc6cb11c17dd7e3233395316d764b282080a05c` |
| Expected pack SHA-256 | `4a3d5a713d424b37eb77ab238e73582e3dd26d42f8b656d0a6216c2993909b72` |
| Observed pack SHA-256 | `4a3d5a713d424b37eb77ab238e73582e3dd26d42f8b656d0a6216c2993909b72` |
| Pack size | 32183 bytes |

Release assets downloaded with `gh release download privileged-mcp-action-v0-candidate.4 --repo Rul1an/assay`:

- `privileged-mcp-action-v0-clean-room.tar.gz`
- `SHA256SUMS`
- `attestation-bundle.json`

`cases.json` `declared_source_commit` equals `0c055ead5a2661569d544df4a0df40df90b98e18`. The Sigstore/in-toto attestation payload (decoded only far enough to read the subject digest and `gitCommit`) names the same tarball SHA-256 and the same git commit. Attestation cryptographic verification (`gh attestation verify`) was **not** run.

### Checksum commands and results

`SHA256SUMS` contents (one line):

```
4a3d5a713d424b37eb77ab238e73582e3dd26d42f8b656d0a6216c2993909b72  privileged-mcp-action-v0-clean-room.tar.gz
```

Commands (cwd `/workspace/pma-v0-repro`):

```
sha256sum -c SHA256SUMS
# privileged-mcp-action-v0-clean-room.tar.gz: OK

sha256sum privileged-mcp-action-v0-clean-room.tar.gz
# 4a3d5a713d424b37eb77ab238e73582e3dd26d42f8b656d0a6216c2993909b72  privileged-mcp-action-v0-clean-room.tar.gz

sha256sum SHA256SUMS attestation-bundle.json
# 1cd90376ae870e52870858726c580c4634a4278b09f5739c8d289822ab3a1dc7  SHA256SUMS
# 7d7a58247c008f034731a8dbe3dd70e350a0fd5c51a8ecf17ae5f1ded06caeac  attestation-bundle.json
```

Checksums OK: the tarball matches both `SHA256SUMS` and the expected pack SHA-256.

Extract:

```
mkdir -p pack
tar -xzf privileged-mcp-action-v0-clean-room.tar.gz -C pack
```

Tarball root member prefix: `privileged-mcp-action-v0/`.

## Inventory

Every file under `pack/` after extract. Sizes in bytes. SHA-256 is of the extracted file bytes.

| Path | Size | SHA-256 |
|---|---:|---|
| pack/privileged-mcp-action-v0/README.md | 1077 | d914a5c13cd00495191edf5c105e3df0c45af52bf2d6cd420fb3596ae5753124 |
| pack/privileged-mcp-action-v0/cases.json | 2838 | 433eb7a0401b8e2b8036923a18cf0a1450d47583c0c8f926d2223d7370449e01 |
| pack/privileged-mcp-action-v0/descriptor.json | 4384 | 87a2f33125c47dec87dcb28fb22d7280a1b49cd9b339dad92e23b53032153e52 |
| pack/privileged-mcp-action-v0/spec.md | 17724 | decc6357a6ca796334ce6ab42476f48032547fdc0763e147ea7696bf7ad86352 |
| pack/privileged-mcp-action-v0/canonicalization/README.md | 1677 | b47f297ef30addb29db2e0fcfd2daa24d4b78cf969a008ec48b9ebcc6de178d4 |
| pack/privileged-mcp-action-v0/canonicalization/rfc8785-vectors.json | 7954 | 64a71a5e26fc51918b77420c2b6b9b487de2ddd6ee8aa1ce7f3d9b55403a5c20 |
| pack/privileged-mcp-action-v0/cases/case-001.bundle.tar.gz | 1188 | 0066a1d32a5d87b8c9de8b4c6c54e7baed4fe5185369b9b146faa4ef46ccc442 |
| pack/privileged-mcp-action-v0/cases/case-002.bundle.tar.gz | 1466 | d22bcd852850d5b92490cebeccf8fec934da9fa3464cee5aa7d8c1a9b11a70da |
| pack/privileged-mcp-action-v0/cases/case-003.bundle.tar.gz | 1033 | 0592a8a6f4a0047f6f3502e6b10dddc77b00409d047cdffa3c0b3d6a7d88359f |
| pack/privileged-mcp-action-v0/cases/case-004.bundle.tar.gz | 1470 | a179f445e622107d18fa3f18d7765205f8dc6ec5ebae7f8f8803ae5c431955aa |
| pack/privileged-mcp-action-v0/cases/case-005.bundle.tar.gz | 1473 | 1963a5ec5a7a9c681fc931f481facd287037ea66305790a391deb6839f2d4831 |
| pack/privileged-mcp-action-v0/cases/case-006.bundle.tar.gz | 1172 | 676f8792f4826e14425b3008f765e61d87e34e4a7a8b896143ba3fc85532fab8 |
| pack/privileged-mcp-action-v0/cases/case-007.bundle.tar.gz | 1192 | c49c3b502716625868cb8fb2bf768758f965a3bb77ab5f777f8bef334392d9d6 |
| pack/privileged-mcp-action-v0/cases/case-008.bundle.tar.gz | 1148 | b546b655645e16743b69db0b3dbeca63fb928111de9fd811369dffd8fba825a5 |
| pack/privileged-mcp-action-v0/cases/case-009.bundle.tar.gz | 1188 | e76d15edeb1e095d4c3aeef15f86053bdb4034c46d403e8c35c78378517b1ff9 |
| pack/privileged-mcp-action-v0/cases/case-010.bundle.tar.gz | 1259 | bee21b4a71053f0942788680e61d15a047ef39f5c28d14e84e12cb22f825b54f |
| pack/privileged-mcp-action-v0/cases/case-011.bundle.tar.gz | 1275 | 7f39cb84904b62b8cccc1fd60869d2e8cecdee359eedc0c61417a0397113b1f7 |
| pack/privileged-mcp-action-v0/cases/case-012.bundle.tar.gz | 1295 | 1ae4201ae3040f6878fcdaf7f5ba8ad68f40fedfc7be4e165be29944dd29981f |
| pack/privileged-mcp-action-v0/cases/case-013.bundle.tar.gz | 1476 | b7b20aeaf194aaa45700b71c5ffdbd6ae2ce8c28796ab0f383c5d83441822998 |
| pack/privileged-mcp-action-v0/cases/case-014.bundle.tar.gz | 1473 | 571a15cb9a77dc41fda4a5001e9d7c6c99443db9154c707ffa77ce4de92243b1 |

20 files, 53762 bytes extracted. Each `cases.json` `sha256` field matches the corresponding extracted bundle file (prefix `sha256:`).

Opaque bundle archive members (filenames only; contents not read): every `case-NNN.bundle.tar.gz` lists exactly `manifest.json` then `events.ndjson`.

No `IMPLEMENTATION-REPORT` template is in this pack.

## RFC 8785 vector results

Canonicalizer: `/workspace/pma-v0-repro/rfc8785_jcs.py` (written for this pack only; not a profile verifier).

Command: `python3 rfc8785_jcs.py pack/privileged-mcp-action-v0/canonicalization/rfc8785-vectors.json`

`_about` is metadata and was not scored. 31 named vectors, all compared as raw bytes.

| Vector | Result |
|---|---|
| empty_containers | PASS |
| keyorder_ascii_case | PASS |
| keyorder_digits_vs_letters | PASS |
| keyorder_latin1 | PASS |
| keyorder_prefix | PASS |
| keyorder_utf16_vs_codepoint | PASS |
| nested_structure | PASS |
| nfc_precomposed_vs_decomposed | PASS |
| num_1e20 | PASS |
| num_1e21_boundary | PASS |
| num_1e_minus_6 | PASS |
| num_1e_minus_7 | PASS |
| num_2pow53 | PASS |
| num_2pow53_plus1 | PASS |
| num_big_exponent | PASS |
| num_i64_min | PASS |
| num_integral_float | PASS |
| num_negative_zero | PASS |
| num_point_one | PASS |
| num_precision_loss | PASS |
| num_small_exponent | PASS |
| num_sum_artifact | PASS |
| num_tiny | PASS |
| num_trailing_zero | PASS |
| num_u64_max | PASS |
| rfc8785_appendix_mixed | PASS |
| string_backslash_quote | PASS |
| string_control_chars | PASS |
| string_del_and_high_ascii | PASS |
| string_high_unicode | PASS |
| string_solidus | PASS |

**31 passed, 0 failed.** Passing these is not profile conformance (pack `canonicalization/README.md`).

## Spec summary (from pack + issue #1840 comments)

### Command contract

From pack `README.md` and issue #1840 comments (the pinned `CONFORMANCE-PROTOCOL.md` was **not** fetched):

- **args:** one positional path to one opaque evidence bundle (`.tar.gz`).
- **stdin:** not specified as an input; the bundle is the path argument, not a stream.
- **stdout:** exactly one JSON object — the profile report — and nothing else.
- **network:** none.
- **language:** any. The spec does not require a particular language.
- **exit status / stderr:** not specified in the files read.

The scorer (post-implementation, not used here) compares only `bundle_integrity`, `verdict`, and the complete claim matrix on valid bundles. Findings / reject explanations are for humans and are not scored.

### Scored fields

Closed vocabularies, fail-closed on anything else:

- `bundle_integrity`: `pass` | `fail` (stage 1). On `fail`, `verdict` and `claims` MUST be absent. Report MAY carry a single `bundle_integrity` finding with the bundle verifier's error string. Fixed `non_claims` are still emitted.
- `verdict`: `valid` | `invalid` (stages 2–4). Present only when `bundle_integrity` is `pass`. On `invalid`, `claims` MUST be absent; verifier SHOULD report one free-form finding per detected violation (all, not only the first).
- `claims` (only when verdict is `valid`): four cells
  - `policy_decision_recorded`
  - `caller_visible_denial`
  - `upstream_delivery`
  - `external_side_effect`
- claim `status`: `confirmed` | `incomplete` | `refuted`
- `source_class` (only on confirmed/refuted cells): gateway vocabulary; v0 ceiling is `producer_reported`. Incomplete cells carry no `source_class`. Bundle integrity never upgrades source class.

### Authorship modes

From issue #1840 comments (disclosure axis; not a score; scorer cannot verify it):

| Label | Meaning |
|---|---|
| `Authored-By: human` | no generative assistance |
| `Assisted-By: <system> <version>` | a human directed the work, a system produced part of it |
| `Generated-By: <system> <version>` | produced end to end from the profile text |

A separate axis (what was read and when / materials-consulted) is named in those comments; the protocol file that lists its labels was not fetched.

Every mode is accepted. Nothing is refused.

### Claim ceiling

Two ceilings, from different surfaces:

1. **Profile (normative spec):** every confirmable/refutable v0 cell is `producer_reported`. `upstream_delivery` and `external_side_effect` are `incomplete` in every v0 row. The four report `non_claims` travel with every report, including integrity failures. The verifier does not recompute whether the policy decision was correct.
2. **Reproduction report (issue #1840 comments):** a later report may state agreement with a scored surface. It may **not** state that agreement was reached *independently* unless the authorship methods make that checkable.

This phase claims neither agreement nor independence.

## What has NOT been done

- No profile verifier.
- Opaque bundle payloads not read (only archive member names listed).
- No expected verdicts looked up; no Assay verifier, `gen_vectors.py`, canonical MANIFEST oracles, or `crates/` read.
- Nothing under `/workspace/assay-2185` or any Assay source tree opened.
- `CONFORMANCE-PROTOCOL.md` and `IMPLEMENTATION-REPORT.template.md` not fetched from the Assay repo.
- `gh attestation verify` not run.
- No GitHub comment posted. No implementation repository created.
- No claim of reproduced / independent / matching.

## Recommended implementation language

Python is fine. The spec and issue text are language-agnostic ("any language is welcome"). Python 3 is already sufficient for RFC 8785 (this phase) and for a later byte-pure verifier: stdlib `json`, `hashlib`, `tarfile`, `gzip`. No network, no extra runtime required by the spec.

## Files read (complete)

Pack / release:

1. `pack/privileged-mcp-action-v0/README.md`
2. `pack/privileged-mcp-action-v0/spec.md`
3. `pack/privileged-mcp-action-v0/descriptor.json`
4. `pack/privileged-mcp-action-v0/canonicalization/README.md`
5. `pack/privileged-mcp-action-v0/canonicalization/rfc8785-vectors.json`
6. `pack/privileged-mcp-action-v0/cases.json` (README states it has no expected results; used for provenance and per-case SHA binding only)
7. `SHA256SUMS`
8. `attestation-bundle.json` (release asset; subject digest / git commit only)

GitHub (allowed: release metadata + issue #1840 comments; no Assay source/docs/architecture/conformance files):

9. `gh release view privileged-mcp-action-v0-candidate.4 --repo Rul1an/assay`
10. Issue `Rul1an/assay#1840` body and all 11 comments (command contract, authorship labels, claim-ceiling wording)

Not read: any `cases/case-*.bundle.tar.gz` member bytes; Assay trees; protocol/template files on GitHub.
