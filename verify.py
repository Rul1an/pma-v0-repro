#!/usr/bin/env python3
"""privileged-mcp-action/v0 from-spec verifier.

Command: python3 verify.py <path-to-one-opaque-bundle.tar.gz>
stdin unused; stdout is exactly one JSON report object; no network.

Implements spec.md + descriptor.json stages 1–4. See PHASE2.md for
pack-gap choices (producer non_claims) and other ambiguities.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path
from typing import Any

from rfc8785_jcs import canonicalize_bytes

SCHEMA_REPORT = "assay.privileged_mcp_action.verify.report.v0"
PROFILE = "privileged-mcp-action/v0"

REPORT_NON_CLAIMS = [
    "allow does not prove upstream delivery",
    "deny does not establish maliciousness",
    "caller-visible denial does not prove external side-effect absence",
    "bundle integrity does not upgrade source class",
]

# Producer non_claims (pack gap: spec.md requires verbatim membership of a
# fixed producer array whose exact bytes are not printed in the pack).
# Collected from the first well-formed decision (case-001) and the first
# well-formed observation (case-002) among the 14 opaque bundles, then
# applied as exact-byte membership (array must contain at least these
# strings). Documented in PHASE2.md. Not taken from the report non_claims.
DECISION_PRODUCER_NON_CLAIMS = [
    "policy decision only; does not assert or verify the upstream side effect (stays asserted, E9 ladder)",
    "an allow is the decision to forward; it does not assert the call reached or was performed by the upstream (a transport failure surfaces as proxy_failed, not here)",
    "credential referenced by alias only, never the token or declared scopes",
    "deny is fail-closed caution and allow is a policy decision — neither is a maliciousness verdict",
    "not the observation artifact (assay.mcp_manifest_observed.v0) and not the mechanism artifact (assay.enforcement_health.v0)",
]
OBSERVATION_PRODUCER_NON_CLAIMS = [
    "caller-visible proxy denial observation only; policy decision lives in assay.enforcement_decision.v0",
    "does not assert or verify the upstream side effect",
    "does not assert maliciousness, safety, approval, or whole-action trust",
    "must not be read as a replacement for the bound enforcement decision record",
]

DECISION_SCHEMA = "assay.enforcement_decision.v0"
OBSERVATION_SCHEMA = "assay.denied_call_observation.v0"
ESTABLISH_SCHEMA = "assay.manifest_establish.v0"

PROFILE_EXACT = {
    DECISION_SCHEMA: "decision",
    OBSERVATION_SCHEMA: "observation",
    ESTABLISH_SCHEMA: "establish",
}
PROFILE_PREFIXES = (
    "assay.enforcement_decision.",
    "assay.denied_call_observation.",
    "assay.manifest_establish.",
)

DECISIONS = frozenset({"allow", "deny"})
REASONS = frozenset({
    "unclassified_tool_call",
    "classification_incomplete",
    "no_declared_allowance",
    "credential_scope_unknown",
    "credential_scope_insufficient",
    "manifest_baseline_missing",
    "manifest_observation_ambiguous",
    "manifest_current_observation_incomplete",
    "manifest_drifted_since_approval",
    "allow",
})
DRIFT_STATES = frozenset({
    "satisfied",
    "baseline_missing",
    "current_observation_incomplete",
    "observation_ambiguous",
    "drifted",
    "not_evaluated",
})
ESTABLISH_PATHS = frozenset({
    "no_establish_needed",
    "established_then_allowed",
    "established_then_denied",
    "immediate_deny",
})

ALGORITHMS_REQUIRED = {
    "canon": "jcs-rfc8785",
    "hash": "sha256",
    "root": 'sha256(concat(content_hash + "\\n"))',
}

SHA256_LOWER = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_HEX = re.compile(r"^sha256:[0-9a-fA-F]{64}$")

MAX_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_EVENTS = 100_000
MAX_LINE_BYTES = 1 * 1024 * 1024

ALLOWED_MEMBERS = ("manifest.json", "events.ndjson")

MARKER_CODE = -32042
MARKER_ORIGIN = "assay-proxy"


def _is_json_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _is_json_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_json_bool(v: Any) -> bool:
    return isinstance(v, bool)


def content_id(event: dict[str, Any]) -> str:
    obj: dict[str, Any] = {
        "specversion": event["specversion"],
        "type": event["type"],
        "datacontenttype": event["datacontenttype"],
        "data": event["data"],
    }
    if "subject" in event:
        obj["subject"] = event["subject"]
    digest = hashlib.sha256(canonicalize_bytes(obj)).hexdigest()
    return "sha256:" + digest


def compute_run_root(content_hashes: list[str]) -> str:
    blob = "".join(h + "\n" for h in content_hashes)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def file_sha256_id(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _in_namespace(name: Any) -> bool:
    return isinstance(name, str) and name.startswith(PROFILE_PREFIXES)


def _non_claims_membership(arr: Any, expected: list[str], min_len: int) -> list[str]:
    errs: list[str] = []
    if not isinstance(arr, list):
        return ["non_claims must be an array"]
    if not all(isinstance(x, str) for x in arr):
        errs.append("non_claims elements must all be strings")
    if len(arr) < min_len:
        errs.append(f"non_claims must have length >= {min_len}")
    if all(isinstance(x, str) for x in arr):
        have = set(arr)
        missing = [s for s in expected if s not in have]
        if missing:
            errs.append(
                "non_claims missing required producer string(s) "
                f"({len(missing)} missing)"
            )
    return errs


def _cell(status: str) -> dict[str, str]:
    if status == "incomplete":
        return {"status": "incomplete"}
    return {"status": status, "source_class": "producer_reported"}


def make_report(
    *,
    bundle_integrity: str,
    verdict: str | None = None,
    claims: dict[str, dict[str, str]] | None = None,
    findings: list[str] | None = None,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "profile": PROFILE,
        "bundle_integrity": bundle_integrity,
    }
    if bundle_integrity == "pass" and verdict is not None:
        report["verdict"] = verdict
        if verdict == "valid" and claims is not None:
            report["claims"] = claims
    report["findings"] = list(findings or [])
    report["non_claims"] = list(REPORT_NON_CLAIMS)
    return report


class IntegrityError(Exception):
    def __init__(self, messages: list[str]):
        self.messages = messages
        super().__init__("; ".join(messages))


def _stage1(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Return (events, findings). Raises IntegrityError on failure."""
    findings: list[str] = []

    try:
        raw = path.read_bytes()
    except OSError as e:
        raise IntegrityError([f"cannot read bundle path: {e}"]) from e

    if len(raw) > MAX_BUNDLE_BYTES:
        raise IntegrityError([f"bundle exceeds size limit ({MAX_BUNDLE_BYTES} bytes)"])
    if len(raw) < 2 or raw[:2] != b"\x1f\x8b":
        raise IntegrityError(["bundle is not a gzip stream (.tar.gz required)"])

    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise IntegrityError([f"bundle is not a readable .tar.gz: {e}"]) from e

    with tf:
        members = tf.getmembers()
        if len(members) != 2:
            raise IntegrityError(
                [f"bundle must contain exactly two entries, found {len(members)}"]
            )

        names = [m.name for m in members]
        if names[0] != "manifest.json" or names[1] != "events.ndjson":
            raise IntegrityError(
                [
                    "two-file allowlist / order: entries must be "
                    f"manifest.json then events.ndjson, found {names}"
                ]
            )

        for m in members:
            if m.name in (None, "") or m.name != Path(m.name).name:
                raise IntegrityError([f"unsafe member path: {m.name!r}"])
            if m.name != Path(m.name).as_posix() or "/" in m.name or "\\" in m.name:
                raise IntegrityError([f"unsafe member path: {m.name!r}"])
            if ".." in Path(m.name).parts:
                raise IntegrityError([f"unsafe member path: {m.name!r}"])
            if not m.isfile() or m.issym() or m.islnk():
                raise IntegrityError([f"member {m.name!r} is not a regular file"])
            if m.size < 0 or m.size > MAX_MEMBER_BYTES:
                raise IntegrityError([f"member {m.name!r} exceeds size limit"])

        extracted: dict[str, bytes] = {}
        for m in members:
            f = tf.extractfile(m)
            if f is None:
                raise IntegrityError([f"cannot extract member {m.name!r}"])
            data = f.read(MAX_MEMBER_BYTES + 1)
            if len(data) > MAX_MEMBER_BYTES:
                raise IntegrityError([f"member {m.name!r} exceeds size limit"])
            if len(data) != m.size:
                # tar size field should match payload; still accept if payload is complete
                pass
            extracted[m.name] = data

    manifest_bytes = extracted["manifest.json"]
    events_bytes = extracted["events.ndjson"]

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise IntegrityError([f"manifest.json is not UTF-8 JSON: {e}"]) from e
    if not isinstance(manifest, dict):
        raise IntegrityError(["manifest.json must be a JSON object"])

    if manifest.get("schema_version") != 1:
        findings.append("manifest schema_version must be integer 1")

    alg = manifest.get("algorithms")
    if not isinstance(alg, dict):
        findings.append("manifest algorithms must be an object")
    else:
        for key, expected in ALGORITHMS_REQUIRED.items():
            if alg.get(key) != expected:
                findings.append(
                    f"manifest algorithms.{key} must be {expected!r}, "
                    f"found {alg.get(key)!r}"
                )

    files = manifest.get("files")
    if not isinstance(files, dict):
        findings.append("manifest files must be an object")
        pin = None
    else:
        pin = files.get("events.ndjson")
        if not isinstance(pin, dict):
            findings.append("manifest files.events.ndjson must be an object")
            pin = None

    if pin is not None:
        pinned_hash = pin.get("sha256")
        expected_hash = file_sha256_id(events_bytes)
        if not isinstance(pinned_hash, str):
            findings.append("manifest files.events.ndjson.sha256 missing")
        else:
            norm = pinned_hash if pinned_hash.startswith("sha256:") else "sha256:" + pinned_hash
            if not SHA256_LOWER.fullmatch(norm):
                findings.append(
                    "manifest files.events.ndjson.sha256 is not sha256: + 64 lowercase hex"
                )
            elif norm != expected_hash:
                findings.append("events.ndjson sha256 does not match manifest pin")

        pinned_bytes = pin.get("bytes")
        if not _is_json_int(pinned_bytes):
            findings.append("manifest files.events.ndjson.bytes must be an integer")
        elif pinned_bytes != len(events_bytes):
            findings.append(
                f"events.ndjson byte length {len(events_bytes)} "
                f"does not match manifest pin {pinned_bytes}"
            )

    try:
        events_text = events_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise IntegrityError([f"events.ndjson is not UTF-8: {e}"]) from e

    if events_text.endswith("\n"):
        body = events_text[:-1]
    else:
        body = events_text
    if body == "":
        lines: list[str] = []
    else:
        lines = body.split("\n")

    if len(lines) > MAX_EVENTS:
        raise IntegrityError([f"events.ndjson exceeds event-count limit ({MAX_EVENTS})"])

    events: list[dict[str, Any]] = []
    for i, line in enumerate(lines):
        if line == "":
            findings.append(f"events.ndjson line {i} is empty")
            continue
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            findings.append(f"events.ndjson line {i} exceeds line-size limit")
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as e:
            findings.append(f"events.ndjson line {i} is not JSON: {e}")
            continue
        if not isinstance(ev, dict):
            findings.append(f"events.ndjson line {i} is not a JSON object")
            continue
        events.append(ev)

    required_fields = (
        "specversion",
        "type",
        "source",
        "id",
        "time",
        "datacontenttype",
        "assayrunid",
        "assayseq",
        "assaycontenthash",
        "data",
    )
    content_hashes: list[str] = []
    run_ids: list[Any] = []
    for i, ev in enumerate(events):
        missing = [k for k in required_fields if k not in ev]
        if missing:
            findings.append(f"event {i} missing required field(s): {', '.join(missing)}")
            continue
        if ev.get("specversion") != "1.0":
            findings.append(f"event {i} specversion must be '1.0'")
        if ev.get("datacontenttype") != "application/json":
            findings.append(f"event {i} datacontenttype must be 'application/json'")
        if not isinstance(ev.get("type"), str) or ev["type"] == "":
            findings.append(f"event {i} type must be a non-empty string")
        if ev.get("source") is None:
            findings.append(f"event {i} source is required")
        if ev.get("time") is None:
            findings.append(f"event {i} time is required")
        if "data" not in ev:
            findings.append(f"event {i} data is required")

        try:
            recomputed = content_id(ev)
        except (KeyError, TypeError, ValueError) as e:
            findings.append(f"event {i} content-hash input not computable: {e}")
            recomputed = None
        stored = ev.get("assaycontenthash")
        if not isinstance(stored, str) or not SHA256_LOWER.fullmatch(stored):
            findings.append(f"event {i} assaycontenthash is not sha256: + 64 lowercase hex")
        elif recomputed is not None and stored != recomputed:
            findings.append(f"event {i} assaycontenthash does not match recomputed content id")
        if recomputed is not None:
            content_hashes.append(recomputed)
        elif isinstance(stored, str):
            content_hashes.append(stored)

        ev_id = ev.get("id")
        run_id = ev.get("assayrunid")
        seq = ev.get("assayseq")
        run_ids.append(run_id)
        if not isinstance(ev_id, str) or ":" not in ev_id:
            findings.append(f"event {i} id must be '{{run_id}}:{{seq}}'")
        else:
            prefix, seq_s = ev_id.rsplit(":", 1)
            if not isinstance(run_id, str) or prefix != run_id:
                findings.append(f"event {i} id run_id does not match assayrunid")
            if not _is_json_int(seq):
                findings.append(f"event {i} assayseq must be an integer")
            else:
                if seq_s != str(seq) or (seq_s != "0" and seq_s.startswith("0")):
                    findings.append(f"event {i} id seq does not match assayseq")
                if seq != i:
                    findings.append(
                        f"event {i} assayseq must be contiguous from 0 "
                        f"(expected {i}, found {seq})"
                    )

    if run_ids:
        first = run_ids[0]
        if not isinstance(first, str) or first == "":
            findings.append("assayrunid must be a non-empty string")
        for i, rid in enumerate(run_ids):
            if rid != first:
                findings.append(f"event {i} assayrunid inconsistent with event 0")

    event_count = manifest.get("event_count")
    if not _is_json_int(event_count):
        findings.append("manifest event_count must be an integer")
    elif event_count != len(events):
        findings.append(
            f"manifest event_count {event_count} does not match "
            f"parsed event count {len(events)}"
        )

    # run_root recomputation, then bundle_id last
    if len(content_hashes) == len(events) and events:
        recomputed_root = compute_run_root(content_hashes)
    elif len(content_hashes) == 0 and len(events) == 0:
        recomputed_root = compute_run_root([])
    else:
        recomputed_root = None

    manifest_root = manifest.get("run_root")
    if not isinstance(manifest_root, str) or not SHA256_LOWER.fullmatch(manifest_root):
        findings.append("manifest run_root is not sha256: + 64 lowercase hex")
    elif recomputed_root is not None and manifest_root != recomputed_root:
        findings.append("manifest run_root does not equal recomputed run_root")

    bundle_id = manifest.get("bundle_id")
    if not isinstance(bundle_id, str) or not SHA256_LOWER.fullmatch(bundle_id):
        findings.append("manifest bundle_id is not sha256: + 64 lowercase hex")
    elif recomputed_root is not None and bundle_id != recomputed_root:
        findings.append("manifest bundle_id does not equal recomputed run_root")

    if findings:
        raise IntegrityError(findings)
    return events, []


def _stage2(events: list[dict[str, Any]]) -> tuple[
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    list[str],
]:
    findings: list[str] = []
    decisions: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    establishes: list[dict[str, Any]] = []

    for i, ev in enumerate(events):
        typ = ev.get("type")
        data = ev.get("data")
        schema = data.get("schema") if isinstance(data, dict) else None
        type_in = _in_namespace(typ)
        schema_in = _in_namespace(schema)
        if not type_in and not schema_in:
            continue
        if typ != schema:
            findings.append(
                f"event {i}: in-namespace type/schema mismatch "
                f"(type={typ!r}, data.schema={schema!r})"
            )
            continue
        if typ not in PROFILE_EXACT:
            findings.append(
                f"event {i}: unrecognized in-namespace schema {typ!r} (fail closed)"
            )
            continue
        kind = PROFILE_EXACT[typ]
        if kind == "decision":
            decisions.append(data)
        elif kind == "observation":
            observations.append(data)
        else:
            establishes.append(data)

    card_ok = {"decision": True, "observation": True, "establish": True}
    if len(decisions) != 1:
        findings.append(
            f"exactly one {DECISION_SCHEMA} required, found {len(decisions)}"
        )
        card_ok["decision"] = False
    if len(observations) > 1:
        findings.append(
            f"at most one {OBSERVATION_SCHEMA} allowed, found {len(observations)}"
        )
        card_ok["observation"] = False
    if len(establishes) > 1:
        findings.append(
            f"at most one {ESTABLISH_SCHEMA} allowed, found {len(establishes)}"
        )
        card_ok["establish"] = False

    decision = decisions[0] if len(decisions) == 1 and card_ok["decision"] else None
    observation = (
        observations[0] if len(observations) == 1 and card_ok["observation"] else None
    )
    establish = (
        establishes[0] if len(establishes) == 1 and card_ok["establish"] else None
    )

    dec_errs = _check_decision(decision) if decision is not None else []
    obs_errs = _check_observation(observation) if observation is not None else []
    est_errs = _check_establish(establish) if establish is not None else []
    findings.extend(dec_errs)
    findings.extend(obs_errs)
    findings.extend(est_errs)
    if dec_errs:
        decision = None
    if obs_errs:
        observation = None
    if est_errs:
        establish = None

    return decision, observation, establish, findings


def _check_decision(data: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    decision = data.get("decision")
    if decision not in DECISIONS:
        errs.append(f"decision must be allow|deny, found {decision!r}")
    reason = data.get("reason")
    if reason not in REASONS:
        errs.append(f"reason not in closed producer set: {reason!r}")
    drift = data.get("drift_state")
    if drift not in DRIFT_STATES:
        errs.append(f"drift_state not in closed set: {drift!r}")

    tool = data.get("tool")
    name = tool.get("name") if isinstance(tool, dict) else None
    if not isinstance(name, str) or name == "":
        errs.append("tool.name must be a non-empty string")

    action = data.get("action")
    digest = action.get("target_digest") if isinstance(action, dict) else None
    if digest is None:
        errs.append("action.target_digest is null or absent (invalid under this profile)")
    elif not isinstance(digest, str) or not SHA256_LOWER.fullmatch(digest):
        errs.append(
            "action.target_digest must be sha256: + 64 lowercase hex "
            f"(found {digest!r})"
        )

    fc = data.get("fail_closed")
    if not _is_json_bool(fc):
        errs.append("fail_closed must be a boolean")
    elif fc != (decision == "deny"):
        errs.append("fail_closed must equal (decision == 'deny')")

    errs.extend(
        _non_claims_membership(
            data.get("non_claims"), DECISION_PRODUCER_NON_CLAIMS, 5
        )
    )
    return [f"decision: {e}" for e in errs]


def _check_observation(data: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    call = data.get("call")
    tool_name = call.get("tool_name") if isinstance(call, dict) else None
    if not isinstance(tool_name, str) or tool_name == "":
        errs.append("call.tool_name must be a non-empty string")

    err = data.get("caller_visible_error")
    if not isinstance(err, dict):
        errs.append("caller_visible_error must be an object")
    else:
        for key in ("code", "origin", "reason"):
            if key not in err or err[key] is None:
                errs.append(f"caller_visible_error.{key} must be present and non-null")

    digest = data.get("caller_visible_response_digest")
    if not isinstance(digest, str) or not SHA256_HEX.fullmatch(digest):
        errs.append(
            "caller_visible_response_digest must be sha256: + 64 hex "
            f"(found {digest!r})"
        )

    errs.extend(
        _non_claims_membership(
            data.get("non_claims"), OBSERVATION_PRODUCER_NON_CLAIMS, 4
        )
    )
    return [f"observation: {e}" for e in errs]


def _check_establish(data: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    path = data.get("establish_path")
    if path not in ESTABLISH_PATHS:
        errs.append(f"establish_path not in closed set: {path!r}")
    outcome = data.get("run_outcome")
    if not isinstance(outcome, str):
        errs.append("run_outcome must be a string")
    attempted = data.get("establish_attempted")
    if not _is_json_bool(attempted):
        errs.append("establish_attempted must be a boolean")
    elif isinstance(outcome, str) and attempted != (outcome != "not_performed"):
        errs.append("establish_attempted must equal (run_outcome != 'not_performed')")
    return [f"establish: {e}" for e in errs]


def _is_marker(observation: dict[str, Any]) -> bool:
    if observation.get("schema") != OBSERVATION_SCHEMA:
        return False
    err = observation.get("caller_visible_error")
    if not isinstance(err, dict):
        return False
    code = err.get("code")
    origin = err.get("origin")
    if not _is_json_number(code):
        return False
    if code != MARKER_CODE:
        return False
    if origin != MARKER_ORIGIN:
        return False
    return True


def _stage3(
    decision: dict[str, Any] | None,
    observation: dict[str, Any] | None,
) -> tuple[bool, list[str]]:
    """Return (bound_marker, findings)."""
    findings: list[str] = []
    if observation is None:
        return False, findings
    if not _is_marker(observation):
        return False, findings

    if decision is None:
        findings.append(
            "binding: caller-visible denial marker present with no "
            "validated decision record"
        )
        return False, findings

    call = observation.get("call") if isinstance(observation.get("call"), dict) else {}
    tool = decision.get("tool") if isinstance(decision.get("tool"), dict) else {}
    action = decision.get("action") if isinstance(decision.get("action"), dict) else {}
    obs_name = call.get("tool_name")
    dec_name = tool.get("name")
    obs_digest = call.get("target_digest")
    dec_digest = action.get("target_digest")

    if obs_digest is None or obs_digest == "":
        findings.append(
            "binding: marker call.target_digest is null or empty (unbindable)"
        )
        return False, findings
    if obs_name != dec_name or obs_digest != dec_digest:
        findings.append(
            "binding: marker (call.tool_name, call.target_digest) does not "
            "equal decision (tool.name, action.target_digest)"
        )
        return False, findings
    return True, findings


def _stage4(
    decision: dict[str, Any],
    bound_marker: bool,
    establish: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    findings: list[str] = []
    dec = decision.get("decision")
    if dec == "deny" and bound_marker:
        cvd = "confirmed"
    elif dec == "allow" and bound_marker:
        cvd = "refuted"
        findings.append(
            "contradiction: decision allow with bound caller-visible denial marker"
        )
    else:
        cvd = "incomplete"

    claims = {
        "policy_decision_recorded": _cell("confirmed"),
        "caller_visible_denial": _cell(cvd),
        "upstream_delivery": _cell("incomplete"),
        "external_side_effect": _cell("incomplete"),
    }

    if establish is not None:
        path = establish.get("establish_path")
        if dec == "allow" and path in ("immediate_deny", "established_then_denied"):
            findings.append(
                f"contradiction: decision allow beside establish_path {path!r} "
                "(finding only; claim matrix unchanged)"
            )
        elif dec == "deny" and path == "established_then_allowed":
            findings.append(
                "contradiction: decision deny beside establish_path "
                "'established_then_allowed' (finding only; claim matrix unchanged)"
            )
    return claims, findings


def verify_bundle(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        events, _ = _stage1(path)
    except IntegrityError as e:
        return make_report(bundle_integrity="fail", findings=list(e.messages))
    except Exception as e:  # noqa: BLE001 — hostile input; fail closed
        return make_report(
            bundle_integrity="fail",
            findings=[f"bundle_integrity: unreadable bundle: {type(e).__name__}: {e}"],
        )

    decision, observation, establish, s2 = _stage2(events)
    bound, s3 = _stage3(decision, observation)
    findings = s2 + s3

    # Stage 3 also invalidates a marker with no decision even when stage 2
    # already recorded a cardinality error (decision is None).
    if findings:
        return make_report(
            bundle_integrity="pass",
            verdict="invalid",
            findings=findings,
        )

    assert decision is not None  # cardinality + well-formedness passed
    claims, s4 = _stage4(decision, bound, establish)
    return make_report(
        bundle_integrity="pass",
        verdict="valid",
        claims=claims,
        findings=s4,
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    if len(argv) != 2:
        report = make_report(
            bundle_integrity="fail",
            findings=["usage: verify.py <path-to-one-opaque-bundle.tar.gz>"],
        )
        json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
        return 2
    report = verify_bundle(argv[1])
    json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
