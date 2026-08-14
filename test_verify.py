#!/usr/bin/env python3
"""Unit tests that do not require Assay source.

Covers JCS edges already proven against the pack vectors (2^53+1, UTF-16
key order) and stage-1 fail-closed behaviour (wrong member order, bad
run_root). Synthetic bundles only.
"""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from rfc8785_jcs import canonicalize, canonicalize_json_text
from verify import (
    DECISION_PRODUCER_NON_CLAIMS,
    REPORT_NON_CLAIMS,
    compute_run_root,
    content_id,
    file_sha256_id,
    verify_bundle,
)

VECTORS = Path(__file__).resolve().parent / (
    "pack/privileged-mcp-action-v0/canonicalization/rfc8785-vectors.json"
)


def _add_member(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mtime = 0
    info.mode = 0o644
    info.type = tarfile.REGTYPE
    tf.addfile(info, io.BytesIO(data))


def write_bundle(path: Path, members: list[tuple[str, bytes]]) -> None:
    with tarfile.open(path, mode="w:gz") as tf:
        for name, data in members:
            _add_member(tf, name, data)


def minimal_event(run_id: str = "test-run", seq: int = 0) -> dict:
    ev = {
        "specversion": "1.0",
        "type": "com.example.ignored",
        "source": "test",
        "id": f"{run_id}:{seq}",
        "time": "2026-01-01T00:00:00Z",
        "datacontenttype": "application/json",
        "assayrunid": run_id,
        "assayseq": seq,
        "data": {"hello": "world"},
    }
    ev["assaycontenthash"] = content_id(ev)
    return ev


def decision_event(run_id: str = "test-run", seq: int = 0, decision: str = "deny") -> dict:
    digest = "sha256:" + ("ab" * 32)
    ev = {
        "specversion": "1.0",
        "type": "assay.enforcement_decision.v0",
        "source": "test",
        "id": f"{run_id}:{seq}",
        "time": "2026-01-01T00:00:00Z",
        "datacontenttype": "application/json",
        "assayrunid": run_id,
        "assayseq": seq,
        "data": {
            "schema": "assay.enforcement_decision.v0",
            "decision": decision,
            "reason": "no_declared_allowance" if decision == "deny" else "allow",
            "drift_state": "not_evaluated",
            "tool": {"name": "example.tool"},
            "action": {"target_digest": digest},
            "fail_closed": decision == "deny",
            "non_claims": list(DECISION_PRODUCER_NON_CLAIMS),
        },
    }
    ev["assaycontenthash"] = content_id(ev)
    return ev


def bundle_from_events(path: Path, events: list[dict], *, run_root: str | None = None,
                       reverse_members: bool = False) -> None:
    ndjson = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events)
    events_bytes = ndjson.encode("utf-8")
    hashes = [e["assaycontenthash"] for e in events]
    root = compute_run_root(hashes) if run_root is None else run_root
    manifest = {
        "schema_version": 1,
        "algorithms": {
            "canon": "jcs-rfc8785",
            "hash": "sha256",
            "root": 'sha256(concat(content_hash + "\\n"))',
        },
        "event_count": len(events),
        "run_root": root,
        "bundle_id": root,
        "files": {
            "events.ndjson": {
                "sha256": file_sha256_id(events_bytes),
                "bytes": len(events_bytes),
                "path": "events.ndjson",
            }
        },
    }
    man_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    members = [("manifest.json", man_bytes), ("events.ndjson", events_bytes)]
    if reverse_members:
        members = list(reversed(members))
    write_bundle(path, members)


class JcsEdgeTests(unittest.TestCase):
    def test_num_2pow53_plus1_from_pack_vector(self) -> None:
        data = json.loads(VECTORS.read_text(encoding="utf-8"))
        entry = data["num_2pow53_plus1"]
        got = canonicalize_json_text(entry["input"])
        self.assertEqual(got, entry["expected"].encode("utf-8"))

    def test_num_2pow53_plus1_python_int_goes_through_float(self) -> None:
        # Integers outside the exact-integer range must go through IEEE double.
        self.assertEqual(canonicalize({"a": 9007199254740993}), '{"a":9007199254740992}')
        self.assertEqual(canonicalize({"a": 9007199254740992}), '{"a":9007199254740992}')

    def test_utf16_key_order_from_pack_vector(self) -> None:
        data = json.loads(VECTORS.read_text(encoding="utf-8"))
        entry = data["keyorder_utf16_vs_codepoint"]
        got = canonicalize_json_text(entry["input"])
        self.assertEqual(got, entry["expected"].encode("utf-8"))
        # Non-BMP U+10000 (surrogate 0xD800) sorts before U+E000.
        obj = {"\U00010000": "non-bmp U+10000", "\ue000": "bmp U+E000"}
        canon = canonicalize(obj)
        self.assertLess(canon.index("\U00010000"), canon.index("\ue000"))


class Stage1FailClosedTests(unittest.TestCase):
    def test_wrong_file_order_is_integrity_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "wrong-order.tar.gz"
            ev = minimal_event()
            bundle_from_events(path, [ev], reverse_members=True)
            report = verify_bundle(path)
        self.assertEqual(report["bundle_integrity"], "fail")
        self.assertNotIn("verdict", report)
        self.assertNotIn("claims", report)
        self.assertEqual(report["non_claims"], REPORT_NON_CLAIMS)
        self.assertTrue(any("order" in f or "allowlist" in f for f in report["findings"]))

    def test_bad_run_root_is_integrity_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad-root.tar.gz"
            ev = minimal_event()
            fake = "sha256:" + ("00" * 32)
            bundle_from_events(path, [ev], run_root=fake)
            report = verify_bundle(path)
        self.assertEqual(report["bundle_integrity"], "fail")
        self.assertNotIn("verdict", report)
        self.assertNotIn("claims", report)
        self.assertEqual(report["non_claims"], REPORT_NON_CLAIMS)
        joined = " ".join(report["findings"])
        self.assertIn("run_root", joined)

    def test_synthetic_deny_bundle_is_valid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ok.tar.gz"
            bundle_from_events(path, [decision_event()])
            report = verify_bundle(path)
        self.assertEqual(report["bundle_integrity"], "pass")
        self.assertEqual(report["verdict"], "valid")
        self.assertEqual(report["claims"]["policy_decision_recorded"]["status"], "confirmed")
        self.assertEqual(report["claims"]["caller_visible_denial"]["status"], "incomplete")
        self.assertEqual(report["claims"]["upstream_delivery"]["status"], "incomplete")
        self.assertEqual(report["claims"]["external_side_effect"]["status"], "incomplete")
        self.assertEqual(report["non_claims"], REPORT_NON_CLAIMS)


if __name__ == "__main__":
    unittest.main()
