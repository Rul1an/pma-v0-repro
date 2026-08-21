#!/usr/bin/env python3
"""Publish-workflow contract tests (TDD). Parse YAML as text; no PyYAML.

Exactly one SHA-pinned linux/amd64 GHCR workflow. Blob identity of
verify.py / rfc8785_jcs.py stays frozen. IMAGE_DIGEST.txt stays absent.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
WORKFLOW_PATH = WORKFLOWS_DIR / "publish-image.yml"

VERIFY_BLOB = "9278752bf094eeaf73df3a55aa1ac0ab403f7948"
RFC8785_BLOB = "a613b0b08051983cd3124d1f712b7b5f9e209c74"

ALLOWED_USES = frozenset(
    {
        "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
        "docker/login-action@dbcb813823bdd20940b903addbd779551569679f",
        "docker/setup-buildx-action@37fe631027851001ddb9b187196cc803df7f5f0e",
        "docker/build-push-action@53b7df96c91f9c12dcc8a07bcb9ccacbed38856a",
    }
)

USES_LINE_RE = re.compile(r"(?m)^[ \t]*(?:-[ \t]*)?uses:[ \t]*(.+?)[ \t]*$")
PINNED_USES_RE = re.compile(
    r"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}\Z"
)
PERM_BLOCK_RE = re.compile(
    r"(?m)^permissions:[ \t]*\n((?:[ \t]+.+\n?)*)"
)
PERM_KEY_RE = re.compile(r"(?m)^[ \t]+([A-Za-z0-9_-]+):[ \t]*(.+?)\s*$")
ON_BLOCK_RE = re.compile(
    r"(?ms)^on:[ \t]*\n(.*?)(?=^[a-zA-Z])"
)
BRANCH_ITEM_RE = re.compile(r"(?m)^[ \t]+-[ \t]+(.+?)\s*$")
TAG_RE = re.compile(
    r"ghcr\.io/rul1an/pma-v0-repro:\$\{\{\s*github\.sha\s*\}\}"
)
REQUIRED_PERMS = {
    "contents": "read",
    "packages": "write",
}
FORBIDDEN_PERM_KEYS = frozenset(
    {"pull-requests", "security-events", "id-token", "attestations"}
)


def _git_hash_object(path: Path) -> str:
    out = subprocess.check_output(
        ["git", "hash-object", str(path)],
        cwd=ROOT,
        text=True,
    )
    return out.strip()


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


class WorkflowFileTests(unittest.TestCase):
    def test_exactly_one_workflow_file_publish_image_yml(self) -> None:
        self.assertTrue(
            WORKFLOW_PATH.is_file(),
            "missing workflow: .github/workflows/publish-image.yml",
        )
        self.assertTrue(
            WORKFLOWS_DIR.is_dir(),
            "missing workflow directory: .github/workflows",
        )
        names = sorted(
            p.name
            for p in WORKFLOWS_DIR.iterdir()
            if p.is_file() and p.suffix in {".yml", ".yaml"}
        )
        self.assertEqual(
            names,
            ["publish-image.yml"],
            "exactly one workflow file allowed: .github/workflows/publish-image.yml",
        )


class _WorkflowMixin:
    def _workflow(self) -> str:
        self.assertTrue(
            WORKFLOW_PATH.is_file(),
            "missing workflow: .github/workflows/publish-image.yml",
        )
        return WORKFLOW_PATH.read_text(encoding="utf-8")

    def _uses_values(self, text: str) -> list[str]:
        return [_unquote(m.group(1)) for m in USES_LINE_RE.finditer(text)]

    def _permissions(self, text: str) -> dict[str, str]:
        match = PERM_BLOCK_RE.search(text)
        self.assertIsNotNone(match, "workflow must declare permissions:")
        perms: dict[str, str] = {}
        for line in match.group(1).splitlines():
            km = PERM_KEY_RE.match(line)
            if km is None:
                continue
            perms[km.group(1)] = _unquote(km.group(2))
        return perms


class UsesPinTests(_WorkflowMixin, unittest.TestCase):
    def test_every_uses_is_owner_repo_at_40_lowercase_hex(self) -> None:
        text = self._workflow()
        uses = self._uses_values(text)
        self.assertTrue(uses, "workflow must have uses: steps")
        for value in uses:
            self.assertRegex(
                value,
                PINNED_USES_RE,
                f"uses: must be owner/repo@ + 40 lowercase hex, no moving tags: {value!r}",
            )
            self.assertNotRegex(value, r"@(v\d+|main|master|latest)\b")

    def test_uses_are_exactly_the_allowed_sha_pins(self) -> None:
        text = self._workflow()
        uses = set(self._uses_values(text))
        self.assertEqual(
            uses,
            set(ALLOWED_USES),
            "uses: must be exactly the allowed SHA-pinned actions",
        )


class PermissionsTests(_WorkflowMixin, unittest.TestCase):
    def test_permissions_contents_read_and_packages_write(self) -> None:
        perms = self._permissions(self._workflow())
        self.assertEqual(perms.get("contents"), "read")
        self.assertEqual(perms.get("packages"), "write")

    def test_permissions_id_token_and_attestations_absent(self) -> None:
        perms = self._permissions(self._workflow())
        self.assertNotIn(
            "id-token",
            perms,
            "id-token is unused without an actions/attest-* or OIDC consumer",
        )
        self.assertNotIn(
            "attestations",
            perms,
            "attestations is unused without an actions/attest-* or OIDC consumer",
        )

    def test_no_extra_permission_keys(self) -> None:
        perms = self._permissions(self._workflow())
        self.assertEqual(
            set(perms),
            {"contents", "packages"},
            "permissions: must be exactly contents and packages",
        )
        self.assertEqual(set(perms), set(REQUIRED_PERMS))
        self.assertNotEqual(perms.get("contents"), "write")
        for key in FORBIDDEN_PERM_KEYS:
            self.assertNotIn(key, perms)


class CheckoutAndBuildTests(_WorkflowMixin, unittest.TestCase):
    def test_checkout_persist_credentials_false(self) -> None:
        text = self._workflow()
        self.assertIn(
            "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
            text,
        )
        self.assertRegex(
            text,
            r"(?m)^[ \t]+persist-credentials:[ \t]*false[ \t]*$",
            "actions/checkout step must set persist-credentials: false",
        )

    def test_build_push_context_is_repo_dot(self) -> None:
        text = self._workflow()
        self.assertRegex(
            text,
            r"(?m)^[ \t]+context:[ \t]*['\"]?\.[ '\"]*[ \t]*$",
            "build-push context must be . (repo context)",
        )
        self.assertNotRegex(text, r"(?m)^[ \t]+context:[ \t]*.+/")
        self.assertNotRegex(
            text,
            r"(?m)^[ \t]+context:[ \t]*(https?://|git://|docker-image:)",
        )

    def test_platforms_linux_amd64_only(self) -> None:
        text = self._workflow()
        self.assertRegex(
            text,
            r"(?m)^[ \t]+platforms:[ \t]*['\"]?linux/amd64['\"]?[ \t]*$",
            "platforms must be linux/amd64 only",
        )
        self.assertNotIn("linux/arm64", text)
        self.assertNotIn("linux/amd64,", text)

    def test_image_tag_is_github_sha(self) -> None:
        text = self._workflow()
        self.assertRegex(
            text,
            TAG_RE,
            "publish tag must be ghcr.io/rul1an/pma-v0-repro:${{ github.sha }}",
        )
        self.assertNotRegex(text, r":latest\b")
        self.assertNotIn("github.ref_name", text)
        self.assertNotIn("github.head_ref", text)
        self.assertNotRegex(
            text,
            r"pma-v0-repro:13da1357\b",
            "reject unpinned :13da1357 literal as the publish tag",
        )
        self.assertNotRegex(
            text,
            r"pma-v0-repro:ruley/206-pma-v0-freeze",
            "reject branch-name tags",
        )

    def test_push_provenance_sbom(self) -> None:
        text = self._workflow()
        self.assertRegex(text, r"(?m)^[ \t]+push:[ \t]*true[ \t]*$")
        self.assertTrue(
            re.search(r"(?m)^[ \t]+provenance:[ \t]*true[ \t]*$", text)
            or re.search(
                r"(?m)^[ \t]+provenance:[ \t]*['\"]?mode=max['\"]?[ \t]*$",
                text,
            ),
            "provenance must be true or mode=max",
        )
        self.assertRegex(text, r"(?m)^[ \t]+sbom:[ \t]*true[ \t]*$")


class RunnerTests(_WorkflowMixin, unittest.TestCase):
    def test_runs_on_ubuntu_24_04(self) -> None:
        text = self._workflow()
        self.assertRegex(
            text,
            r"(?m)^[ \t]+runs-on:[ \t]*ubuntu-24\.04[ \t]*$",
            "runs-on must be ubuntu-24.04 (immutable pin, not ubuntu-latest)",
        )
        self.assertNotIn("ubuntu-latest", text)


class TriggerTests(_WorkflowMixin, unittest.TestCase):
    def test_trigger_push_to_freeze_branch_only(self) -> None:
        text = self._workflow()
        on_match = ON_BLOCK_RE.search(text)
        self.assertIsNotNone(on_match, "workflow must declare on:")
        on_block = on_match.group(1)
        self.assertRegex(on_block, r"(?m)^[ \t]*push:")
        self.assertIn("ruley/206-pma-v0-freeze", on_block)
        branches = [
            _unquote(m.group(1)) for m in BRANCH_ITEM_RE.finditer(on_block)
        ]
        self.assertEqual(
            branches,
            ["ruley/206-pma-v0-freeze"],
            "trigger must be push to ruley/206-pma-v0-freeze only",
        )
        self.assertNotIn("main", branches)
        self.assertNotIn("**", branches)
        self.assertNotIn("**", on_block)
        self.assertNotRegex(on_block, r"(?m)^[ \t]+-[ \t]+['\"]?main['\"]?[ \t]*$")


class BlobIdentityTests(unittest.TestCase):
    """Freeze blobs must stay true after adding the publish workflow."""

    def test_verify_py_blob(self) -> None:
        got = _git_hash_object(ROOT / "verify.py")
        self.assertEqual(
            got,
            VERIFY_BLOB,
            "verify.py blob must remain freeze identity "
            f"{VERIFY_BLOB}",
        )

    def test_rfc8785_jcs_py_blob(self) -> None:
        got = _git_hash_object(ROOT / "rfc8785_jcs.py")
        self.assertEqual(
            got,
            RFC8785_BLOB,
            "rfc8785_jcs.py blob must remain freeze identity "
            f"{RFC8785_BLOB}",
        )


if __name__ == "__main__":
    unittest.main()
