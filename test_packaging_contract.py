#!/usr/bin/env python3
"""Packaging-contract tests for OCI image + consent (TDD).

Packaging contract: Dockerfile + README.md (consent + interface).
IMAGE_DIGEST.txt must stay absent (cyclic if in-tree). Blob identity of
verify.py / rfc8785_jcs.py is locked and must stay true at GREEN.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent

VERIFY_BLOB = "9278752bf094eeaf73df3a55aa1ac0ab403f7948"
RFC8785_BLOB = "a613b0b08051983cd3124d1f712b7b5f9e209c74"
FREEZE_COMMIT = "fc6cb25d5d1e18396d78815723e241425447ab7d"
FREEZE_TREE = "1c66ef3b8ca35cfbff53938b791c56a39eef77a0"
REPORT_SCHEMA = "assay.privileged_mcp_action.verify.report.v0"
INPUT_BUNDLE = "/input/bundle.tar.gz"
VERIFY_INVOKE = "python3 /app/verify.py /input/bundle.tar.gz"

# name@sha256:<64 hex> — digest pin, never a floating tag alone.
_DIGEST_REF_RE = re.compile(
    r"\A(?P<name>[a-z0-9]+(?:[._\-/][a-z0-9]+)*)@sha256:(?P<digest>[0-9a-f]{64})\Z"
)
_FROM_DIGEST_RE = re.compile(
    r"^FROM\s+python:(?:\S+@)?sha256:([0-9a-f]{64})\s*$",
    re.MULTILINE,
)


def parse_image_digest_ref(ref: str) -> str:
    """Parse ``name@sha256:[0-9a-f]{64}`` and reject tag-only refs.

    Returns the 64-hex digest. Raises ValueError for tag-only or
    otherwise unpinned references (e.g. ``python:3.13.8-slim``).
    """
    match = _DIGEST_REF_RE.fullmatch(ref.strip())
    if match is None:
        raise ValueError(
            f"ref is not a digest pin name@sha256:<64-hex> (tag-only rejected): {ref!r}"
        )
    return match.group("digest")


def _git_hash_object(path: Path) -> str:
    out = subprocess.check_output(
        ["git", "hash-object", str(path)],
        cwd=ROOT,
        text=True,
    )
    return out.strip()


class ParseImageDigestRefTests(unittest.TestCase):
    """Helper coverage: digest form accepted, tag-only rejected."""

    def test_accepts_name_at_sha256_64_hex(self) -> None:
        digest = "0" * 64
        self.assertEqual(
            parse_image_digest_ref(f"python@sha256:{digest}"),
            digest,
        )

    def test_rejects_tag_only(self) -> None:
        with self.assertRaises(ValueError):
            parse_image_digest_ref("python:3.13.8-slim")

    def test_rejects_tag_without_digest(self) -> None:
        with self.assertRaises(ValueError):
            parse_image_digest_ref("python:3.13.8-slim")
        with self.assertRaises(ValueError):
            parse_image_digest_ref("python:latest")


class PackagingFilesExistTests(unittest.TestCase):
    def test_dockerfile_exists(self) -> None:
        path = ROOT / "Dockerfile"
        self.assertTrue(path.is_file(), "Dockerfile is missing from the worktree")

    def test_readme_exists(self) -> None:
        path = ROOT / "README.md"
        self.assertTrue(
            path.is_file(),
            "README.md (consent + interface) is missing from the worktree",
        )

    def test_image_digest_txt_absent(self) -> None:
        path = ROOT / "IMAGE_DIGEST.txt"
        self.assertFalse(
            path.exists(),
            "IMAGE_DIGEST.txt must not exist: an in-tree digest would be cyclic "
            "(the digest depends on the image, which would include the file). "
            "Image digest belongs in Assay implementations.json AFTER build.",
        )


class ReadmeConsentAndInterfaceTests(unittest.TestCase):
    def _readme(self) -> str:
        path = ROOT / "README.md"
        self.assertTrue(
            path.is_file(),
            "README.md is missing; cannot check consent/interface text",
        )
        return path.read_text(encoding="utf-8")

    def test_readme_opt_in_public_listing_and_bounded_execution(self) -> None:
        text = self._readme()
        lowered = text.lower()
        self.assertIn(
            "opt-in",
            lowered,
            "README must explicitly opt in to public listing AND bounded execution",
        )
        self.assertIn(
            "public listing",
            lowered,
            "README must explicitly opt in to public listing AND bounded execution",
        )
        self.assertIn(
            "bounded execution",
            lowered,
            "README must explicitly opt in to public listing AND bounded execution",
        )

    def test_readme_reproduction_mode_disclosure(self) -> None:
        text = self._readme()
        self.assertIn(
            "reproduction_mode",
            text,
            "README must disclose reproduction_mode / other_disclosed",
        )
        self.assertIn(
            "other_disclosed",
            text,
            "README must disclose reproduction_mode / other_disclosed",
        )
        self.assertIn(
            "blind_from_spec",
            text,
            "README must disclose verifier core was blind_from_spec",
        )
        self.assertIn(
            FREEZE_COMMIT,
            text,
            f"README must freeze verifier core at {FREEZE_COMMIT}",
        )
        self.assertIn(
            FREEZE_TREE,
            text,
            f"README must name freeze tree {FREEZE_TREE}",
        )
        lowered = text.lower()
        self.assertIn(
            "oci packaging added later",
            lowered,
            "README must say OCI packaging was added later with no semantic verifier change",
        )
        self.assertIn(
            "no semantic verifier change",
            lowered,
            "README must say OCI packaging was added later with no semantic verifier change",
        )

    def test_readme_interface_input_and_stdout_schema(self) -> None:
        text = self._readme()
        self.assertIn(
            INPUT_BUNDLE,
            text,
            "README must say the image reads /input/bundle.tar.gz",
        )
        self.assertIn(
            REPORT_SCHEMA,
            text,
            "README must say stdout is one JSON object of schema "
            "assay.privileged_mcp_action.verify.report.v0",
        )
        lowered = text.lower()
        self.assertIn("stdout", lowered, "README must document stdout report")
        self.assertIn(
            "json object",
            lowered,
            "README must say the image writes exactly one JSON object",
        )


class DockerfileContractTests(unittest.TestCase):
    def _dockerfile(self) -> str:
        path = ROOT / "Dockerfile"
        self.assertTrue(path.is_file(), "Dockerfile is missing; cannot check pin/USER/COPY")
        return path.read_text(encoding="utf-8")

    def test_from_pinned_python_digest(self) -> None:
        text = self._dockerfile()
        match = _FROM_DIGEST_RE.search(text)
        self.assertIsNotNone(
            match,
            "Dockerfile FROM must be pinned as python:...@sha256:<64 hex> "
            "(digest, not a floating tag alone)",
        )

    def test_no_volume(self) -> None:
        text = self._dockerfile()
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            self.assertFalse(
                stripped.upper().startswith("VOLUME"),
                f"Dockerfile must not declare VOLUME: {stripped!r}",
            )

    def test_user_non_root_65532(self) -> None:
        text = self._dockerfile()
        self.assertRegex(
            text,
            r"(?m)^USER\s+65532\b",
            "Dockerfile must set USER 65532 (or equivalent non-root)",
        )

    def test_default_command_invokes_verify(self) -> None:
        text = self._dockerfile()
        has_verify = "verify.py" in text and INPUT_BUNDLE in text
        self.assertTrue(
            has_verify,
            "Dockerfile default command/entrypoint must invoke "
            f"{VERIFY_INVOKE} (verify.py + {INPUT_BUNDLE})",
        )
        cmd_or_entry = re.search(
            r"(?m)^(CMD|ENTRYPOINT)\b",
            text,
        )
        self.assertIsNotNone(
            cmd_or_entry,
            "Dockerfile must have CMD or ENTRYPOINT invoking verify.py",
        )

    def test_copy_only_verifier_sources(self) -> None:
        text = self._dockerfile()
        copy_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().upper().startswith("COPY ")
        ]
        self.assertTrue(copy_lines, "Dockerfile must COPY verify.py and rfc8785_jcs.py")
        joined = "\n".join(copy_lines)
        self.assertIn("verify.py", joined, "Dockerfile must COPY verify.py")
        self.assertIn("rfc8785_jcs.py", joined, "Dockerfile must COPY rfc8785_jcs.py")
        for line in copy_lines:
            self.assertNotIn(
                "reports/",
                line,
                f"Dockerfile must not COPY reports/: {line!r}",
            )
            self.assertNotRegex(
                line,
                r"\breports\b",
                f"Dockerfile must not COPY reports/: {line!r}",
            )


class BlobIdentityTests(unittest.TestCase):
    """These TWO should PASS at RED — freeze blobs already exist."""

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
