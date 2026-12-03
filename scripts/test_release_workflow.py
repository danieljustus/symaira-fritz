#!/usr/bin/env python3
"""Deterministic policy checks for the release workflow."""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
WORKFLOW_TEXT = WORKFLOW.read_text(encoding="utf-8")


class ReleaseWorkflowPolicyTests(unittest.TestCase):
    def test_repository_and_workflows_are_rust_only(self) -> None:
        tracked_go = subprocess.run(
            ["git", "ls-files", "*.go"], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout.strip()
        self.assertEqual(tracked_go, "")
        self.assertFalse((ROOT / "go.mod").exists())
        self.assertFalse((ROOT / "go.sum").exists())
        self.assertNotIn("actions/" + "setup-go", WORKFLOW_TEXT)
        self.assertIsNone(re.search(r"\bgo (?:build|test|install|vet|run)\b", WORKFLOW_TEXT))

    def test_supported_release_and_ci_targets(self) -> None:
        from release_manifest import TARGETS
        targets = re.findall(r"- os: (\w+)\n\s+arch: (\w+)", WORKFLOW_TEXT)
        self.assertEqual(targets, list(TARGETS))
        self.assertEqual(targets, [("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64")])
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("os: [macos-15]", ci_text)
        self.assertNotRegex(ci_text, r"os:.*windows")
        self.assertNotIn("x86_64-apple-darwin", WORKFLOW_TEXT)
        self.assertNotIn("darwin_amd64.tar.gz", WORKFLOW_TEXT)

    def test_linux_arm64_uses_a_cross_compiler_and_ring_environment(self) -> None:
        self.assertIn("gcc-aarch64-linux-gnu", WORKFLOW_TEXT)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc", WORKFLOW_TEXT)
        self.assertIn("CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc", WORKFLOW_TEXT)
        self.assertIn("if: matrix.os == 'linux' && matrix.arch == 'arm64'", WORKFLOW_TEXT)

    def test_cross_targets_are_packaged_without_execution(self) -> None:
        self.assertEqual(WORKFLOW_TEXT.count("runtime_validation: false"), 1)
        self.assertEqual(WORKFLOW_TEXT.count("runtime_validation: true"), 2)
        self.assertIn('--runtime-validation "$RUNTIME_VALIDATION"', WORKFLOW_TEXT)
        self.assertNotIn("validation_args=()", WORKFLOW_TEXT)

    def test_artifact_actions_are_immutable_and_never_empty(self) -> None:
        for action in ("upload-artifact", "download-artifact"):
            refs = re.findall(
                rf"^\s*uses:\s+actions/{action}@(\S+)", WORKFLOW_TEXT, re.MULTILINE
            )
            self.assertTrue(refs, f"missing actions/{action}")
            for ref in refs:
                self.assertRegex(ref, r"\A[0-9a-f]{40}\Z")
        self.assertIn("if-no-files-found: error", WORKFLOW_TEXT)
        self.assertNotIn("windows", WORKFLOW_TEXT)
        self.assertNotIn(".exe", WORKFLOW_TEXT)
        self.assertNotIn("if-no-files-found: ignore", WORKFLOW_TEXT)

    def test_release_identity_is_semver_and_sha_bound(self) -> None:
        patterns = re.findall(r"semver_re='([^']+)'", WORKFLOW_TEXT)
        self.assertEqual(len(patterns), 2)
        for pattern in patterns:
            for version in ("0.0.0", "1.2.3-rc.1", "1.2.3+build.7"):
                self.assertRegex(version, pattern)
            for version in ("01.2.3", "1.2", "1.2.3-", "1.2.3+"):
                self.assertIsNone(re.fullmatch(pattern, version))
        self.assertIn("git rev-parse \"${GITHUB_REF}^{commit}\"", WORKFLOW_TEXT)
        self.assertIn('test "$ref_sha" = "$GITHUB_SHA"', WORKFLOW_TEXT)
        self.assertNotIn("workflow_dispatch:", WORKFLOW_TEXT)
        self.assertEqual(WORKFLOW_TEXT.count('[[ "$REF" != refs/tags/v* ]]'), 2)
        self.assertEqual(WORKFLOW_TEXT.count("create_args+=(--verify-tag)"), 1)
        self.assertNotIn('create_args+=(--target "$GITHUB_SHA")', WORKFLOW_TEXT)
        self.assertIn('gh release upload "$TAG" "${assets[@]}" --clobber', WORKFLOW_TEXT)
        self.assertIn('git ls-remote origin "refs/tags/$TAG^{}"', WORKFLOW_TEXT)
        self.assertIn("isPrerelease", WORKFLOW_TEXT)

    def test_release_channel_matches_semver_prerelease_state(self) -> None:
        self.assertEqual(
            WORKFLOW_TEXT.count(
                'if [[ "$version" == *-* ]]; then channel=prerelease; else channel=stable; fi'
            ),
            2,
        )
        self.assertEqual(
            WORKFLOW_TEXT.count(
                '[[ "$version" == *-* && "$channel" != prerelease ]]'
            ),
            2,
        )

    def test_syft_install_is_archive_and_checksum_verified(self) -> None:
        self.assertIn("syft_archive=\"syft_${syft_version}_linux_amd64.tar.gz\"", WORKFLOW_TEXT)
        self.assertIn("syft_${syft_version}_checksums.txt", WORKFLOW_TEXT)
        self.assertIn("sha256sum -c", WORKFLOW_TEXT)
        self.assertNotIn("raw.githubusercontent.com/anchore/syft/v1.51.1/install.sh |", WORKFLOW_TEXT)

    def test_release_readback_covers_assets_hashes_and_sboms(self) -> None:
        self.assertEqual(WORKFLOW_TEXT.count("GH_TOKEN: ${{ github.token }}"), 3)
        self.assertIn("gh release view \"$TAG\" --json assets,isPrerelease,tagName", WORKFLOW_TEXT)
        self.assertIn("gh release download \"$TAG\"", WORKFLOW_TEXT)
        self.assertIn("release-manifest.json", WORKFLOW_TEXT)
        self.assertIn(".sbom.cdx.json", WORKFLOW_TEXT)
        self.assertIn("sha256sum -c checksums.txt", WORKFLOW_TEXT)
        self.assertIn('for local_asset in dist/*', WORKFLOW_TEXT)
        self.assertIn('cmp -- "$local_asset" "$public_asset"', WORKFLOW_TEXT)

    def test_homebrew_readback_and_smoke_are_explicit(self) -> None:
        renderer = (ROOT / "scripts" / "render_homebrew_formula.py").read_text()
        verify_text = (ROOT / ".github" / "workflows" / "homebrew-verify.yml").read_text(encoding="utf-8")
        self.assertIn("name: Publish stable Homebrew formula", WORKFLOW_TEXT)
        self.assertIn("needs: publish", WORKFLOW_TEXT)
        self.assertIn("runs-on: macos-15", WORKFLOW_TEXT)
        self.assertIn("needs.publish.outputs.channel == 'stable'", WORKFLOW_TEXT)
        self.assertIn('gh release download "$TAG"', WORKFLOW_TEXT)
        self.assertIn("verify_homebrew_formula.py", WORKFLOW_TEXT)
        self.assertIn("brew style", WORKFLOW_TEXT)
        self.assertIn("brew install danieljustus/tap/symfritz", verify_text)
        self.assertIn('cmp -- "$expected_formula" "$remote_formula"', verify_text)
        self.assertIn("verify_homebrew_formula.py", verify_text)
        self.assertIn("gh auth setup-git", WORKFLOW_TEXT)
        self.assertIn("git clone https://github.com/danieljustus/homebrew-tap.git", WORKFLOW_TEXT)
        self.assertIn('gh pr create --repo danieljustus/homebrew-tap --base main --head "$branch"', WORKFLOW_TEXT)
        self.assertIn('gh pr merge "$pr_url" --repo danieljustus/homebrew-tap --squash --auto', WORKFLOW_TEXT)
        self.assertIn("deadline=$((SECONDS + 1800))", WORKFLOW_TEXT)
        self.assertNotIn("did not merge in time", WORKFLOW_TEXT)
        self.assertNotIn("push origin HEAD:main", WORKFLOW_TEXT)
        self.assertNotIn("x-access-" + "token:", WORKFLOW_TEXT)
        self.assertIn('symfritz version', verify_text)
        self.assertNotIn('symfritz-go', WORKFLOW_TEXT)
        self.assertNotIn('version "{version}"', renderer)
        self.assertIn("# typed: strict", renderer)
        self.assertNotIn("# typed: false", renderer)

    def test_queued_tap_check_does_not_fail_and_verification_is_rerunnable(self) -> None:
        verify_text = (ROOT / ".github" / "workflows" / "homebrew-verify.yml").read_text(encoding="utf-8")
        # Only a closed pull request or a failed check fails the release run.
        self.assertIn("was closed without merging", WORKFLOW_TEXT)
        self.assertIn("Homebrew tap pull request check failed", WORKFLOW_TEXT)
        self.assertIn('echo "merged=false" >> "$GITHUB_OUTPUT"', WORKFLOW_TEXT)
        self.assertIn('echo "merged=true" >> "$GITHUB_OUTPUT"', WORKFLOW_TEXT)
        self.assertIn("needs.homebrew.outputs.merged == 'true'", WORKFLOW_TEXT)
        self.assertIn("uses: ./.github/workflows/homebrew-verify.yml", WORKFLOW_TEXT)
        self.assertIn("tag: ${{ needs.publish.outputs.tag }}", WORKFLOW_TEXT)
        # The verifier is both callable from the release and manually re-runnable.
        self.assertIn("workflow_call:", verify_text)
        self.assertIn("workflow_dispatch:", verify_text)
        self.assertIn("TAG: ${{ inputs.tag }}", verify_text)
        self.assertNotIn("${{ inputs.tag }}\"", verify_text)
        self.assertIn("runs-on: macos-15", verify_text)
        self.assertIn("permissions:\n  contents: read", verify_text)

    def test_macos_signing_remains_fail_closed(self) -> None:
        self.assertIn("Refusing an unsigned or unnotarized release.", WORKFLOW_TEXT)
        self.assertIn("Notarization failed", (ROOT / "scripts" / "sign-and-notarize.sh").read_text())
        self.assertIn("codesign --verify --strict", (ROOT / "scripts" / "sign-and-notarize.sh").read_text())


    def test_ci_cargo_cache_key_is_scoped_and_refreshable(self) -> None:
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(ci_text.count("${{ runner.arch }}"), 6)
        self.assertEqual(ci_text.count("cargo-rust-1.100.1-"), 6)
        self.assertEqual(ci_text.count("${{ hashFiles('**/Cargo.toml', '**/build.rs', '**/*.rs') }}"), 2)
        self.assertIn("build-and-test-cargo-rust-1.100.1-", ci_text)
        self.assertIn("cross-platform-cargo-rust-1.100.1-", ci_text)
        self.assertIn("${{ hashFiles('**/Cargo.lock') }}-\n            ${{ runner.os }}-${{ runner.arch }}-build-and-test", ci_text)
        self.assertIn("${{ hashFiles('**/Cargo.lock') }}-\n            ${{ runner.os }}-${{ runner.arch }}-cross-platform", ci_text)
        self.assertNotIn("${{ runner.os }}-cargo-", ci_text)

    def test_cli_contract_steps_use_native_commands(self) -> None:
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn('go-version: "1.26.6"', ci_text)
        self.assertEqual(ci_text.count("python3 scripts/run-cli-differential.py --root . --rust ./target/debug/symfritz"), 2)
        self.assertNotIn("Windows", ci_text)
        self.assertNotIn("pwsh", ci_text)
        self.assertNotIn(".exe", ci_text)
        self.assertNotIn("make cli-contract", ci_text)

    def test_cli_contracts_export_explicit_trusted_oracle_tools(self) -> None:
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        runner_text = (ROOT / "scripts" / "run-cli-differential.py").read_text(
            encoding="utf-8"
        )
        self.assertEqual(ci_text.count("Export trusted oracle tool paths (Unix)"), 2)
        self.assertEqual(ci_text.count("SYMAIRA_TRUSTED_GIT="), 2)
        self.assertEqual(ci_text.count("SYMAIRA_TRUSTED_GO="), 2)
        self.assertEqual(ci_text.count("command -v git"), 2)
        self.assertEqual(ci_text.count("command -v go"), 2)
        self.assertIn(">> \"$GITHUB_ENV\"", ci_text)
        self.assertIn("TRUSTED_GIT_ENV", runner_text)
        self.assertIn("TRUSTED_GO_ENV", runner_text)
        self.assertNotIn('shutil.which("git")', runner_text)
        self.assertNotIn('shutil.which("go")', runner_text)


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "scripts"))
    unittest.main()
