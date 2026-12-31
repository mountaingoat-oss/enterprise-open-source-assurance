"""GitHub App operations for release branches in application repositories."""
from __future__ import annotations

import os
import re
import time
from typing import Any

import httpx
import jwt

API = "https://api.github.com"


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is not configured")
    return value


def _token(client: httpx.Client) -> str:
    app_id = _required("EOSA_GITHUB_APP_ID")
    installation_id = _required("EOSA_GITHUB_APP_INSTALLATION_ID")
    private_key = _required("EOSA_GITHUB_APP_PRIVATE_KEY").replace("\\n", "\n")
    now = int(time.time())
    assertion = jwt.encode({"iat": now - 30, "exp": now + 8 * 60, "iss": app_id},
                           private_key, algorithm="RS256")
    response = client.post(
        f"{API}/app/installations/{installation_id}/access_tokens",
        headers={"Authorization": f"Bearer {assertion}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"},
        json={"permissions": {"contents": "write"}},
    )
    response.raise_for_status()
    token = response.json().get("token")
    if not token:
        raise RuntimeError("GitHub App installation token response was empty")
    return str(token)


def create_release_branch(repository: str, branch: str, base_commit: str) -> dict[str, Any]:
    """Validate the base commit and create the requested branch at that exact SHA."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Repository must be owner/name")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or branch.startswith("/") or branch.endswith("/"):
        raise ValueError("Invalid Git branch name")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", base_commit):
        raise ValueError("Base commit must be a full 40-character SHA")

    with httpx.Client(timeout=30) as client:
        token = _token(client)
        headers = {"Authorization": f"Bearer {token}",
                   "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        commit = client.get(f"{API}/repos/{repository}/commits/{base_commit}", headers=headers)
        commit.raise_for_status()
        actual_sha = commit.json()["sha"]
        response = client.post(
            f"{API}/repos/{repository}/git/refs", headers=headers,
            json={"ref": f"refs/heads/{branch}", "sha": actual_sha},
        )
        if response.status_code == 422:
            existing = client.get(f"{API}/repos/{repository}/git/ref/heads/{branch}", headers=headers)
            if existing.status_code == 200:
                existing_sha = existing.json().get("object", {}).get("sha")
                if existing_sha == actual_sha:
                    return {"branch": branch, "sha": actual_sha,
                            "url": f"https://github.com/{repository}/tree/{branch}", "created": False}
                raise ValueError("Branch already exists at a different commit")
        response.raise_for_status()
    return {"branch": branch, "sha": actual_sha,
            "url": f"https://github.com/{repository}/tree/{branch}", "created": True}

def integrate_validated_patch(repository: str, branch: str, validated_source_commit: str,
                              patch: str, patch_sha256: str, candidate_version: str,
                              assignment_id: str) -> dict[str, Any]:
    """Apply a validated patch to the current release head, without losing prior fixes.

    The validation source must be an ancestor of the current release head. The patch
    is then checked and applied to that current head. A non-forced push protects
    against concurrent branch movement after the fetch.
    """
    import base64
    import hashlib
    import subprocess
    import tempfile
    from pathlib import Path

    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Repository must be owner/name")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or branch.startswith("/") or branch.endswith("/"):
        raise ValueError("Invalid Git branch name")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", validated_source_commit):
        raise ValueError("Validated source commit must be a full commit SHA")
    if not patch or len(patch.encode("utf-8")) > 4 * 1024 * 1024:
        raise ValueError("Validated patch is empty or exceeds the 4 MiB limit")
    actual_digest = hashlib.sha256(patch.encode("utf-8")).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", patch_sha256) or actual_digest != patch_sha256:
        raise ValueError("Validated patch digest does not match its stored content")

    with httpx.Client(timeout=30) as client:
        token = _token(client)
    auth = base64.b64encode(("x-access-token:" + token).encode()).decode()
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    git_config = ["-c", "http.extraheader=AUTHORIZATION: basic " + auth]

    def run(args: list[str], cwd: Path | None = None) -> str:
        result = subprocess.run(["git", *git_config, *args], cwd=cwd, env=git_env,
                                text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=180, check=False)
        if result.returncode:
            raise RuntimeError("Git integration command failed: " + result.stdout[-3000:])
        return result.stdout.strip()

    with tempfile.TemporaryDirectory(prefix="eosa-release-integration-") as temporary:
        root = Path(temporary) / "repo"
        run(["clone", "--no-checkout", "https://github.com/" + repository + ".git", str(root)])
        run(["fetch", "origin", "refs/heads/" + branch], root)
        current = run(["rev-parse", "FETCH_HEAD"], root)
        # A patch validated against an earlier ancestor can be integrated on top
        # of newer release commits. A source commit that is not in the release
        # branch history is rejected; applying it could import an unrelated tree.
        ancestry = subprocess.run(
            ["git", *git_config, "merge-base", "--is-ancestor",
             validated_source_commit, current],
            cwd=root, env=git_env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=180, check=False,
        )
        if ancestry.returncode != 0:
            raise RuntimeError(
                "Validated source commit " + validated_source_commit
                + " is not an ancestor of current release branch HEAD " + current
                + ". Revalidate against this release branch before integrating."
            )
        run(["checkout", "--detach", current], root)
        patch_file = Path(temporary) / "validated-remediation.patch"
        patch_file.write_text(patch, encoding="utf-8")
        run(["apply", "--check", "--whitespace=error", str(patch_file)], root)
        run(["apply", "--whitespace=error", str(patch_file)], root)
        changed = run(["diff", "--name-only"], root).splitlines()
        if not changed:
            raise RuntimeError("Validated patch did not change the release checkout")
        run(["add", "--"] + changed, root)
        staged = run(["diff", "--cached", "--name-only"], root).splitlines()
        if staged != changed:
            raise RuntimeError("Staged integration paths differ from the validated patch paths")
        run(["-c", "user.name=EOSA Release Integration", "-c",
             "user.email=eosa-release-integration@users.noreply.github.com",
             "commit", "-m", "EOSA: remediate dependency to " + candidate_version,
             "-m", "EOSA assignment: " + assignment_id,
             "-m", "Validated source commit: " + validated_source_commit,
             "-m", "Release branch base: " + current], root)
        commit_sha = run(["rev-parse", "HEAD"], root)
        # Non-forced push: concurrent branch movement is rejected by GitHub.
        run(["push", "origin", "HEAD:refs/heads/" + branch], root)
    with httpx.Client(timeout=30) as client:
        token = _token(client)
        response = client.get(
            f"{API}/repos/{repository}/git/ref/heads/{branch}",
            headers={"Authorization": f"Bearer {token}",
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"})
        response.raise_for_status()
        verified_head = str(response.json().get("object", {}).get("sha") or "")
    if verified_head.lower() != commit_sha.lower():
        raise RuntimeError("GitHub branch verification mismatch after push: expected "
                           + commit_sha + ", actual " + verified_head)
    return {"status": "integrated", "repository": repository, "branch": branch,
            "previous_head_sha": current, "validated_source_commit": validated_source_commit,
            "integrated_commit_sha": commit_sha,
            "verified_branch_head_sha": verified_head,
            "changed_paths": changed, "patch_sha256": actual_digest,
            "url": "https://github.com/" + repository + "/commit/" + commit_sha}

