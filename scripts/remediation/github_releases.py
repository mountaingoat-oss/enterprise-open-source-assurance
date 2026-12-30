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
