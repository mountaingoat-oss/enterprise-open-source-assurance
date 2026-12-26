"""GitHub App dispatch for centrally managed compatibility workflows."""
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


def _installation_token(client: httpx.Client) -> str:
    app_id = _required("EOSA_GITHUB_APP_ID")
    installation_id = _required("EOSA_GITHUB_APP_INSTALLATION_ID")
    private_key = _required("EOSA_GITHUB_APP_PRIVATE_KEY").replace("\\n", "\n")
    now = int(time.time())
    assertion = jwt.encode(
        {"iat": now - 30, "exp": now + 8 * 60, "iss": app_id},
        private_key,
        algorithm="RS256",
    )
    response = client.post(
        f"{API}/app/installations/{installation_id}/access_tokens",
        headers={
            "Authorization": f"Bearer {assertion}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        json={"permissions": {"actions": "write"}},
    )
    response.raise_for_status()
    token = response.json().get("token")
    if not token:
        raise RuntimeError("GitHub App installation token response was empty")
    return str(token)


def dispatch_compatibility_workflow(job_id: str) -> dict[str, Any]:
    """Dispatch the central workflow with only the opaque EOSA job identifier."""
    if not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-fA-F-]{36}", job_id):
        raise ValueError("Invalid compatibility job identifier")
    owner_repo = _required("EOSA_GITHUB_ACTIONS_REPOSITORY")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", owner_repo):
        raise RuntimeError("EOSA_GITHUB_ACTIONS_REPOSITORY must be owner/repository")
    workflow = os.environ.get("EOSA_GITHUB_ACTIONS_WORKFLOW", "compatibility-validation.yml")
    ref = os.environ.get("EOSA_GITHUB_ACTIONS_REF", "main")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", workflow):
        raise RuntimeError("Invalid central workflow filename")
    with httpx.Client(timeout=30) as client:
        token = _installation_token(client)
        response = client.post(
            f"{API}/repos/{owner_repo}/actions/workflows/{workflow}/dispatches",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            json={"ref": ref, "inputs": {"job_id": job_id}},
        )
        response.raise_for_status()
    return {
        "provider": "github_actions",
        "repository": owner_repo,
        "workflow": workflow,
        "ref": ref,
        "dispatch_accepted": response.status_code == 204,
    }
