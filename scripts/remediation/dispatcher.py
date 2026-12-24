"""Kubernetes dispatcher for EOSA compatibility jobs.

This process runs as a separate Deployment and can only create/read/delete Jobs
in the eosa-workers namespace. It never executes application build commands.
"""
from __future__ import annotations

import json
import os
import re
import time
from kubernetes import client, config
import httpx


API_URL = os.environ["EOSA_API_URL"].rstrip("/")
DISPATCHER_TOKEN = os.environ["EOSA_DISPATCHER_TOKEN"]
WORKER_IMAGE = os.environ["EOSA_WORKER_IMAGE"]
NAMESPACE = os.environ.get("EOSA_WORKER_NAMESPACE", "eosa-workers")
POLL_SECONDS = int(os.environ.get("EOSA_DISPATCH_POLL_SECONDS", "5"))
ALLOWED_REPOSITORIES = os.environ.get("EOSA_ALLOWED_SOURCE_REPOSITORIES", "")


def main() -> None:
    config.load_incluster_config()
    batch = client.BatchV1Api()
    core = client.CoreV1Api()
    headers = {"Authorization": "Bearer " + DISPATCHER_TOKEN}
    while True:
        try:
            response = httpx.post(API_URL + "/api/internal/compatibility/claim",
                                  headers=headers, timeout=20)
            response.raise_for_status()
            job = response.json().get("job")
            if not job:
                time.sleep(POLL_SECONDS)
                continue
            job_id = job["job_id"]
            if not re.fullmatch(r"[0-9a-f-]{36}", job_id):
                raise ValueError("Invalid job ID returned by EOSA API")
            name = "eosa-compat-" + job_id.replace("-", "")[:20]
            document = json.dumps(job, separators=(",", ":"))
            container = client.V1Container(
                name="validator", image=WORKER_IMAGE,
                image_pull_policy="IfNotPresent",
                command=["python", "-m", "scripts.remediation.worker"],
                env=[
                    client.V1EnvVar(name="EOSA_API_URL", value=API_URL),
                    client.V1EnvVar(name="EOSA_JOB_TOKEN", value=job["worker_token"]),
                    client.V1EnvVar(name="EOSA_JOB_DOCUMENT", value=document),
                    client.V1EnvVar(name="EOSA_ALLOWED_SOURCE_REPOSITORIES", value=ALLOWED_REPOSITORIES),
                ],
                resources=client.V1ResourceRequirements(
                    requests={"cpu": "500m", "memory": "1Gi"},
                    limits={"cpu": "2", "memory": "4Gi"}),
                security_context=client.V1SecurityContext(
                    allow_privilege_escalation=False, run_as_non_root=True,
                    run_as_user=10001, read_only_root_filesystem=False,
                    capabilities=client.V1Capabilities(drop=["ALL"])))
            pod_spec = client.V1PodSpec(
                restart_policy="Never", automount_service_account_token=False,
                containers=[container],
                security_context=client.V1PodSecurityContext(
                    run_as_non_root=True, run_as_user=10001, seccomp_profile={"type": "RuntimeDefault"}))
            job_spec = client.V1Job(
                metadata=client.V1ObjectMeta(name=name, namespace=NAMESPACE,
                    labels={"app": "eosa-compatibility-worker", "eosa-job-id": job_id}),
                spec=client.V1JobSpec(
                    ttl_seconds_after_finished=3600, backoff_limit=0,
                    active_deadline_seconds=7200,
                    template=client.V1PodTemplateSpec(
                        metadata=client.V1ObjectMeta(labels={"app": "eosa-compatibility-worker"}),
                        spec=pod_spec)))
            try:
                batch.create_namespaced_job(namespace=NAMESPACE, body=job_spec)
            except client.ApiException as exc:
                # A duplicate name indicates an earlier dispatcher attempt. Do
                # not create a second execution for the same durable job.
                if exc.status != 409:
                    raise
        except Exception as exc:
            print(f"dispatcher loop error: {exc}", flush=True)
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
