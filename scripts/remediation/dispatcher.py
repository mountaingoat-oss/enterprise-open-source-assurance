"""Kubernetes dispatcher for EOSA compatibility and dependency-path jobs.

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
API_IMAGE = os.environ.get("EOSA_API_IMAGE", "ghcr.io/mountaingoat-oss/enterprise-open-source-assurance:latest")
NAMESPACE = os.environ.get("EOSA_WORKER_NAMESPACE", "eosa-workers")
API_NAMESPACE = os.environ.get("EOSA_API_NAMESPACE", "eosa-api")
POLL_SECONDS = int(os.environ.get("EOSA_DISPATCH_POLL_SECONDS", "5"))
ALLOWED_REPOSITORIES = os.environ.get("EOSA_ALLOWED_SOURCE_REPOSITORIES", "")


def _reconcile_failed_jobs(batch, headers):
    jobs = batch.list_namespaced_job(namespace=NAMESPACE,
        label_selector="app=eosa-compatibility-worker,eosa-reconciled!=true")
    for item in jobs.items:
        failed = getattr(item.status, "failed", 0) or 0
        active = getattr(item.status, "active", 0) or 0
        job_id = (item.metadata.labels or {}).get("eosa-job-id")
        if failed and not active and job_id:
            try:
                response = httpx.post(API_URL + "/api/internal/compatibility/jobs/" + job_id + "/dispatcher-failure",
                                      headers=headers, timeout=15)
                response.raise_for_status()
                # Retain the terminal Job and its Pod logs for diagnosis, but
                # label it reconciled so subsequent polls do not report it again.
                batch.patch_namespaced_job(
                    name=item.metadata.name, namespace=NAMESPACE,
                    body={"metadata": {"labels": {"eosa-reconciled": "true"}}})
            except Exception as exc:
                print(f"failed-job reconciliation error for {job_id}: {exc}", flush=True)


def _reconcile_dependency_path_jobs(batch, headers):
    jobs = batch.list_namespaced_job(
        namespace=API_NAMESPACE,
        label_selector="app=eosa-dependency-path-backfill,eosa-reconciled!=true")
    for item in jobs.items:
        labels = item.metadata.labels or {}
        assessment_id = labels.get("eosa-assessment-id")
        if not assessment_id:
            continue
        succeeded = getattr(item.status, "succeeded", 0) or 0
        failed = getattr(item.status, "failed", 0) or 0
        if succeeded or (failed and not (getattr(item.status, "active", 0) or 0)):
            if failed:
                try:
                    httpx.post(API_URL + "/api/internal/dependency-path/" + assessment_id + "/dispatch-failure",
                               headers=headers, timeout=15).raise_for_status()
                except Exception as exc:
                    print(f"dependency-path failure reconciliation error for {assessment_id}: {exc}", flush=True)
                    continue
            try:
                batch.patch_namespaced_job(
                    name=item.metadata.name, namespace=API_NAMESPACE,
                    body={"metadata": {"labels": {"eosa-reconciled": "true"}}})
            except Exception as exc:
                print(f"dependency-path Job label reconciliation error for {assessment_id}: {exc}", flush=True)


def main() -> None:
    config.load_incluster_config()
    batch = client.BatchV1Api()
    headers = {"Authorization": "Bearer " + DISPATCHER_TOKEN}
    while True:
        try:
            _reconcile_dependency_path_jobs(batch, headers)
            # Dispatch one dependency-path rebuild into the API namespace. The
            # Job uses the same image and canonical CLI as manual backfills.
            dep = httpx.post(API_URL + "/api/internal/dependency-path/claim",
                             headers=headers, timeout=20)
            dep.raise_for_status()
            dep_job = dep.json().get("job")
            if dep_job:
                assessment_id = str(dep_job["assessment_id"])
                if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", assessment_id):
                    raise ValueError("Invalid dependency-path assessment ID")
                attempt = int(dep_job.get("attempt") or 1)
                if attempt < 1 or attempt > 3:
                    raise ValueError("Invalid dependency-path dispatch attempt")
                name = "eosa-deppath-" + re.sub(r"[^a-z0-9-]", "-", assessment_id.lower())[:36] + "-a" + str(attempt)
                container = client.V1Container(
                    name="backfill", image=API_IMAGE, image_pull_policy="Always",
                    command=["python", "-m", "scripts.remediation.dependency_path_backfill",
                             "--assessment-id", assessment_id],
                    env=[
                        client.V1EnvVar(name="AUTH_DISABLED", value="true"),
                        client.V1EnvVar(name="DB_HOST", value="eosa-postgres.eosa-postgres.svc.cluster.local"),
                        client.V1EnvVar(name="DB_PORT", value="5432"),
                        client.V1EnvVar(name="DB_NAME", value_from=client.V1EnvVarSource(
                            secret_key_ref=client.V1SecretKeySelector(name="eosa-postgres-secret", key="POSTGRES_DB"))),
                        client.V1EnvVar(name="DB_USER", value_from=client.V1EnvVarSource(
                            secret_key_ref=client.V1SecretKeySelector(name="eosa-postgres-secret", key="POSTGRES_USER"))),
                        client.V1EnvVar(name="DB_PASSWORD", value_from=client.V1EnvVarSource(
                            secret_key_ref=client.V1SecretKeySelector(name="eosa-postgres-secret", key="POSTGRES_PASSWORD"))),
                    ],
                    resources=client.V1ResourceRequirements(requests={"cpu":"250m","memory":"512Mi"},
                                                            limits={"cpu":"1","memory":"3Gi"}),
                    security_context=client.V1SecurityContext(allow_privilege_escalation=False,
                        run_as_non_root=True, run_as_user=10001,
                        capabilities=client.V1Capabilities(drop=["ALL"])))
                job_spec = client.V1Job(
                    metadata=client.V1ObjectMeta(name=name, namespace=API_NAMESPACE,
                        labels={"app":"eosa-dependency-path-backfill","eosa-assessment-id":assessment_id}),
                    spec=client.V1JobSpec(backoff_limit=0, active_deadline_seconds=21600,
                        ttl_seconds_after_finished=86400,
                        template=client.V1PodTemplateSpec(
                            metadata=client.V1ObjectMeta(labels={"app":"eosa-dependency-path-backfill"}),
                            spec=client.V1PodSpec(restart_policy="Never",
                                automount_service_account_token=False, containers=[container]))))
                try:
                    batch.create_namespaced_job(namespace=API_NAMESPACE, body=job_spec)
                except client.ApiException as exc:
                    if exc.status != 409:
                        try:
                            httpx.post(API_URL + "/api/internal/dependency-path/" + assessment_id + "/dispatch-failure",
                                       headers=headers, timeout=15).raise_for_status()
                        except Exception as release_error:
                            print(f"dependency-path dispatch release failed for {assessment_id}: {release_error}", flush=True)
                        raise
            _reconcile_failed_jobs(batch, headers)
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
                image_pull_policy="Always",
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
                    run_as_non_root=True, run_as_user=10001, seccomp_profile=client.V1SeccompProfile(type="RuntimeDefault")))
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
                # A duplicate name means the prior create succeeded. For other
                # errors, release only when Kubernetes confirms the Job is absent.
                if exc.status != 409:
                    try:
                        batch.read_namespaced_job(name=name, namespace=NAMESPACE)
                    except client.ApiException as read_error:
                        if read_error.status == 404:
                            httpx.post(API_URL + "/api/internal/compatibility/jobs/" + job_id + "/release",
                                       headers=headers, timeout=15).raise_for_status()
                    raise
        except Exception as exc:
            print(f"dispatcher loop error: {exc}", flush=True)
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
