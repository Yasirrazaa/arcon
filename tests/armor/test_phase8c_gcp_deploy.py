"""Phase 8c (TDD RED): GCP deploy script defaults to authenticated ingress.

Audit finding B-17: deploy/gcp/deploy.sh hard-coded ``--allow-unauthenticated``
so the happy path published a quota-burning LLM proxy to anyone with the URL.
RED contracts pin the new default and the explicit opt-out:

1. default run: ``--no-allow-unauthenticated`` is passed and the public flag
   never is, and the output explains how to call an authenticated-only
   service;
2. ``ALLOW_UNAUTHENTICATED=1``: the legacy public flag is passed;
3. exactly one ingress flag is ever passed (contradictory flags on one
   ``gcloud run deploy`` would be a deploy-time error at best);
4. the default verify step uses an identity token instead of anonymous curl.

The tests run the script with fake ``gcloud``/``uv``/``curl`` stubs on PATH,
so no GCP access or network is needed and a mutated flag list is observed
exactly as Cloud Run would see it.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY = REPO_ROOT / "deploy" / "gcp" / "deploy.sh"


@pytest.fixture(autouse=True)
def stub_external_tools(tmp_path, monkeypatch):
    """Stand-ins for every non-asserted external binary the script calls:
    uv (registry seeding) and curl (verify step). gcloud comes from the
    recording fake_gcloud fixture."""
    for name in ("uv", "curl"):
        stub = tmp_path / name
        stub.write_text("#!/usr/bin/env bash\nexit 0\n")
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")


@pytest.fixture()
def fake_gcloud(tmp_path, monkeypatch):
    """A gcloud stub that records argv and emits plausible output."""
    calls_file = tmp_path / "gcloud-calls.txt"
    stub = tmp_path / "gcloud"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >> {calls_file}\n'
        'if [[ " $* " == *" print-identity-token "* ]]; then echo "fake-token"; exit 0; fi\n'
        'if [[ " $* " == *" services describe "* ]]; then echo "https://svc.example.run.app"; exit 0; fi\n'
        "exit 0\n"
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    return calls_file


def _run_deploy(fake_gcloud, monkeypatch, tmp_path, extra_env=None):
    monkeypatch.chdir(tmp_path)
    env = dict(os.environ)
    env.update({"PROJECT_ID": "proj", "GEMINI_API_KEY": "k", "REGION": "us-central1"})
    env.update(extra_env or {})
    proc = subprocess.run(
        ["bash", str(DEPLOY)], capture_output=True, text=True, env=env, timeout=120
    )
    calls = fake_gcloud.read_text() if fake_gcloud.exists() else ""
    return proc, calls


def test_script_exists():
    assert DEPLOY.exists()


def test_default_deploys_authenticated_only(fake_gcloud, monkeypatch, tmp_path):
    proc, calls = _run_deploy(fake_gcloud, monkeypatch, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "--no-allow-unauthenticated" in calls
    assert "--allow-unauthenticated" not in calls.replace(
        "--no-allow-unauthenticated", ""
    )


def test_opt_out_restores_public_demo(fake_gcloud, monkeypatch, tmp_path):
    proc, calls = _run_deploy(
        fake_gcloud, monkeypatch, tmp_path, extra_env={"ALLOW_UNAUTHENTICATED": "1"}
    )
    assert proc.returncode == 0, proc.stderr
    assert "--allow-unauthenticated" in calls
    assert "--no-allow-unauthenticated" not in calls


def test_exactly_one_ingress_flag_per_deploy(fake_gcloud, monkeypatch, tmp_path):
    proc, calls = _run_deploy(fake_gcloud, monkeypatch, tmp_path)
    assert proc.returncode == 0, proc.stderr
    deploy_lines = [
        line
        for line in calls.splitlines()
        if "run deploy" in line or "deploy archon-armor" in line
    ]
    assert deploy_lines, calls
    for line in deploy_lines:
        count = line.count("--allow-unauthenticated") + line.count(
            "--no-allow-unauthenticated"
        )
        assert count == 1, line


def test_default_verify_uses_identity_token(fake_gcloud, monkeypatch, tmp_path):
    proc, calls = _run_deploy(fake_gcloud, monkeypatch, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "print-identity-token" in calls

