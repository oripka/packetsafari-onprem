from __future__ import annotations

import hashlib
import json
import tarfile
from types import SimpleNamespace

import pytest

from packetsafari_onprem import operations


def test_backup_preflight_reports_incomplete_bytes_and_inline_cost(tmp_path, monkeypatch, capsys):
    layout = operations.runtime_layout(str(tmp_path), "/storage/onprem")
    layout.backup_dir.mkdir()
    cancelled = layout.backup_dir / "cancelled"
    cancelled.mkdir()
    (cancelled / "storage.tar").write_bytes(b"partial")
    (cancelled / "snapshot.json").write_text('{}')
    monkeypatch.setattr(operations, "_compose_base_command", lambda _layout: ["docker", "compose"])
    monkeypatch.setattr(operations, "_postgres_env", lambda _layout: {"POSTGRES_USER": "test", "POSTGRES_DB": "test"})
    monkeypatch.setattr(operations.shutil, "disk_usage", lambda _path: SimpleNamespace(free=1024 ** 3))
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=f"{2 * 1024 ** 3}\t/storage\n" if "du" in command else "1024\n")

    monkeypatch.setattr(operations.subprocess, "run", run)
    operations.report_backup_storage_preflight(layout, backup_mode="inline")
    output = capsys.readouterr().err
    assert "1 incomplete/unverified snapshots" in output
    assert "/storage (2.00 GiB)" in output
    assert "exceed available backup disk space" in output
    assert all(call[1]["timeout"] <= 20 for call in calls)
    assert "--exclude=/storage/onprem" in calls[0][0]
    assert (cancelled / "storage.tar").read_bytes() == b"partial"
    calls.clear()
    operations.report_backup_storage_preflight(layout, backup_mode="skip")
    assert calls == []


def test_backup_preflight_reports_unknown_estimate_without_claiming_zero(tmp_path, monkeypatch, capsys):
    layout = operations.runtime_layout(str(tmp_path), "/storage/onprem")
    monkeypatch.setattr(operations, "_compose_base_command", lambda _layout: ["docker", "compose"])
    monkeypatch.setattr(operations, "_postgres_env", lambda _layout: {})
    def unavailable(*_args, **_kwargs):
        raise operations.subprocess.TimeoutExpired("du", 20)
    monkeypatch.setattr(operations.subprocess, "run", unavailable)
    operations.report_backup_storage_preflight(layout, backup_mode="inline")
    assert "size estimate unavailable" in capsys.readouterr().err


def test_managed_saas_update_defaults_to_skip_with_no_switches():
    args = SimpleNamespace(command="update", backup_mode=None, allow_unbacked_upgrade=False)

    assert operations.resolve_backup_mode(args, profile="saas") == "skip"


def test_onprem_and_manual_saas_upgrade_keep_protective_defaults():
    assert operations.resolve_backup_mode(
        SimpleNamespace(command="update", backup_mode=None), profile="onprem"
    ) == "inline"
    assert operations.resolve_backup_mode(
        SimpleNamespace(command="upgrade", backup_mode=None), profile="saas"
    ) == "require-recent"


def test_interactive_unbacked_update_requires_plain_yes(monkeypatch, capsys):
    args = SimpleNamespace(human_output=True, allow_unbacked_upgrade=False)
    monkeypatch.setattr("builtins.input", lambda _prompt: "yes")

    operations.acknowledge_unbacked_upgrade(args, backup_mode="skip")

    assert args.allow_unbacked_upgrade is True
    assert "No local PostgreSQL or /storage backup" in capsys.readouterr().err


def test_noninteractive_unbacked_update_retains_explicit_acknowledgement():
    args = SimpleNamespace(human_output=False, allow_unbacked_upgrade=False)

    with pytest.raises(RuntimeError, match="non-interactive update"):
        operations.acknowledge_unbacked_upgrade(args, backup_mode="skip")


def test_saas_update_defaults_to_private_s3_channel(tmp_path):
    layout = SimpleNamespace(
        deployment_state_path=tmp_path / "deployment-state.json",
        release_manifest_path=tmp_path / "release-manifest.json",
        secrets_dir=tmp_path / "secrets",
    )
    layout.secrets_dir.mkdir()
    (layout.secrets_dir / "saas-operator-token").write_text("token\n", encoding="utf-8")

    source = operations._update_manifest_source(SimpleNamespace(profile=None, channel="stable", platform="linux-arm64"), layout)

    assert source == (
        "s3://packetsafari-release-channels-166826692770/"
        "channels/saas/stable/linux-arm64/release-manifest.json"
    )


def test_onprem_update_keeps_public_https_channel(tmp_path):
    layout = SimpleNamespace(
        deployment_state_path=tmp_path / "deployment-state.json",
        release_manifest_path=tmp_path / "release-manifest.json",
        secrets_dir=tmp_path / "secrets",
    )
    layout.secrets_dir.mkdir()

    source = operations._update_manifest_source(SimpleNamespace(profile="onprem", channel="stable", platform="linux-arm64"), layout)

    assert source == "https://releases.packetsafari.com/channels/onprem/stable/linux-arm64/release-manifest.json"


def test_installed_profile_wins_and_capability_metadata_does_not_select_saas(tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)
    layout.deployment_state_path.write_text(
        json.dumps({"deployment": {"mode": "normal", "profile": "onprem"}}),
        encoding="utf-8",
    )
    layout.release_manifest_path.write_text(
        json.dumps({"deploymentProfiles": {"onprem": {}, "saas": {}}}),
        encoding="utf-8",
    )

    assert operations._active_deployment_profile(layout) == "onprem"


def test_airgapped_connectivity_policy_requires_local_ai_or_ai_disabled():
    rejected = operations.connectivity_policy_check(
        {
            "PACKETSAFARI_CONNECTIVITY_POLICY": "airgapped",
            "PACKETSAFARI_AI_PROVIDER_TYPE": "openai",
            "PACKETSAFARI_AI_PROVIDER_AUTH_MODE": "chatgpt_login",
        },
        profile="onprem",
    )
    accepted = operations.connectivity_policy_check(
        {
            "PACKETSAFARI_CONNECTIVITY_POLICY": "airgapped",
            "PACKETSAFARI_AI_PROVIDER_TYPE": "ollama",
            "PACKETSAFARI_AI_PROVIDER_AUTH_MODE": "none",
        },
        profile="onprem",
    )

    assert rejected["ok"] is False
    assert {item["key"] for item in rejected["violations"]} == {
        "PACKETSAFARI_AI_PROVIDER_TYPE",
        "PACKETSAFARI_AI_PROVIDER_AUTH_MODE",
    }
    assert accepted == {"ok": True, "policy": "airgapped", "violations": []}


def test_install_parser_and_runtime_env_activate_airgap_before_start(tmp_path):
    from packetsafari_onprem import cli

    args = cli.build_parser().parse_args(
        ["install", "--bundle", "/media/release.tar.zst", "--connectivity-policy", "airgapped"]
    )
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)

    operations.write_runtime_env(
        layout,
        {},
        onboarding_mode=True,
        connectivity_policy=args.connectivity_policy,
    )

    runtime_env = operations.parse_env_file(layout.runtime_env_path)
    assert args.connectivity_policy == "airgapped"
    assert runtime_env["PACKETSAFARI_CONNECTIVITY_POLICY"] == "airgapped"


def test_fresh_runtime_env_generates_organization_secret(tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)

    operations.write_runtime_env(layout, {}, onboarding_mode=True)

    value = operations.parse_env_file(layout.runtime_env_path)[
        "PACKETSAFARI_ORGANIZATION_SECRET_KEY"
    ]
    assert len(value) >= 64


@pytest.mark.parametrize("profile", ["onprem", "saas"])
def test_upgrade_generates_organization_secret_once_and_preserves_it(tmp_path, profile):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)
    layout.runtime_env_path.write_text(
        "PACKETSAFARI_PUBLIC_BASE_URL=https://example.test\n"
        "PACKETSAFARI_AUTH_MFA_SECRET_KEY=existing-mfa-secret\n"
    )

    first_generated = operations.ensure_generated_upgrade_env(layout, {}, profile=profile)
    first_value = operations.parse_env_file(layout.runtime_env_path)[
        "PACKETSAFARI_ORGANIZATION_SECRET_KEY"
    ]
    second_generated = operations.ensure_generated_upgrade_env(layout, {}, profile=profile)
    second_value = operations.parse_env_file(layout.runtime_env_path)[
        "PACKETSAFARI_ORGANIZATION_SECRET_KEY"
    ]

    assert first_generated == ["PACKETSAFARI_ORGANIZATION_SECRET_KEY"]
    assert len(first_value) >= 64
    assert second_generated == []
    assert second_value == first_value


def test_ensure_journald_retention_config_writes_bounded_policy(tmp_path, monkeypatch):
    config_path = tmp_path / "journald.conf.d" / "packetsafari.conf"
    calls: list[list[str]] = []

    monkeypatch.setattr(operations, "JOURNALD_RETENTION_CONFIG_PATH", config_path)
    monkeypatch.setattr(operations.shutil, "which", lambda name: "/bin/systemctl" if name == "systemctl" else None)
    monkeypatch.setattr(operations.subprocess, "run", lambda command, check=False, **_: calls.append(list(command)))

    result = operations.ensure_journald_retention_config()

    assert result == {"path": str(config_path), "changed": True, "restarted": True}
    content = config_path.read_text(encoding="utf-8")
    assert "SystemMaxUse=2G" in content
    assert "MaxRetentionSec=7day" in content
    assert calls == [["systemctl", "restart", "systemd-journald"]]

    calls.clear()
    result = operations.ensure_journald_retention_config()

    assert result == {"path": str(config_path), "changed": False, "restarted": False}
    assert calls == []


def test_docker_compose_stop_preserves_service_grace_periods(monkeypatch, tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)
    layout.compose_file.write_text("services:\n  packet-gateway:\n", encoding="utf-8")
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(command, **kwargs):
        calls.append((list(command), dict(kwargs)))

    monkeypatch.setattr(operations.subprocess, "run", fake_run)

    operations.docker_compose_stop(layout, services=["packet-gateway"], timeout=120)

    assert len(calls) == 1
    command, kwargs = calls[0]
    assert command[-2:] == ["stop", "packet-gateway"]
    assert "-t" not in command
    assert kwargs == {"check": True, "timeout": 120, "cwd": None}


def test_docker_compose_stop_kills_services_after_host_watchdog(monkeypatch, tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)
    layout.compose_file.write_text("services:\n  packet-gateway:\n", encoding="utf-8")
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(command, **kwargs):
        calls.append((list(command), dict(kwargs)))
        if command[-2:] == ["stop", "packet-gateway"]:
            raise operations.subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(operations.subprocess, "run", fake_run)

    operations.docker_compose_stop(layout, services=["packet-gateway"], timeout=120)

    assert [command[-2:] for command, _ in calls] == [
        ["stop", "packet-gateway"],
        ["kill", "packet-gateway"],
    ]
    assert calls[1][1] == {"check": True, "cwd": None}


def test_materialize_source_copies_s3_with_aws_cli(monkeypatch, tmp_path):
    calls: list[list[str]] = []

    monkeypatch.setattr(operations.shutil, "which", lambda name: "/usr/bin/aws" if name == "aws" else None)

    def fake_run(cmd, check):
        calls.append(list(cmd))
        destination = cmd[4]
        with open(destination, "w", encoding="utf-8") as handle:
            handle.write('{"version":"test"}')

    monkeypatch.setattr(operations.subprocess, "run", fake_run)

    result = operations.materialize_source(
        "s3://bucket/channels/saas/stable/linux-arm64/release-manifest.json",
        tmp_path,
        "update manifest",
        default_name="release-manifest.json",
    )

    assert result.read_text(encoding="utf-8") == '{"version":"test"}'
    assert calls == [[
        "/usr/bin/aws",
        "s3",
        "cp",
        "s3://bucket/channels/saas/stable/linux-arm64/release-manifest.json",
        str(tmp_path / "release-manifest.json.download"),
        "--only-show-errors",
        "--region",
        "eu-central-1",
    ]]


def test_update_check_payload_reports_app_and_ops_layers(tmp_path):
    manifest_path = tmp_path / "release-manifest.json"
    manifest_path.write_text(
        """
{
  "version": "10.0.1",
  "channel": "stable",
  "tooling": {
    "version": "99.0.0",
    "minOpsVersion": "99.0.0",
    "archiveUrl": "s3://bucket/tooling/packetsafari-onprem-99.0.0.tar.gz",
    "sha256": "abc"
  }
}
""".strip()
        + "\n",
        encoding="utf-8",
    )
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))

    payload = operations._update_check_payload(
        SimpleNamespace(profile="saas", channel="stable", platform="linux-arm64", backup_mode=None),
        layout,
        manifest_path,
    )

    assert payload["app"]["available"] is True
    assert payload["app"]["targetVersion"] == "10.0.1"
    assert payload["ops"]["available"] is True
    assert payload["ops"]["targetVersion"] == "99.0.0"
    assert payload["tooling"] == payload["ops"]


def test_maybe_self_update_tooling_installs_archive_without_reexec(monkeypatch, tmp_path):
    source_root = tmp_path / "source" / "packetsafari-onprem"
    package_dir = source_root / "packetsafari_onprem"
    package_dir.mkdir(parents=True)
    (package_dir / "cli.py").write_text("print('new cli')\n", encoding="utf-8")
    (package_dir / "__init__.py").write_text("__version__ = '99.0.0'\n", encoding="utf-8")
    (source_root / "VERSION").write_text("99.0.0\n", encoding="utf-8")
    (source_root / "pyproject.toml").write_text('[project]\nversion = "99.0.0"\n', encoding="utf-8")

    archive = tmp_path / "packetsafari-onprem-99.0.0.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(source_root, arcname=source_root.name)

    manifest = {
        "tooling": {
            "version": "99.0.0",
            "minOpsVersion": "99.0.0",
            "archiveUrl": str(archive),
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        }
    }
    layout = operations.runtime_layout(str(tmp_path / "runtime"), str(tmp_path / "runtime"))
    monkeypatch.setenv("PACKETSAFARI_OPS_SELF_UPDATE_NO_REEXEC", "true")
    monkeypatch.setattr(operations, "install_global_wrapper", lambda layout: None)

    result = operations.maybe_self_update_tooling(
        SimpleNamespace(download_header=[], download_basic="", download_bearer_token="", allow_insecure_download=False),
        layout,
        manifest,
    )

    assert result["updated"] is True
    assert (layout.tooling_root / "packetsafari_onprem" / "cli.py").read_text(encoding="utf-8") == "print('new cli')\n"
    assert layout.wrapper_path.exists()


def test_self_update_rejects_reexec_loop_before_download(monkeypatch, tmp_path):
    layout = operations.runtime_layout(str(tmp_path / "runtime"), str(tmp_path / "runtime"))
    monkeypatch.setenv("PACKETSAFARI_OPS_SELF_UPDATE_REEXEC", "1")
    monkeypatch.setattr(operations, "materialize_source", lambda *a, **kw: pytest.fail("must not download"))
    with pytest.raises(RuntimeError, match=r"running=.*installed=.*target=99.0.0"):
        operations.maybe_self_update_tooling(SimpleNamespace(), layout,
                                              {"tooling": {"version": "99.0.0", "minOpsVersion": "99.0.0"}})


def test_self_update_rejects_inconsistent_signed_archive(monkeypatch, tmp_path):
    source = tmp_path / "source" / "packetsafari-onprem"
    package = source / "packetsafari_onprem"
    package.mkdir(parents=True)
    (package / "cli.py").write_text("pass\n")
    (package / "__init__.py").write_text("__version__ = '98.0.0'\n")
    (source / "VERSION").write_text("99.0.0\n")
    (source / "pyproject.toml").write_text('[project]\nversion = "99.0.0"\n')
    archive = tmp_path / "tooling.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(source, arcname=source.name)
    layout = operations.runtime_layout(str(tmp_path / "runtime"), str(tmp_path / "runtime"))
    with pytest.raises(RuntimeError, match="Ops archive version mismatch"):
        operations._install_tooling_archive(layout, archive, "99.0.0")
    assert not layout.tooling_root.exists()


def test_activation_report_names_interruption_jobs_and_exact_command(monkeypatch, tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    policy = layout.state_dir / 'rolling' / 'ingress-policy.json'
    policy.parent.mkdir(parents=True)
    policy.write_text(json.dumps({'mode': 'cloudfront-https', 'trustedCidrs': ['192.0.2.10/32'],
                                  'viewerHttpsOnly': True}))
    monkeypatch.setattr(operations.subprocess, 'run', lambda command, **kw:
                        SimpleNamespace(returncode=0, stdout=json.dumps({'worker': [{}]})))
    manifest = {'version': '10.0.0-test', 'runtimeContract': {'workerDrainVersion': 1},
                'images': {'deployment-proxy': 'repo/proxy@sha256:' + 'a' * 64}}
    report = operations._activation_report(layout, manifest, {}, 'skip')
    assert report['jobsNow'] == {'active': 1, 'reserved': 1}
    assert report['prerequisites']['trustedCidrs'] == ['192.0.2.10/32']
    assert '--activate-deployment-proxy --ingress-policy' in report['nextCommand']
    assert '--allow-unbacked-upgrade' in report['nextCommand']


def test_services_with_changed_images_only_returns_changed_service_images():
    active = {
        "images": {
            "frontend": "repo/frontend:1",
            "backend": "repo/backend:1",
            "egress-firewall": "repo/firewall:1",
            "egress-ironproxy": "repo/ironproxy:1",
            "egress-dns": "repo/dns:1",
        }
    }
    target = {
        "images": {
            "frontend": "repo/frontend:1",
            "backend": "repo/backend:2",
            "egress-firewall": "repo/firewall:1",
            "egress-ironproxy": "repo/ironproxy:1",
            "egress-dns": "repo/dns:1",
        }
    }

    # The stream gateway inherits backend and the packet gateway inherits worker
    # (which inherits backend here) unless the manifest pins them independently.
    assert operations._services_with_changed_images(active, target) == ["backend", "worker", "agent-stream-gateway", "packet-gateway"]


def test_services_with_changed_images_keeps_unchanged_gateway_and_firewall_out():
    active = {
        "images": {
            "frontend": "repo/frontend:1",
            "backend": "repo/backend:1",
            "worker": "repo/worker:1",
            "egress-firewall": "repo/firewall:1",
            "egress-ironproxy": "repo/ironproxy:1",
            "egress-dns": "repo/dns:1",
        }
    }
    target = {
        "images": {
            "frontend": "repo/frontend:2",
            "backend": "repo/backend:1",
            "worker": "repo/worker:1",
            "egress-firewall": "repo/firewall:1",
            "egress-ironproxy": "repo/ironproxy:2",
            "egress-dns": "repo/dns:1",
        }
    }

    assert operations._services_with_changed_images(active, target) == ["frontend", "egress-ironproxy"]


def test_image_retention_blocks_prune_until_history_has_keep_set(monkeypatch, tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    layout.state_dir.mkdir(parents=True)
    layout.compose_dir.mkdir(parents=True)
    layout.env_dir.mkdir(parents=True)
    layout.release_manifest_path.write_text(
        json.dumps({"version": "10.0.0-beta.3", "images": {"backend": "repo/backend:3"}}),
        encoding="utf-8",
    )
    layout.deployment_state_path.write_text(
        json.dumps(
            {
                "imageRetention": {
                    "history": [
                        {"version": "10.0.0-beta.3", "images": {"backend": {"id": "sha256:current"}}},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(operations.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(operations, "_docker_container_image_ids", lambda: {"sha256:current"})
    monkeypatch.setattr(operations, "_docker_image_id", lambda ref: "sha256:current" if ref == "repo/backend:3" else "")
    monkeypatch.setattr(
        operations,
        "_managed_docker_images",
        lambda _layout: [
            {"id": "sha256:old", "sizeBytes": 1_500_000_000, "size": "1.5GB", "createdSince": "2 weeks ago"},
        ],
    )
    monkeypatch.setattr(
        operations,
        "_docker_layer_reclaim_estimate",
        lambda candidate_ids, retained_ids: {"status": "exact", "method": "test", "bytes": 1_500_000_000, "size": "1.5 GB"},
    )
    monkeypatch.setattr(operations, "_docker_all_image_ids", lambda: {"sha256:current", "sha256:old"})

    health = operations.docker_image_retention_health(layout, keep_deployments=2)

    assert health["candidateCount"] == 1
    assert health["safeToPrune"] is False
    assert health["recordedDeployments"] == 1


def test_image_retention_prunes_only_unprotected_managed_images(monkeypatch, tmp_path):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    layout.state_dir.mkdir(parents=True)
    layout.compose_dir.mkdir(parents=True)
    layout.env_dir.mkdir(parents=True)
    layout.release_manifest_path.write_text(
        json.dumps({"version": "10.0.0-beta.3", "images": {"backend": "repo/backend:3"}}),
        encoding="utf-8",
    )
    layout.deployment_state_path.write_text(
        json.dumps(
            {
                "imageRetention": {
                    "history": [
                        {"version": "10.0.0-beta.1", "images": {"backend": {"id": "sha256:old-protected"}}},
                        {"version": "10.0.0-beta.2", "images": {"backend": {"id": "sha256:previous"}}},
                        {"version": "10.0.0-beta.3", "images": {"backend": {"id": "sha256:current"}}},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    removed: list[list[str]] = []

    monkeypatch.setattr(operations.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(operations, "_docker_container_image_ids", lambda: {"sha256:current"})
    monkeypatch.setattr(operations, "_docker_image_id", lambda ref: "sha256:current" if ref == "repo/backend:3" else "")
    monkeypatch.setattr(
        operations,
        "_managed_docker_images",
        lambda _layout: [
            {"id": "sha256:previous", "sizeBytes": 500_000_000, "size": "500MB"},
            {"id": "sha256:old-unused", "sizeBytes": 700_000_000, "size": "700MB"},
        ],
    )
    monkeypatch.setattr(
        operations,
        "_docker_layer_reclaim_estimate",
        lambda candidate_ids, retained_ids: {"status": "exact", "method": "test", "bytes": 700_000_000, "size": "700.0 MB"},
    )
    monkeypatch.setattr(
        operations,
        "_docker_all_image_ids",
        lambda: {"sha256:current", "sha256:previous", "sha256:old-unused"},
    )

    def fake_run(command, *, check=False):
        removed.append(list(command))
        return SimpleNamespace(returncode=0, stdout="removed\n", stderr="")

    monkeypatch.setattr(operations, "_run_text", fake_run)

    result = operations.prune_old_docker_images(layout, keep_deployments=2)

    assert result["status"] == "ok"
    assert result["removedIds"] == ["sha256:old-unused"]
    assert removed == [["docker", "image", "rm", "sha256:old-unused"]]


@pytest.mark.parametrize("backup_mode,interrupt_phase", [
    ("skip", ""), ("inline", ""), ("inline", "backup"),
    ("inline", "migrate"), ("skip", "migrate"), ("inline", "pull"),
])
@pytest.mark.parametrize("profile", ["saas", "onprem"])
def test_upgrade_pulls_target_images_before_stopping_changed_services(monkeypatch, tmp_path, backup_mode, interrupt_phase, profile):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)
    layout.release_manifest_path.write_text(
        '{"version":"10.0.0-beta.1","images":{"backend":"repo/backend:1","worker":"repo/worker:1"}}\n',
        encoding="utf-8",
    )
    layout.compose_file.write_text("services:\n  backend:\n  worker:\n", encoding="utf-8")
    layout.runtime_env_path.write_text("PACKETSAFARI_PUBLIC_BASE_URL=https://next.packetsafari.com\n", encoding="utf-8")
    layout.deployment_state_path.write_text('{"deployment":{"installedVersion":"10.0.0-beta.1"}}\n', encoding="utf-8")
    target_manifest = tmp_path / "target-manifest.json"
    target_manifest.write_text(
        json.dumps({"version": "10.0.0-beta.2", "runtimeContract": {"protocolVersion": 1} if profile == "onprem" else None, "images": {
            "backend": f"repo/backend:{1 if backup_mode == 'inline' else 2}",
            "worker": f"repo/worker:{1 if backup_mode == 'inline' else 2}",
        }}),
        encoding="utf-8",
    )
    monkeypatch.setattr(operations, "verify_license_allows_release", lambda *a: None)
    monkeypatch.setattr(operations, "supports_upgrade_host_actions", lambda *a, **kw: True)
    calls: list[str] = []
    restores = []

    def phase(name):
        calls.append(name)
        if name == interrupt_phase:
            raise KeyboardInterrupt("cancelled by operator")

    monkeypatch.setattr(operations, "report_backup_storage_preflight", lambda *a, **kw: None)
    monkeypatch.setattr(operations, "restore_snapshot", lambda *a, **kw: restores.append(kw))
    monkeypatch.setattr(operations, "complete_full_backup", lambda *a: phase("backup"))

    monkeypatch.setattr(operations, "sync_bundle", lambda layout: None)
    monkeypatch.setattr(operations, "prepare_connected_manifest", lambda layout, manifest_arg, args=None, destination=None: target_manifest)
    monkeypatch.setattr(operations, "maybe_self_update_tooling", lambda args, layout, manifest: None)
    monkeypatch.setattr(operations, "validate_tooling_requirement", lambda manifest: None)
    monkeypatch.setattr(operations, "validate_upgrade_path", lambda layout, manifest: None)
    monkeypatch.setattr(operations, "verify_saas_operator_authorization", lambda layout, args, manifest: None)
    monkeypatch.setattr(operations, "validate_required_env", lambda layout, manifest, profile: None)
    monkeypatch.setattr(operations, "assert_upgrade_preflight_doctor", lambda args: calls.append("preflight_doctor"))
    monkeypatch.setattr(operations, "validate_rendered_security_consumer", lambda layout: calls.append("validate_security_consumer"))
    monkeypatch.setattr(operations, "ensure_ecr_credential_helper_ready", lambda layout: calls.append("ensure_ecr"))
    monkeypatch.setattr(operations, "render_logging_config", lambda layout: calls.append("render_logging"))
    monkeypatch.setattr(operations, "docker_compose_pull", lambda layout: phase("pull"))
    monkeypatch.setattr(operations, "docker_compose_stop", lambda layout, services=None, timeout=120: calls.append(f"stop:{','.join(services or [])}"))
    monkeypatch.setattr(operations, "run_target_migrations", lambda layout: phase("migrate"))
    monkeypatch.setattr(operations, "docker_compose_up", lambda layout, services=None, pull_policy=None: calls.append("up"))
    monkeypatch.setattr(operations, "wait_for_health", lambda timeout_seconds=180: calls.append("health"))
    monkeypatch.setattr(
        operations,
        "wait_for_agent_stream_gateway",
        lambda layout, timeout_seconds=180: calls.append("agent_stream_gateway"),
    )
    monkeypatch.setattr(
        operations,
        "wait_for_doctor_ok",
        lambda args, timeout_seconds: calls.append(f"doctor:{timeout_seconds}"),
    )

    def fake_render_compose(layout, manifest_path, source_root=None, profile="onprem"):
        calls.append("render")
        layout.compose_file.write_text("services:\n  backend:\n  worker:\n", encoding="utf-8")

    monkeypatch.setattr(operations, "render_compose", fake_render_compose)

    def fake_promote(layout, manifest, snapshot_dir, *, source, profile, backup_mode):
        calls.append("promote")
        return {"message": "ok"}

    monkeypatch.setattr(operations, "_promote_release", fake_promote)

    args = SimpleNamespace(
            runtime_root=str(tmp_path),
            container_runtime_root=str(tmp_path),
            profile=profile,
            backup_mode=backup_mode,
            allow_unbacked_upgrade=True,
            bundle=None,
            manifest=str(target_manifest),
            skip_image_pull=False,
            skip_health_check=False,
            health_timeout=1,
            simulate_failure_phase="",
            max_backup_age_minutes=180,
        )
    if interrupt_phase:
        with pytest.raises(RuntimeError, match="Upgrade failed during"):
            operations.upgrade_release(args)
        assert "promote" not in calls
        assert restores == [{
            "restore_data": interrupt_phase == "migrate" and backup_mode == "inline",
            "restart_services": not (interrupt_phase == "migrate" and backup_mode == "skip"),
        }]
        return
    result = operations.upgrade_release(args)

    assert result["message"] == "ok"
    stop = next(call for call in calls if call.startswith("stop:"))
    assert calls.index("pull") < calls.index(stop)
    assert calls.index("preflight_doctor") < calls.index("render")
    assert calls.index("render") < calls.index("pull")
    assert calls.index("render") < calls.index("validate_security_consumer")
    assert calls.index("validate_security_consumer") < calls.index(stop)
    assert calls.index(stop) < calls.index("migrate")
    if backup_mode == "inline":
        assert set(stop.removeprefix("stop:").split(",")) == set(operations.BACKUP_QUIESCED_SERVICES)
        assert calls.index(stop) < calls.index("backup") < calls.index("migrate")
    else:
        assert stop == "stop:backend,worker,agent-stream-gateway,packet-gateway"
    assert calls.index("health") < calls.index("doctor:1")
    assert calls.index("health") < calls.index("agent_stream_gateway")
    assert calls.index("agent_stream_gateway") < calls.index("doctor:1")
    assert calls.index("doctor:1") < calls.index("promote")


@pytest.mark.parametrize("shell", ["/bin/bash -lc", "/bin/bash -c", "/bin/sh -c"])
def test_security_queue_consumer_probe_requires_real_celery_process(monkeypatch, tmp_path, shell):
    layout = operations.runtime_layout(str(tmp_path), str(tmp_path))
    operations.ensure_runtime_dirs(layout)
    layout.compose_file.write_text("services:\n  worker:\n", encoding="utf-8")
    responses = iter([
        SimpleNamespace(returncode=0, stdout="worker-container-id\n", stderr=""),
        SimpleNamespace(
            returncode=0,
            stdout=(
                "PID ARGS\n"
                f"10 {shell} celery --queues=security\n"
                "11 /venv/bin/python3 /venv/bin/celery -A packetsafari.celery_app worker --queues=index\n"
            ),
            stderr="",
        ),
    ])
    monkeypatch.setattr(operations.subprocess, "run", lambda *args, **kwargs: next(responses))

    result = operations._security_queue_consumer_probe(layout)

    assert result["ok"] is False
    assert result["consumerCount"] == 0


def test_wait_for_doctor_ok_allows_intelligence_startup_grace(monkeypatch):
    payloads = iter([
        {
            "ok": False,
            "checks": [
                {
                    "name": "intelligence_updates",
                    "ok": False,
                    "status": "unhealthy",
                    "problems": ["scheduled_update_overdue"],
                }
            ],
        },
        {"ok": True, "checks": [{"name": "intelligence_updates", "ok": True}]},
    ])
    monkeypatch.setattr(operations, "doctor_deployment", lambda args: next(payloads))

    result = operations.wait_for_doctor_ok(SimpleNamespace(), timeout_seconds=1, poll_seconds=0)

    assert result["ok"] is True


def test_wait_for_doctor_ok_fails_immediately_for_permanent_check(monkeypatch):
    payload = {
        "ok": False,
        "checks": [{"name": "required_env", "ok": False, "error": "missing API key"}],
    }
    monkeypatch.setattr(operations, "doctor_deployment", lambda args: payload)

    try:
        operations.wait_for_doctor_ok(SimpleNamespace(), timeout_seconds=30, poll_seconds=0)
    except RuntimeError as exc:
        assert str(exc) == "Deployment readiness checks failed: required_env (missing API key)"
    else:
        raise AssertionError("permanent readiness failure should not be retried")
