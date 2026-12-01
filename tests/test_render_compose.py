from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from scripts import render_compose


@pytest.mark.parametrize("with_runner", [False, True])
def test_evidence_runner_is_pinned_isolated_and_rollback_compatible(tmp_path, with_runner):
    manifest = {"deploymentProfiles": {"saas": {"staticFrontend": True}}, "images": {
        key: f"repo/{key}@sha256:{'a' * 64}"
        for key in ["backend", "worker", "egress-ironproxy"]
    }}
    if with_runner:
        manifest["images"]["agent-cli-runner"] = f"repo/runner@sha256:{'b' * 64}"
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    output = tmp_path / "compose.yml"
    render_compose.main([
        "--manifest", str(manifest_path), "--output", str(output), "--profile", "saas",
        "--template", str(Path(__file__).resolve().parents[1] / "templates/docker-compose.onprem.yml.tpl"),
    ])
    services = yaml.safe_load(output.read_text())["services"]
    assert services["worker"]["command"][:2] == ["/bin/bash", "-c"]
    assert ("agent-cli-runner" in services) is with_runner
    assert ("agent-cli-runner" in services["worker"]["depends_on"]) is with_runner
    assert "packetsafari-agentcli-runtime:/run/packetsafari-cli" in services["worker"]["volumes"]
    assert not any("agentcli" in mount for mount in services["backend"]["volumes"])
    if with_runner:
        runner = services["agent-cli-runner"]
        assert runner["image"] == manifest["images"]["agent-cli-runner"]
        assert runner["network_mode"] == "none"
        assert runner["read_only"] is True and runner["init"] is True
        assert runner["volumes"] == [
            "packetsafari-agentcli-workspaces:/workspaces",
            "packetsafari-agentcli-runtime:/run/packetsafari-cli",
        ]
        assert "depends_on" not in runner
        assert "env_file" not in runner and "environment" not in runner
        assert "ports" not in runner and "networks" not in runner


def _write_template(path):
    path.write_text(
        """services:
  frontend:
    image: "{{ frontend_image }}"
  backend:
    image: "{{ backend_image }}"
  worker:
    image: "{{ worker_image }}"
  postgres:
    image: "{{ postgres_image }}"
  redis:
    image: "{{ redis_image }}"
  {{ engine_service }}:
    image: "{{ packet_engine_image }}"
    {{ packet_engine_network_exposure }}
  egress-ironproxy:
    image: "{{ egress_ironproxy_image }}"
""",
        encoding="utf-8",
    )


def test_saas_static_frontend_manifest_omits_frontend_service(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    template_path = tmp_path / "compose.yml.tpl"
    output_path = tmp_path / "compose.yml"
    _write_template(template_path)
    manifest_path.write_text(
        json.dumps(
            {
                "deploymentProfiles": {"saas": {"staticFrontend": True}},
                "images": {
                    "backend": "repo/backend:1",
                    "worker": "repo/worker:1",
                    "egress-ironproxy": "repo/ironproxy:1",
                },
            }
        ),
        encoding="utf-8",
    )

    rc = render_compose.main(
        [
            "--manifest",
            str(manifest_path),
            "--template",
            str(template_path),
            "--output",
            str(output_path),
            "--profile",
            "saas",
        ]
    )

    assert rc == 0
    rendered = output_path.read_text(encoding="utf-8")
    assert "  frontend:" not in rendered
    assert "repo/backend:1" in rendered
    assert 'expose:\n      - "8092"' in rendered
    assert "4448" not in rendered


def test_onprem_manifest_still_requires_frontend_image(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    template_path = tmp_path / "compose.yml.tpl"
    output_path = tmp_path / "compose.yml"
    _write_template(template_path)
    manifest_path.write_text(
        json.dumps(
            {
                "images": {
                    "backend": "repo/backend:1",
                    "worker": "repo/worker:1",
                    "egress-ironproxy": "repo/ironproxy:1",
                }
            }
        ),
        encoding="utf-8",
    )

    try:
        render_compose.main(
            [
                "--manifest",
                str(manifest_path),
                "--template",
                str(template_path),
                "--output",
                str(output_path),
            ]
        )
    except SystemExit as exc:
        assert "frontend_image" in str(exc)
    else:
        raise AssertionError("missing frontend image should fail on on-prem compose renders")


def test_rendered_onprem_compose_uses_journald_logging(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    output_path = tmp_path / "compose.yml"
    template_path = Path(__file__).resolve().parents[1] / "templates" / "docker-compose.onprem.yml.tpl"
    manifest_path.write_text(
        json.dumps(
            {
                "images": {
                    "frontend": "repo/frontend:1",
                    "backend": "repo/backend:1",
                    "worker": "repo/worker:1",
                    "egress-ironproxy": "repo/ironproxy:1",
                }
            }
        ),
        encoding="utf-8",
    )

    rc = render_compose.main(
        [
            "--manifest",
            str(manifest_path),
            "--template",
            str(template_path),
            "--output",
            str(output_path),
        ]
    )

    assert rc == 0
    rendered = output_path.read_text(encoding="utf-8")
    assert "x-packetsafari-journald-logging:" in rendered
    assert "driver: journald" in rendered
    assert 'expose:\n      - "8092"' in rendered
    assert 'ports:\n      - "4448:4448"' not in rendered
    assert 'tag: "packetsafari/{{.Name}}/{{.ID}}"' in rendered
    assert rendered.count("logging: *packetsafari-journald-logging") >= 10
    assert '--save "3600 1 300 100 60 10000"' in rendered
    assert "--save 20 1" not in rendered


def test_onprem_backend_and_worker_share_persistent_codex_runtime(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    output_path = tmp_path / "compose.yml"
    template_path = Path(__file__).resolve().parents[1] / "templates" / "docker-compose.onprem.yml.tpl"
    manifest_path.write_text(
        json.dumps(
            {
                "images": {
                    "frontend": "repo/frontend:1",
                    "backend": "repo/backend:1",
                    "worker": "repo/worker:1",
                    "egress-ironproxy": "repo/ironproxy:1",
                }
            }
        ),
        encoding="utf-8",
    )

    assert render_compose.main(
        [
            "--manifest",
            str(manifest_path),
            "--template",
            str(template_path),
            "--output",
            str(output_path),
        ]
    ) == 0

    rendered = output_path.read_text(encoding="utf-8")
    assert rendered.count("packetsafari-codexruntime:/var/lib/packetsafari/codex") == 3
    assert "packetsafari-codexruntime:" in rendered.split("\nvolumes:\n", 1)[1]
    worker = rendered.split("\n  worker:", 1)[1].split("\n  postgres:", 1)[0]
    assert 'PACKETSAFARI_AI_CONTEXT_LOGGING_ENABLED: "false"' in worker
    storage_init = rendered.split("\n  storage-init:", 1)[1].split("\n  backend:", 1)[0]
    assert 'user: "0:0"' in storage_init
    assert "analysis/runtime/typed-shared" in storage_init
    for writable_root in (
        "upload/archive",
        "agent-visual-reports",
        "admin",
        "intelligence/suricata/rules",
        "runtime",
        "logs",
        "analysis/runtime/typed",
        "analysis/runtime/typed-securityscan",
    ):
        assert writable_root in storage_init
    assert "PACKETSAFARI_STORAGE_REPAIR_SUBDIRS" in storage_init
    assert "analysis/runtime/match-bitsets" in storage_init
    assert (
        "PACKETSAFARI_STORAGE_EXTERNAL_DIR=/var/lib/packetsafari/codex "
        'PACKETSAFARI_STORAGE_SUBDIRS="sqlite" PACKETSAFARI_STORAGE_REPAIR_SUBDIRS="." /usr/local/bin/setvolumepermissions.sh /'
    ) in rendered


def test_onprem_engine_service_image_and_topology_follow_the_release(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    output_path = tmp_path / "compose.yml"
    template_path = Path(__file__).resolve().parents[1] / "templates" / "docker-compose.onprem.yml.tpl"
    manifest_path.write_text(
        json.dumps(
            {
                "images": {
                    "frontend": "repo/frontend:1",
                    "backend": "repo/backend:1",
                    "worker": "repo/worker:1",
                    "egress-ironproxy": "repo/ironproxy:1",
                }
            }
        ),
        encoding="utf-8",
    )
    assert render_compose.main(
        [
            "--manifest",
            str(manifest_path),
            "--template",
            str(template_path),
            "--output",
            str(output_path),
        ]
    ) == 0

    rendered = output_path.read_text(encoding="utf-8")
    storage_init = rendered.split("\n  storage-init:", 1)[1].split("\n  backend:", 1)[0]
    backend = rendered.split("\n  backend:", 1)[1].split("\n  worker:", 1)[0]
    worker = rendered.split("\n  worker:", 1)[1].split("\n  postgres:", 1)[0]
    gateway = rendered.split("\n  packet-gateway:", 1)[1].split("\n  audit-forwarder:", 1)[0]

    assert "sharkd" not in storage_init
    assert "SHARKD_IDS_SHARED_CACHE_DIR" not in backend
    assert "SHARKD_IDS_SHARED_CACHE_DIR" not in worker
    assert 'image: "repo/worker:1"' in gateway
    assert 'PACKETSAFARI_PACKET_GATEWAY_PORT: "8092"' in gateway
    assert '"packetsafari.packet_gateway"' in gateway
    assert 'expose:\n      - "8092"' in gateway
    assert "packetsafari-storage:/storage" in backend
    assert "packetsafari-storage:/storage" in worker
    assert "packetsafari-storage:/storage" in gateway

    # A release that ships its own gateway image runs the gateway from it.
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["images"]["packet-gateway"] = "repo/packet-gateway:1"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert render_compose.main(
        ["--manifest", str(manifest_path), "--template", str(template_path), "--output", str(output_path)]
    ) == 0
    gateway = output_path.read_text(encoding="utf-8").split("\n  packet-gateway:", 1)[1].split("\n  audit-forwarder:", 1)[0]
    assert 'image: "repo/packet-gateway:1"' in gateway

    # From the rename on the release names a packet-engine image: the engine service runs
    # standalone under its new name, keeps the old host name as an alias, and the worker forwards.
    manifest["images"]["packet-engine"] = "repo/packet-engine:1"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert render_compose.main(
        ["--manifest", str(manifest_path), "--template", str(template_path), "--output", str(output_path)]
    ) == 0
    rendered = output_path.read_text(encoding="utf-8")
    assert "\n  packet-gateway:" not in rendered
    engine = rendered.split("\n  packet-engine:", 1)[1].split("\n  audit-forwarder:", 1)[0]
    worker = rendered.split("\n  worker:", 1)[1].split("\n  agent-cli-runner:", 1)[0]
    assert 'image: "repo/packet-engine:1"' in engine
    assert "container_name: packetsafari-packet-engine" in engine
    assert 'PACKETSAFARI_GATEWAY_STANDALONE: "1"' in engine
    assert "PACKETSAFARI_RUNTIME_POSTGRES_ENABLED" not in engine
    assert "aliases:\n          - packet-gateway" in engine
    assert 'PACKETSAFARI_ENGINE_REMOTE_URL: "http://packet-engine:8092"' in worker
    assert "packet-engine:\n        condition: service_healthy" in worker
