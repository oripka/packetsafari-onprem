from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from packetsafari_onprem.console import Console
    from packetsafari_onprem.api import LocalApiClient, detect_api_base_url
    from packetsafari_onprem.menu import run_menu
    from packetsafari_onprem.setup import run_setup
    from packetsafari_onprem import storage as storage_contract
    from packetsafari_onprem.operations import (
        DEFAULT_API_BASE_URL,
        DEFAULT_CONTAINER_RUNTIME_ROOT,
        DEFAULT_RUNTIME_ROOT,
        detect_runtime_root,
        diagnostics_logs,
        diagnostics_report,
        diagnostics_restart,
        doctor_deployment,
        format_diagnostics_report,
        refresh_component_inventory,
        format_healthcheck_report,
        healthcheck_deployment,
        configure_required_env,
        configure_upstream_proxy,
        operate_intelligence_egress,
        apply_update,
        check_for_update,
        configuration_overview,
        install_release,
        backup_now,
        restore_local_backup,
        storage_migrate,
        storage_preflight,
        storage_show,
        operate_security_content,
        rollback_release,
        runtime_layout,
        set_password,
        show_initial_admin_command,
        show_runtime_env,
        status,
        tune_runtime,
        upgrade_release,
        verify_deployment,
    )
else:
    from .console import Console
    from .api import LocalApiClient, detect_api_base_url
    from .menu import run_menu
    from .setup import run_setup
    from . import storage as storage_contract
    from .operations import (
        DEFAULT_API_BASE_URL,
        DEFAULT_CONTAINER_RUNTIME_ROOT,
        DEFAULT_RUNTIME_ROOT,
        detect_runtime_root,
        diagnostics_logs,
        diagnostics_report,
        diagnostics_restart,
        doctor_deployment,
        format_diagnostics_report,
        refresh_component_inventory,
        format_healthcheck_report,
        healthcheck_deployment,
        configure_required_env,
        configure_upstream_proxy,
        operate_intelligence_egress,
        apply_update,
        check_for_update,
        configuration_overview,
        install_release,
        backup_now,
        restore_local_backup,
        storage_migrate,
        storage_preflight,
        storage_show,
        operate_security_content,
        rollback_release,
        runtime_layout,
        set_password,
        show_initial_admin_command,
        show_runtime_env,
        status,
        tune_runtime,
        upgrade_release,
        verify_deployment,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="packetsafari-ops")
    parser.add_argument("--quiet", action="store_true", help="suppress progress; retain results and errors")
    parser.add_argument("--runtime-root")
    parser.add_argument("--container-runtime-root", default=DEFAULT_CONTAINER_RUNTIME_ROOT)
    subparsers = parser.add_subparsers(dest="command")

    def add_download_args(command_parser: argparse.ArgumentParser) -> None:
        command_parser.add_argument(
            "--download-header",
            action="append",
            default=[],
            help="Additional HTTP download header, for example 'Authorization: Bearer ...'. May be repeated.",
        )
        command_parser.add_argument("--download-bearer-token", help="Bearer token used for HTTP/HTTPS release downloads.")
        command_parser.add_argument("--download-basic", help="Basic auth credentials as USER:PASS for HTTP/HTTPS release downloads.")
        command_parser.add_argument("--download-timeout", type=int, default=300, help="HTTP/HTTPS download timeout in seconds.")
        command_parser.add_argument(
            "--allow-insecure-download",
            action="store_true",
            help="Development only: allow HTTPS downloads with invalid certificates.",
        )

    def add_bundle_args(command_parser: argparse.ArgumentParser) -> None:
        command_parser.add_argument(
            "--bundle-public-key",
            help="PacketSafari release public key for offline bundle signature verification.",
        )
        command_parser.add_argument(
            "--bundle-slhdsa-public-key",
            help="PacketSafari SLH-DSA-SHA2-256s release public key for hybrid offline bundle verification.",
        )
        command_parser.add_argument(
            "--allow-unsigned-bundle",
            action="store_true",
            help="Development only: allow an unsigned offline bundle.",
        )

    def add_manifest_signature_arg(command_parser: argparse.ArgumentParser) -> None:
        command_parser.add_argument(
            "--manifest-signature",
            help="Detached manifest signature path or URL. Defaults to the manifest source plus '.sig'.",
        )
        command_parser.add_argument(
            "--manifest-slhdsa-signature",
            help="Detached manifest SLH-DSA-SHA2-256s signature path or URL. Defaults to the manifest source plus '.slhdsa.sig'.",
        )

    proxy = subparsers.add_parser("deployment-proxy", help="Opt-in backend cutover; does not run an upgrade.")
    proxy.add_argument("action", choices=["init", "switch", "enable", "recover"])
    proxy.add_argument("--state-dir", type=Path)
    proxy.add_argument("--profile", choices=["saas", "onprem"], default="onprem")
    proxy.add_argument("--manifest", help="Signed installed manifest required for first proxy activation")
    proxy.add_argument("--manifest-signature")
    proxy.add_argument("--ingress-policy", type=Path, help="JSON trusted-ingress policy; required for host activation")
    proxy.add_argument("--proxy-container")
    proxy.add_argument("--target-container")
    proxy.add_argument("--target-port", type=int, default=80)
    proxy.add_argument("--health-path", default="/api/v2/health")
    proxy.add_argument("--ready-timeout", type=float, default=120)
    proxy.add_argument("--drain-timeout", type=float, default=120)

    install = subparsers.add_parser("install", help="Install PacketSafari on-prem into onboarding mode.")
    install_source = install.add_mutually_exclusive_group()
    install_source.add_argument("--manifest", help="Connected install release manifest path or URL.")
    install_source.add_argument("--bundle", help="Offline install bundle path or URL.")
    install.add_argument("--license", help="License token path or URL. Required with --manifest; optional with --bundle if bundled.")
    install.add_argument("--channel", default="stable", help="Release channel for default connected install discovery.")
    install.add_argument("--platform", default=None, help="Release platform for default connected install discovery (default: detected from the host).")
    install.add_argument(
        "--manifest-url",
        help="Release manifest URL/path. If omitted, uses PACKETSAFARI_UPDATE_MANIFEST_URL or the default release channel.",
    )
    add_manifest_signature_arg(install)
    install.add_argument("--license-public-key", help="License public key path or URL. Defaults to the PacketSafari key bundled with the ops tool.")
    install.add_argument("--license-slhdsa-public-key", help="SLH-DSA-SHA2-256s license public key path or URL for hybrid licence verification.")
    install.add_argument(
        "--allow-bundled-license-public-key",
        action="store_true",
        help="Development only: trust license-public.pem from the install bundle.",
    )
    add_bundle_args(install)
    add_download_args(install)
    install.add_argument("--non-interactive", action="store_true")
    install.add_argument("--audit-log-enabled")
    install.add_argument("--audit-log-persist")
    install.add_argument("--audit-retention-days")
    install.add_argument("--audit-forwarding-mode")
    install.add_argument("--audit-forwarder-type")
    install.add_argument(
        "--connectivity-policy",
        choices=["connected", "restricted", "airgapped"],
        default="connected",
        help="Initial runtime connectivity contract. Use airgapped before starting an offline-isolated deployment.",
    )
    install.add_argument("--size", choices=["auto", "small", "medium", "large", "none"], default="auto")
    install.add_argument("--data-root", default="", help="Host directory for all persistent data (default /var/lib/packetsafari). Use `none` to keep plain Docker volumes.")
    install.add_argument("--backup-dir", default="", help="Directory for backups. Defaults to <runtime root>/backups.")
    install.add_argument("--ignore-storage-preflight", action="store_true", help="Continue even when the data root check fails.")
    install.add_argument("--no-setup", action="store_true", help="Do not start the setup wizard after the stack is up.")

    storage = subparsers.add_parser("storage", help="Show where data lives, check a data disk, or move Docker volumes under one data root.")
    storage.add_argument("action", choices=["show", "preflight", "migrate"])
    storage.add_argument("--data-root", default="", help="Data root to check or migrate to (default /var/lib/packetsafari).")
    storage.add_argument("--ignore-storage-preflight", action="store_true")
    storage.add_argument("--json", action="store_true")

    backup = subparsers.add_parser(
        "backup",
        help="Full local backup (stops the application briefly), or `backup offsite ...` for running, encrypted off-site backups.",
        description=(
            "packetsafari-ops backup                      full local backup; stops application services briefly\n"
            "packetsafari-ops backup offsite setup        choose the off-site target and create the encryption password\n"
            "packetsafari-ops backup offsite run          back up now while the application keeps running\n"
            "packetsafari-ops backup offsite schedule     run every night (systemd timer); --disable removes it\n"
            "packetsafari-ops backup offsite status       last backup, age and schedule\n"
            "packetsafari-ops backup offsite list         backups held off-site\n"
            "packetsafari-ops backup offsite verify       download a backup and check it without touching live data\n"
            "packetsafari-ops backup offsite restore      replace database and capture storage from a backup (--yes)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    backup.add_argument("target", nargs="?", choices=["offsite", "run", "schedule", "restore"],
                        help="Omit for a full local backup; `restore` and `schedule` act on local backups; `offsite <action>` on the off-site copy.")
    backup.add_argument("action", nargs="?", choices=["setup", "run", "schedule", "status", "list", "verify", "restore"])
    backup.add_argument("--repository", help="restic repository, e.g. sftp:u123@u123.your-storagebox.de:packetsafari or s3:https://host/bucket/path.")
    backup.add_argument("--ssh-port", type=int, help="SSH port of an sftp repository (Hetzner Storage Box: 23).")
    backup.add_argument("--keep-days", type=int, help="Backups older than this many days are removed (default 35).")
    backup.add_argument("--password-file", help="Use this existing encryption password, e.g. when reconnecting a rebuilt host to its repository.")
    backup.add_argument("--time", help="Daily start time for `schedule`, HH:MM host local time (default 03:00).")
    backup.add_argument("--disable", action="store_true", help="With `schedule`: remove the nightly timer.")
    backup.add_argument("--id", help="Backup id for verify/restore (default: the latest complete backup).")
    backup.add_argument("--yes", action="store_true", help="Confirm `restore`, which replaces live data.")
    backup.add_argument("--keep", type=int, help="Local `schedule`: backups to keep (default 7); with --scheduled: prune to this many.")
    backup.add_argument("--scheduled", action="store_true", help="Mark this local backup as made by the nightly schedule (pruned by --keep).")
    backup.add_argument("--json", action="store_true")

    setup = subparsers.add_parser("setup", help="Guided first-time configuration: URL, identity, mail, AI endpoint, administrator. Resumable.")
    setup.add_argument("--api-base-url")
    setup.add_argument("--answers", help="JSON answers file for unattended setup (see `setup --export-answers`).")
    setup.add_argument("--non-interactive", action="store_true", help="Never prompt; fail when an answer is missing.")
    setup.add_argument("--export-answers", help="Write the non-secret answers of a finished setup to this file and exit.")
    setup.add_argument("--restart", action="store_true", help="Forget recorded progress and start from the first step.")
    setup.add_argument("--ignore-host-requirements", action="store_true", help="Lab or proof-of-concept host: continue below the CPU/RAM floor and the data-root free-space floor (recorded in the setup report; not for production).")

    status_parser = subparsers.add_parser("status", help="Show installer/runtime status.")
    status_parser.add_argument("--json", action="store_true")

    subparsers.add_parser("inventory", help="Refresh the timestamped component inventory used by the admin UI.")
    doctor = subparsers.add_parser("doctor", help="Run deployment readiness checks.")
    doctor.add_argument("--profile", choices=["onprem", "saas"], default="onprem")
    doctor.add_argument("--manifest", help="Release manifest to use for required env checks. Defaults to the active manifest.")
    doctor.add_argument("--api-base-url")
    doctor.add_argument("--json", action="store_true", help="Full JSON (the default when not on a terminal).")

    from packetsafari_onprem import tls as tls_commands
    tls_commands.add_parser(subparsers)

    healthcheck = subparsers.add_parser("healthcheck", help="Run guided health and storage hygiene checks.")
    healthcheck.add_argument("--profile", choices=["onprem", "saas"], help="Deployment profile. Defaults to the active installed profile.")
    healthcheck.add_argument("--manifest", help="Release manifest to use for required env checks. Defaults to the active manifest.")
    healthcheck.add_argument("--api-base-url")
    healthcheck.add_argument("--json", action="store_true")
    healthcheck.add_argument("--image-retention-keep", type=int, default=2, help="Recorded previous deployment image sets to keep.")
    healthcheck.add_argument("--prune-old-images", action="store_true", help="Remove unprotected PacketSafari images without prompting.")
    healthcheck.add_argument("--skip-image-retention-check", action="store_true")

    upgrade = subparsers.add_parser("upgrade", help="Apply a new release manifest or offline bundle.")
    source = upgrade.add_mutually_exclusive_group()
    source.add_argument("--manifest", help="Connected upgrade release manifest path or URL.")
    source.add_argument("--bundle", help="Air-gapped offline bundle path or URL (.tar.zst, or local split .part-* files).")
    source.add_argument("--release-url", help="Release address: upgrades to the bundle published there (URL/RELEASE).")
    add_bundle_args(upgrade)
    add_download_args(upgrade)
    upgrade.add_argument(
        "--profile",
        choices=["onprem", "saas"],
        default="onprem",
        help="Deployment profile. onprem verifies entitlement and takes an inline full backup by default; manual saas upgrade requires recent external backup proof unless a backup mode is selected.",
    )
    upgrade.add_argument(
        "--backup-mode",
        choices=["inline", "require-recent", "skip"],
        help="Backup policy. Defaults to inline for onprem and require-recent for saas.",
    )
    upgrade.add_argument("--ignore-storage-preflight", action="store_true", help="Continue even when the free-space check before download fails.")
    upgrade.add_argument("--channel", default=None, help="(default: the installed release's channel, else stable) Release channel for default connected upgrade discovery.")
    upgrade.add_argument("--platform", default=None, help="Release platform for default connected upgrade discovery (default: detected from the host).")
    upgrade.add_argument(
        "--manifest-url",
        help="Release manifest URL/path. If omitted, uses PACKETSAFARI_UPDATE_MANIFEST_URL or the default release channel.",
    )
    add_manifest_signature_arg(upgrade)
    upgrade.add_argument(
        "--backup-proof",
        help="Path to the most recent external backup proof JSON/text file. Defaults to state/latest-backup.json in require-recent mode.",
    )
    upgrade.add_argument(
        "--max-backup-age-minutes",
        type=int,
        default=180,
        help="Maximum accepted age for --backup-proof in require-recent mode.",
    )
    upgrade.add_argument("--saas-operator-token", help="Internal SaaS deployment token. May also be read from the host secret file or environment.")
    upgrade.add_argument(
        "--allow-unbacked-upgrade",
        action="store_true",
        help="Acknowledge an unbacked non-interactive upgrade. Interactive execution asks for confirmation instead.",
    )
    upgrade.add_argument("--yes", action="store_true", help="Confirm the upgrade plan without a prompt (needed without a terminal).")
    upgrade.add_argument("--dry-run", action="store_true", help="Run every check, print the plan, change nothing.")
    upgrade.add_argument("--health-timeout", type=int, default=180)
    upgrade.add_argument("--maintenance", action="store_true", help="Allow schema/shared-service maintenance (already the default for onprem). Activated generations pause ingress and drain work first; initial bootstrap may interrupt work.")
    upgrade.add_argument("--skip-health-check", action="store_true")
    upgrade.add_argument(
        "--skip-image-pull",
        action="store_true",
        help="Do not pull images for manifest upgrades. Intended for local registry mirrors and disposable upgrade simulations where images are already present.",
    )
    upgrade.add_argument(
        "--simulate-failure-phase",
        choices=["preflight", "compose", "migration", "healthcheck", "promote"],
        help="Disposable test-host only: fail at a selected upgrade phase after optional DB/storage mutation. Requires PACKETSAFARI_ENABLE_UPGRADE_SIMULATION=true.",
    )

    rollback = subparsers.add_parser("rollback", help="Undo the last upgrade: restore the snapshot it took (shows a plan and asks).")
    rollback.add_argument("--yes", action="store_true", help="Confirm without a prompt (needed without a terminal).")
    rollback.add_argument(
        "--profile",
        choices=["onprem", "saas"],
        default="onprem",
        help="Deployment profile. saas restores runtime metadata only unless the snapshot contains inline data backups.",
    )

    tune = subparsers.add_parser("tune", help="Generate host-sized runtime and compose settings.")
    tune.add_argument("--profile", choices=["auto", "small", "medium", "large", "none"], default="auto")
    tune.add_argument("--apply", action="store_true", help="Recreate the stack with the generated compose sizing override.")

    onboard = subparsers.add_parser("onboard", help="Operate on local onboarding APIs.")
    onboard.add_argument("--api-base-url")
    onboard.add_argument("action", choices=["schema", "save-draft", "validate", "finalize"])
    onboard.add_argument("--draft-json", default="{}")

    config = subparsers.add_parser("config", help="Inspect or update managed deployment config.")
    config.add_argument("action", choices=["overview", "show", "check-env", "prompt-env", "upstream-proxy"])
    config.add_argument("--manifest", help="Release manifest path or URL used to derive required env keys.")
    config.add_argument("--profile", choices=["onprem", "saas"], default="onprem")
    config.add_argument("--output", help="Env file to update for prompt-env. Defaults to the managed runtime env.")
    config.add_argument("--proxy-url", help="Corporate HTTP proxy URL to use for both HTTP_PROXY and HTTPS_PROXY.")
    config.add_argument("--http-proxy", help="Corporate HTTP proxy URL for HTTP_PROXY.")
    config.add_argument("--https-proxy", help="Corporate HTTP proxy URL for HTTPS_PROXY.")
    config.add_argument("--no-proxy", help="Comma-separated NO_PROXY value for egress-proxy.")
    config.add_argument("--clear", action="store_true", help="Remove HTTP_PROXY, HTTPS_PROXY, and NO_PROXY from ironproxy.env.")
    config.add_argument("--restart", action="store_true", help="Restart egress-proxy after writing ironproxy.env.")
    add_download_args(config)

    egress = subparsers.add_parser("egress", help="Manage purpose-scoped deployment egress approvals.")
    egress.add_argument(
        "action",
        choices=[
            "approve-intelligence-host",
            "remove-intelligence-host",
            "list-intelligence-hosts",
            "approve-ai-host",
            "remove-ai-host",
            "list-ai-hosts",
            "approve-identity-host",
            "remove-identity-host",
            "list-identity-hosts",
            "sync-identity-hosts",
            "mode",
        ],
    )
    egress.add_argument(
        "egress_mode",
        nargs="?",
        choices=["allowlist", "unrestricted"],
        help="Proxy-routed HTTP(S) egress policy for `egress mode`; allowlist remains the default.",
    )
    egress.add_argument("--url", "--base-url", help="Endpoint URL or origin to approve or remove.")
    egress.add_argument("--organization-id", default="", help="Scope an AI approval or removal to one SaaS team. Omit for a deployment-wide grant/removal.")
    egress.add_argument("--approved-by", default="", help="Operator identity recorded with an approval.")
    egress.add_argument("--notes", default="", help="Optional approval rationale or change reference.")

    update = subparsers.add_parser("update", help="Check or apply the configured release channel update.")
    update.add_argument(
        "action",
        nargs="?",
        choices=["check", "apply"],
        default="apply",
        help="Update action. Defaults to apply so managed hosts can run `packetsafari-ops update`.",
    )
    update.add_argument(
        "--profile",
        choices=["onprem", "saas"],
        help="Deployment profile. Defaults to the active installed profile.",
    )
    update.add_argument("--ignore-storage-preflight", action="store_true", help="Continue even when the free-space check before download fails.")
    update.add_argument("--channel", default=None, help="(default: the installed release's channel, else stable) Release channel for default update discovery.")
    update.add_argument("--platform", default=None, help="Release platform for default update discovery (default: detected from the host).")
    update.add_argument(
        "--manifest-url",
        help="Release manifest URL/path. If omitted, uses PACKETSAFARI_UPDATE_MANIFEST_URL or the default release channel.",
    )
    add_manifest_signature_arg(update)
    update.add_argument(
        "--backup-mode",
        choices=["inline", "require-recent", "skip"],
        help="Backup policy for update apply. Defaults to inline for onprem and skip for the managed saas update command.",
    )
    update.add_argument("--backup-proof", help="External backup proof for require-recent mode.")
    update.add_argument("--max-backup-age-minutes", type=int, default=180)
    update.add_argument("--saas-operator-token", help="Internal SaaS deployment token.")
    update.add_argument("--health-timeout", type=int, default=180)
    update.add_argument("--skip-health-check", action="store_true")
    update.add_argument("--skip-image-pull", action="store_true")
    update.add_argument("--image-retention-keep", type=int, default=2, help="Recorded previous deployment image sets to keep before offering image cleanup.")
    update.add_argument("--prune-old-images", action="store_true", help="After a successful update, remove unprotected PacketSafari images without prompting.")
    update.add_argument("--skip-image-retention-check", action="store_true")
    update.add_argument("--force", action="store_true", help="Apply even when the target version is not newer.")
    update.add_argument("--maintenance", action="store_true", help="Allow schema/shared-service maintenance (already the default for onprem). Activated generations pause ingress and drain work first; initial bootstrap may interrupt work.")
    update.add_argument("--activate-deployment-proxy", action="store_true", help="After first-time maintenance, activate the signed deployment proxy; repeat this command to resume activation.")
    update.add_argument("--ingress-policy", type=Path, help="Reviewed JSON ingress policy required with --activate-deployment-proxy.")
    update.add_argument("--yes", action="store_true", help="Confirm the upgrade plan without a prompt (needed without a terminal).")
    update.add_argument("--dry-run", action="store_true", help="Run every check, print the plan, change nothing.")
    update.add_argument("--tooling-only", action="store_true", help="Apply only a signed Ops tooling revision for the installed app version, including while activation is pending.")
    update.add_argument(
        "--json",
        action="store_true",
        help="Print the complete final update payload instead of the interactive terminal summary.",
    )
    update.add_argument(
        "--allow-unbacked-upgrade",
        action="store_true",
        help="Acknowledge an unbacked non-interactive update. Interactive managed SaaS update asks for confirmation instead.",
    )
    add_download_args(update)

    verify = subparsers.add_parser("verify-deployment", help="Check public API, packet engine route, proxy generation, running image digests and host doctor.")
    verify.add_argument("--profile", choices=["onprem", "saas"], default="saas")
    verify.add_argument("--public-url", help="Public application URL; defaults to the configured public base URL.")
    verify.add_argument("--origin-peer-ip", help="Freshly observed CloudFront VPC origin ENI IP for trusted-CIDR comparison.")

    content = subparsers.add_parser("content", help="Verify and operate the signed data-only security-content channel.")
    content.add_argument("action", choices=["check", "apply", "import", "status", "rollback"])
    content.add_argument("pack_path", nargs="?", help="Local path or authenticated URL to a signed security-content pack.")
    content.add_argument("--pack", help="Local path or authenticated URL to a signed security-content pack.")
    content.add_argument("--public-key", help="Release public key. Defaults to the installed PacketSafari release key.")
    content.add_argument("--slhdsa-public-key", help="SLH-DSA-SHA2-256s release public key for hybrid security-content verification.")
    content.add_argument("--allow-downgrade", action="store_true", help="Allow explicit activation of an older sequence.")
    add_download_args(content)

    trust = subparsers.add_parser("trust", help="Release key trust set of an ng host: list, add a successor key, revoke a key.")
    trust.add_argument("action", choices=["list", "add", "revoke"])
    trust.add_argument("--key", help="Public key file to add (add).")
    trust.add_argument("--fingerprint", help="Fingerprint to revoke, as `trust list` prints it (revoke).")
    trust.add_argument("--reason", default="operator", help="Reason recorded with a revocation.")

    license_parser = subparsers.add_parser("license", help="Show the installed licence or install a new one (checked, confirmed, atomic).")
    license_parser.add_argument("action", choices=["status", "install"])
    license_parser.add_argument("file", nargs="?", help="Licence token file (install).")
    license_parser.add_argument("--yes", action="store_true", help="Confirm without a prompt (needed without a terminal).")
    license_parser.add_argument("--dry-run", action="store_true", help="Run every check, show the change, change nothing.")

    iam = subparsers.add_parser("iam", help="Host-side IAM helpers.")
    iam.add_argument("action", choices=["show-initial-admin-command", "set-password"])
    iam.add_argument("--email", default="admin@example.com")
    iam.add_argument("--username")
    iam.add_argument("--password")

    diagnostics = subparsers.add_parser("diagnostics", help="Restart services, inspect logs, or print a copy-pasteable support report.")
    diagnostics.add_argument("action", choices=["restart", "logs", "report"])
    diagnostics.add_argument("--service")
    diagnostics.add_argument("--container", default="packetsafari-app")
    diagnostics.add_argument("--since", default="15m")
    diagnostics.add_argument("--tail", type=int, default=200)
    diagnostics.add_argument("--llm-url", help="Override local LLM base URL to probe for `diagnostics report`.")
    diagnostics.add_argument("--model", help="Override model ID to test with tool-calling ping in `diagnostics report`.")
    diagnostics.add_argument("--json", action="store_true", help="Output raw JSON for `diagnostics report`.")

    tui = subparsers.add_parser("tui", help="Launch the guided operator prompts.")
    tui.add_argument("--api-base-url")
    return parser


def _format_update_result(payload: dict) -> str:
    summary = payload.get("updateSummary") if isinstance(payload.get("updateSummary"), dict) else {}
    previous_app = str(summary.get("previousApplicationVersion") or payload.get("currentVersion") or "unknown")
    installed_app = str(summary.get("installedApplicationVersion") or payload.get("version") or payload.get("targetVersion") or "unknown")
    previous_ops = str(summary.get("previousOpsVersion") or "unknown")
    installed_ops = str(summary.get("installedOpsVersion") or previous_ops)
    status_value = str(payload.get("status") or "ok")
    ops_updated = bool(summary.get("opsUpdated"))
    app_updated = previous_app != installed_app and status_value != "noop"
    if status_value == 'draining':
        title = 'PACKETSAFARI UPDATE PENDING — OLD WORK IS STILL DRAINING'
    elif status_value == 'rolled_back':
        title = 'PACKETSAFARI UPDATE ROLLED BACK — PREVIOUS RELEASE RETAINED'
    elif status_value == "noop" and ops_updated:
        title = "✓ OPS TOOL UPDATE SUCCEEDED — APPLICATION ALREADY CURRENT"
    elif status_value == "noop":
        title = "✓ PACKETSAFARI IS ALREADY CURRENT"
    else:
        title = "✓ PACKETSAFARI UPDATE SUCCEEDED"
    changed_services = summary.get("changedServices") if isinstance(summary.get("changedServices"), list) else []
    image_retention = payload.get("imageRetention") if isinstance(payload.get("imageRetention"), dict) else {}
    backup_retention = payload.get("backupRetention") if isinstance(payload.get("backupRetention"), dict) else {}
    candidate_count = int(image_retention.get("candidateCount") or 0)
    cleanup_status = str(image_retention.get("status") or "")
    if cleanup_status == "ok":
        cleanup = f"removed {len(image_retention.get('removedIds') or [])} old PacketSafari image(s)"
    elif candidate_count:
        cleanup = f"{candidate_count} removable PacketSafari image(s) kept"
    elif image_retention.get("skipped"):
        cleanup = "image-retention check skipped"
    else:
        cleanup = "no cleanup needed"
    backup_cleanup_status = str(backup_retention.get("status") or "not run")
    backup_removed = int(backup_retention.get("removedCount") or 0)
    backup_cleanup = (
        f"{backup_cleanup_status}; removed {backup_removed} old verified full backup(s)"
        if backup_removed
        else backup_cleanup_status
    )
    lines = [
        "",
        "=" * 76,
        title,
        "=" * 76,
        f"Application/backend  {previous_app} -> {installed_app}  [{'updated' if app_updated else 'current'}]",
        f"Release bundled      {(summary.get('installedRelease') or {}).get('display', 'unknown')}",
        f"Ops tooling          {previous_ops} -> {installed_ops}  [{'updated' if ops_updated else 'current'}]",
        f"Profile              {payload.get('profile') or 'unknown'}",
        f"Changed services     {', '.join(str(item) for item in changed_services) if changed_services else 'none'}",
        f"Config reloads       {', '.join(str(item) for item in payload.get('configurationReloadedServices') or []) or 'none'}",
        f"Health/readiness     {summary.get('verification') or 'unknown'}",
        f"Rollback             {summary.get('rollback') or 'unchanged'}",
        f"Backup cleanup       {backup_cleanup}",
    ]
    if payload.get('imageCleanupRequested'):
        lines.append(f"Image cleanup        {cleanup}")
    if payload.get('deploymentReceiptPath'):
        lines.append(f"Deployment receipt   {payload['deploymentReceiptPath']}")
    if payload.get("snapshot"):
        lines.append(f"Snapshot             {payload['snapshot']}")
    if status_value == 'draining':
        lines.append('Next action          Repeat the same update command; retained work is not force-stopped.')
    warnings = [str(item) for item in summary.get("hostWarnings") or [] if str(item).strip()]
    if warnings:
        lines.append("Warnings             " + warnings[0])
        lines.extend(f"                     {warning}" for warning in warnings[1:])
    lines.extend(["=" * 76, ""])
    return "\n".join(lines)


def _format_update_failure(exc: Exception) -> str:
    def sanitize_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        suffix = ""
        while raw and raw[-1] in ").,;":
            suffix = raw[-1] + suffix
            raw = raw[:-1]
        parsed = urllib.parse.urlsplit(raw)
        hostname = parsed.hostname or ""
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = f"{hostname}:{port}" if port else hostname
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", "")) + suffix

    reason = re.sub(r"https?://[^\s]+", sanitize_url, str(exc))
    return "\n".join(
        [
            "",
            "=" * 76,
            "✗ PACKETSAFARI UPDATE FAILED",
            "=" * 76,
            f"Reason: {reason}",
            "",
            "The command exited without reporting successful release promotion.",
            "Inspect `packetsafari-ops status` and run `packetsafari-ops healthcheck` before retrying.",
            "=" * 76,
            "",
        ]
    )


def _main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui = Console(quiet=args.quiet)
    if args.quiet and args.command is None:
        parser.error("choose a command when using --quiet")
    args.runtime_root = detect_runtime_root(getattr(args, "runtime_root", None))
    if hasattr(args, "api_base_url"):
        args.api_base_url_explicit = getattr(args, "api_base_url", None)
        args.api_base_url = detect_api_base_url(getattr(args, "api_base_url", None))

    if args.command is None:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            parser.print_help()
            return 2
        run_menu(
            runtime_root=args.runtime_root,
            container_runtime_root=args.container_runtime_root,
            api_base_url=detect_api_base_url(None),
        )
        return 0

    if args.command == "deployment-proxy":
        from packetsafari_onprem.deployment_proxy import initialize, switch
        if args.action in {"enable", "recover"}:
            from packetsafari_onprem.rolling_update import manage_host
            result = manage_host(args)
            print(json.dumps(result, indent=2))
            return 3 if result.get('status') == 'draining' else 0
        if not args.state_dir:
            parser.error("init/switch requires --state-dir")
        if args.action == "init":
            initialize(args.state_dir, json.loads(args.ingress_policy.read_text()) if args.ingress_policy else None)
            print(json.dumps({"status": "initialized", "directory": str(args.state_dir)}))
        else:
            if not args.proxy_container or not args.target_container:
                parser.error("switch requires --proxy-container and --target-container")
            ui.log("start", "Checking candidate, switching traffic, then waiting for old connections")
            payload = switch(args.state_dir, args.proxy_container, args.target_container,
                             port=args.target_port, health_path=args.health_path,
                             ready_timeout=args.ready_timeout, drain_timeout=args.drain_timeout)
            print(json.dumps(payload, indent=2))
            ui.log("success" if payload["status"] == "drained" else "warn", payload["status"])
        return 0
    if args.command == "install":
        ui.log("start", "Installing release")
        payload = install_release(args)
        print(json.dumps(payload, indent=2))
        ui.log("success", "Install command completed; inspect the returned health status")
        interactive = bool(sys.stdin.isatty() and sys.stdout.isatty())
        if interactive and not args.no_setup and not args.non_interactive:
            setup_args = argparse.Namespace(
                runtime_root=args.runtime_root, container_runtime_root=args.container_runtime_root,
                api_base_url=None, answers="", non_interactive=False, export_answers="", restart=False,
            )
            return run_setup(setup_args)
        print("Next: run `sudo packetsafari-ops setup` to configure PacketSafari.", file=sys.stderr)
        return 0
    if args.command == "setup":
        return run_setup(args)
    if args.command == "storage":
        if args.action == "show":
            payload = storage_show(args)
            print(json.dumps(payload, indent=2) if args.json else storage_contract.format_describe(payload))
            return 0
        if args.action == "preflight":
            payload = storage_preflight(args)
            print(json.dumps(payload, indent=2))
            return 0 if payload.get("ok") else 1
        print(json.dumps(storage_migrate(args), indent=2))
        return 0
    if args.command == "backup":
        if args.target in ("run", "schedule", "restore"):
            if args.action:
                parser.error(f"`backup {args.target}` takes no second word; off-site actions are `backup offsite <action>`.")
            args.action, args.target = args.target, None
        if args.target != "offsite":
            if args.action == "schedule":
                from packetsafari_onprem import offsite_backup as _ob
                layout = runtime_layout(args.runtime_root, args.container_runtime_root)
                print(json.dumps(_ob.schedule_local(layout, at=args.time or "", keep=args.keep or 0, disable=args.disable), indent=2))
                return 0
            if args.action == "restore":
                print(json.dumps(restore_local_backup(args), indent=2))
                return 0
            if args.action not in (None, "run"):
                print(f"`backup {args.action}` is an off-site action: `packetsafari-ops backup offsite {args.action}`.", file=sys.stderr)
                return 2
            print(json.dumps(backup_now(args), indent=2))
            return 0
        from packetsafari_onprem import offsite_backup

        handlers = {
            "setup": offsite_backup.setup,
            "run": offsite_backup.run,
            "schedule": offsite_backup.schedule,
            "status": offsite_backup.status_command,
            "list": offsite_backup.list_command,
            "verify": offsite_backup.verify,
            "restore": offsite_backup.restore,
        }
        if args.action not in handlers:
            parser.error("backup offsite needs one of: " + ", ".join(handlers))
        try:
            payload = handlers[args.action](args)
        except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
            ui.log("error", f"backup offsite {args.action} failed: {exc}")
            return 1
        print(json.dumps(payload, indent=2) if args.json else offsite_backup.format_result(payload))
        if args.action == "status" and payload.get("configured") and not payload.get("healthy"):
            return 1
        if args.action == "setup" and payload.get("status") != "ready":
            return 2
        return 0
    if args.command == "status":
        payload = status(runtime_layout(args.runtime_root, args.container_runtime_root))
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Installer version: {payload['installerVersion']}")
            print(f"Runtime root: {payload['runtimeRoot']}")
            sizing_status = payload.get("sizingStatus") or {}
            if sizing_status.get("stale"):
                ui.log("warn", sizing_status.get("message"))
                for warning in sizing_status.get("warnings") or []:
                    ui.log("warn", warning)
            state = payload.get("state") or {}
            if state:
                print(json.dumps(state, indent=2))
            else:
                print("No deployment state found.")
        return 0
    if args.command == "inventory":
        payload = refresh_component_inventory(args)
        print(json.dumps(payload, indent=2))
        return 0 if payload.get("status") == "observed" else 1
    if args.command == "tls":
        from packetsafari_onprem import tls as tls_commands
        return tls_commands.run(args)
    if args.command == "doctor":
        payload = doctor_deployment(args)
        if sys.stdout.isatty() and not getattr(args, "json", False):
            checks = [c for c in payload.get("checks") or [] if isinstance(c, dict)]
            for c in checks:
                mark = "✓" if c.get("ok") and not c.get("warning") else "!" if c.get("ok") else "✗"
                text = str(c.get("message") or c.get("error") or c.get("detail") or c.get("hint") or "")[:110]
                print(f"  {mark} {str(c.get('name', '')).replace('_', ' ')}" + (f"  · {text}" if mark != "✓" and text else ""))
            bad = [c for c in checks if not c.get("ok")]
            print(f"{len(checks) - len(bad)}/{len(checks)} checks OK" + ("" if not bad else "; fix the ✗ items (details: --json)."))
            return 1 if bad else 0
        print(json.dumps(payload, indent=2))
        return 0
    if args.command == "verify-deployment":
        payload = verify_deployment(args)
        print(json.dumps(payload, indent=2))
        return 0 if payload['ok'] else 1
    if args.command == "healthcheck":
        payload = healthcheck_deployment(args)
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(format_healthcheck_report(payload))
        return 0 if payload.get("ok") else 1
    if args.command == "upgrade" and getattr(args, "release_url", None) and not (args.bundle or args.manifest):
        base = args.release_url.rstrip("/")
        with urllib.request.urlopen(f"{base}/RELEASE", timeout=60) as response:
            release_version = response.read().decode("utf-8").strip()
        args.bundle = f"{base}/packetsafari-{release_version}-offline.tar.zst"
    if args.command == "upgrade":
        args.human_output = bool(sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty())
        payload = upgrade_release(args)
        print(json.dumps(payload, indent=2))
        return 3 if payload.get('status') == 'draining' else 1 if payload.get('status') == 'rolled_back' else 0
    if args.command == "update":
        if args.action == "check":
            print(json.dumps(check_for_update(args), indent=2))
        else:
            human_output = bool(sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty() and not args.json and not args.quiet)
            setattr(args, "human_output", human_output)
            try:
                ui.log("start", "Applying release update")
                payload = apply_update(args)
            except Exception as exc:
                if human_output:
                    ui.log("error", _format_update_failure(exc))
                    return 1
                raise
            if human_output:
                print(_format_update_result(payload))
            else:
                print(json.dumps(payload, indent=2))
            if payload.get('status') in ('draining', 'rolled_back'):
                return 3 if payload['status'] == 'draining' else 1
        return 0
    if args.command == "content":
        print(json.dumps(operate_security_content(args), indent=2))
        return 0
    if args.command == "trust":
        from packetsafari_onprem import trust as trust_set
        layout = runtime_layout(args.runtime_root, args.container_runtime_root)
        if args.action == "add":
            if not args.key:
                raise SystemExit("trust add needs --key <public key file>")
            trust_set.add_key(layout.state_dir, Path(args.key).expanduser(), source="operator")
        elif args.action == "revoke":
            if not args.fingerprint:
                raise SystemExit("trust revoke needs --fingerprint")
            trust_set.revoke(layout.state_dir, args.fingerprint, reason=args.reason)
        print(json.dumps(trust_set.describe(layout.state_dir), indent=2))
        return 0
    if args.command == "license":
        from packetsafari_onprem import license_install

        layout = runtime_layout(args.runtime_root, args.container_runtime_root)
        if args.action == "install":
            if not args.file:
                raise SystemExit("license install needs the licence token file: packetsafari-ops license install <file>")
            print(json.dumps(license_install.install(layout, Path(args.file), args), indent=2))
        else:
            print(json.dumps(license_install.status(layout), indent=2))
        return 0
    if args.command == "rollback":
        print(json.dumps(rollback_release(args), indent=2))
        return 0
    if args.command == "tune":
        print(json.dumps(tune_runtime(args), indent=2))
        return 0
    if args.command == "onboard":
        client = LocalApiClient(args.api_base_url)
        values = json.loads(args.draft_json or "{}")
        if args.action == "schema":
            payload = client.onboarding_schema()
        elif args.action == "save-draft":
            payload = client.onboarding_save_draft(values)
        elif args.action == "validate":
            payload = client.onboarding_validate(values)
        else:
            payload = client.onboarding_finalize(values)
        print(json.dumps(payload, indent=2))
        return 0
    if args.command == "config":
        if args.action == "overview":
            print(json.dumps(configuration_overview(runtime_layout(args.runtime_root, args.container_runtime_root)), indent=2))
        elif args.action == "show":
            print(show_runtime_env(runtime_layout(args.runtime_root, args.container_runtime_root)))
        elif args.action == "upstream-proxy":
            print(json.dumps(configure_upstream_proxy(args), indent=2))
        else:
            print(json.dumps(configure_required_env(args), indent=2))
        return 0
    if args.command == "egress":
        if args.action == "mode" and not args.egress_mode:
            parser.error("egress mode requires allowlist or unrestricted")
        if args.action not in {"list-intelligence-hosts", "list-ai-hosts", "list-identity-hosts", "sync-identity-hosts", "mode"} and not str(args.url or "").strip():
            parser.error(f"egress {args.action} requires --url")
        print(json.dumps(operate_intelligence_egress(args), indent=2))
        return 0
    if args.command == "iam":
        if args.action == "show-initial-admin-command":
            print(show_initial_admin_command(email=args.email, layout=runtime_layout(args.runtime_root, args.container_runtime_root)))
            return 0
        if not args.username or not args.password:
            parser.error("iam set-password requires --username and --password")
        print(json.dumps(set_password(args), indent=2))
        return 0
    if args.command == "diagnostics":
        if args.action == "restart":
            print(json.dumps(diagnostics_restart(args), indent=2))
            return 0
        if args.action == "report":
            report = diagnostics_report(args)
            print(json.dumps(report, indent=2) if getattr(args, "json", False) else format_diagnostics_report(report))
            return 0 if report.get("doctorOk") else 1
        return diagnostics_logs(args)
    if args.command == "tui":
        run_menu(runtime_root=args.runtime_root, container_runtime_root=args.container_runtime_root, api_base_url=args.api_base_url)
        return 0
    return 1


def main(argv: list[str] | None = None) -> int:
    """Operator-facing refusals and failures (RuntimeError) print one line, not a traceback; the message already says
    what to do. PACKETSAFARI_OPS_TRACEBACK=1 shows the traceback for support."""
    try:
        return _main(argv)
    except RuntimeError as exc:
        if os.environ.get("PACKETSAFARI_OPS_TRACEBACK") == "1":
            raise
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
