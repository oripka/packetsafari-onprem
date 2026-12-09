"""`packetsafari-ops setup`: one resumable wizard from a freshly started stack to a working login.

Design rules (see documentation/rfc/onprem-setup-wizard-and-storage-contract.md in the app repo):

- Every step records done or failed in ``state/setup.json``; re-running resumes at the
  first unfinished step. Ctrl+C at any prompt is safe.
- A failure prints what failed, the request or command, and one suggested action.
- ``--answers answers.json --non-interactive`` runs the same steps without prompts.
- Secrets are never written to the state file or the exported answers file.
- Only the Python standard library is used, so the wizard runs on a plain Ubuntu host.
"""
from __future__ import annotations

import getpass
import json
import os
import re
import sys
import tempfile
import time
from argparse import Namespace
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
import urllib.request

from .api import ApiError, LocalApiClient, detect_api_base_url
from .prompts import PromptOption, PromptSession

STEP_ORDER = ["host", "deployment", "identity", "mail", "ai", "finalize", "admin", "backup", "done"]
STEP_TITLES = {
    "host": "Host check",
    "deployment": "Deployment",
    "identity": "Identity",
    "mail": "Mail and audit",
    "ai": "AI provider",
    "finalize": "Apply configuration",
    "admin": "Administrator",
    "backup": "Backups",
    "done": "Summary",
}

LOCAL_AI_PROVIDERS = ("openai_compatible", "ollama", "lm_studio")
AI_PRESETS = [
    ("disabled", "No AI (can be enabled later)", "PacketSafari runs without Agent and Copilot."),
    ("openai_compatible", "vLLM, SGLang or other OpenAI-compatible server", "Your own model server. Example: http://gpu01.example:8000/v1"),
    ("ollama", "Ollama", "Example: http://ollama.example:11434"),
    ("lm_studio", "LM Studio", "Example: http://lmstudio.example:1234/v1"),
    ("openai", "OpenAI (internet)", "https://api.openai.com/v1 with an API key"),
    ("openrouter", "OpenRouter (internet)", "https://openrouter.ai/api/v1 with an API key"),
]
AI_DEFAULT_URLS = {
    "openai_compatible": "http://127.0.0.1:8000/v1",
    "ollama": "http://127.0.0.1:11434",
    "lm_studio": "http://127.0.0.1:1234/v1",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
}
# Hosts the backend (Python set) or api (Go set) can reach without an egress approval
# (mirrors ai_egress_approval.py). "packet-gateway" is the engine service's old host name
# (a network alias for one release).
INTERNAL_HOSTS = {"localhost", "127.0.0.1", "::1", "backend", "worker", "app", "packet-engine",
                  "packet-gateway", "agent-stream-gateway"}
INTERNAL_SUFFIXES = (".svc.packetsafari.internal",)

AIRGAPPED_DEFAULTS = {
    "PACKETSAFARI_INTELLIGENCE_AUTO_UPDATE_ENABLED": False,
    "PACKETSAFARI_INTELLIGENCE_SPAMHAUS_DROP_ENABLED": False,
    "PACKETSAFARI_TLS_CERTIFICATE_PUBLIC_CT_ENRICHMENT_ENABLED": False,
    "PACKETSAFARI_FEATURE_BYO_OPENAI_API_KEY_ENABLED": False,
    "PACKETSAFARI_FEATURE_CODEX_CHATGPT_LOGIN_ENABLED": False,
    "PACKETSAFARI_FEATURE_SOCIAL_LOGIN_OAUTH_ENABLED": False,
}

CYAN, GREEN, YELLOW, RED, DIM, BOLD, RESET = "\x1b[36m", "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[1m", "\x1b[0m"
if "NO_COLOR" in os.environ:
    CYAN = GREEN = YELLOW = RED = DIM = BOLD = RESET = ""


class SetupError(RuntimeError):
    """A step failure with the three things an operator needs."""

    def __init__(self, what: str, *, command: str = "", suggestion: str = ""):
        super().__init__(what)
        self.what = what
        self.command = command
        self.suggestion = suggestion


@dataclass
class SetupContext:
    layout: object
    args: Namespace
    interactive: bool
    answers: dict = field(default_factory=dict)
    values: dict = field(default_factory=dict)       # draft env values (no secrets persisted)
    secrets: dict = field(default_factory=dict)      # in-memory only
    state: dict = field(default_factory=dict)
    client: LocalApiClient | None = None
    report: dict = field(default_factory=dict)

    @property
    def state_path(self) -> Path:
        return Path(self.layout.state_dir) / "setup.json"

    def save(self) -> None:
        payload = {
            "schemaVersion": 1,
            "steps": self.state.get("steps", {}),
            "values": {k: v for k, v in self.values.items() if k not in SECRET_KEYS},
            "report": self.report,
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def mark(self, step: str, status: str, error: str = "") -> None:
        steps = self.state.setdefault("steps", {})
        steps[step] = {"status": status, "error": error, "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        self.save()

    def done(self, step: str) -> bool:
        return (self.state.get("steps", {}).get(step) or {}).get("status") == "done"


SECRET_KEYS = {
    "OPENAI_API_KEY", "OPENROUTER_API_KEY", "PACKETSAFARI_MAIL_PASSWORD",
    "PACKETSAFARI_IDENTITY_OIDC_CLIENT_SECRET", "PACKETSAFARI_IDENTITY_SCIM_BEARER_TOKEN",
}


# ----------------------------------------------------------------------------- prompts

def _say(text: str = "") -> None:
    print(text, flush=True)


def _header(title: str, index: int, total: int) -> None:
    _say("")
    _say(f"{CYAN}{BOLD}◆  Step {index}/{total} · {title}{RESET}")


def _ok(text: str) -> None:
    _say(f"{GREEN}✓{RESET} {text}")


def _warn(text: str) -> None:
    _say(f"{YELLOW}!{RESET} {text}")


def ask_text(ctx: SetupContext, key: str, label: str, *, default: str = "", required: bool = False,
             validator=None, secret: bool = False) -> str:
    """Text answer from the answers file, else a prompt. Secrets are never echoed."""
    if key in ctx.answers:
        value = str(ctx.answers[key] or "")
    elif not ctx.interactive:
        if required and not default:
            raise SetupError(f"{label} is required.", suggestion=f"Add \"{key}\" to the answers file.")
        value = default
    else:
        while True:
            suffix = f" [{default}]" if default and not secret else ""
            if secret:
                value = getpass.getpass(f"  {label}{suffix}: ")
            else:
                value = input(f"  {label}{suffix}: ").strip()
            value = value or default
            if required and not value:
                _warn("A value is required.")
                continue
            if validator and value:
                problem = validator(value)
                if problem:
                    _warn(problem)
                    continue
            break
    if validator and value:
        problem = validator(value)
        if problem:
            raise SetupError(f"{label}: {problem}", suggestion=f"Correct \"{key}\" and run setup again.")
    return value


def ask_choice(ctx: SetupContext, key: str, label: str, options: list[tuple[str, str, str]], *, default: str) -> str:
    """One of several values. options = [(value, label, hint)]."""
    valid = [value for value, _l, _h in options]
    if key in ctx.answers:
        value = str(ctx.answers[key])
        if value not in valid:
            raise SetupError(f"{label}: \"{value}\" is not one of {', '.join(valid)}.", suggestion=f"Correct \"{key}\" in the answers file.")
        return value
    if not ctx.interactive:
        return default
    try:
        with PromptSession() as prompt:
            choice = prompt.select(
                label,
                [PromptOption(value, text, hint) for value, text, hint in options],
                initial=max(0, valid.index(default)) if default in valid else 0,
                allow_cancel=True,
            )
    except ValueError:
        # No usable terminal for the full-screen prompt; fall back to numbered input.
        _say(f"  {label}")
        for index, (value, text, _hint) in enumerate(options, 1):
            _say(f"    {index}. {text}" + ("  (default)" if value == default else ""))
        raw = input("  Choice: ").strip()
        choice = valid[int(raw) - 1] if raw.isdigit() and 1 <= int(raw) <= len(valid) else default
    if choice is None:
        raise KeyboardInterrupt
    _say(f"  {label}: {dict((v, t) for v, t, _ in options)[choice]}")
    return choice


def ask_bool(ctx: SetupContext, key: str, label: str, *, default: bool) -> bool:
    if key in ctx.answers:
        return str(ctx.answers[key]).strip().lower() in {"1", "true", "yes", "y", "on"}
    if not ctx.interactive:
        return default
    while True:
        raw = input(f"  {label} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        if not raw:
            return default
        if raw in {"y", "yes"}:
            return True
        if raw in {"n", "no"}:
            return False


def _valid_url(value: str) -> str | None:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return "Enter a full URL such as https://packetsafari.example or http://10.0.0.5:3000"
    return None


def _valid_email(value: str) -> str | None:
    return None if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value) else "Enter a valid email address."


# ----------------------------------------------------------------------------- steps

def step_host(ctx: SetupContext) -> None:
    from . import operations, storage as storage_contract

    report = operations.host_requirements_report(ctx.layout)
    host = report.get("host") or {}
    _say(f"  CPU {host.get('vcpus', '?')} vCPU · RAM {operations._gib_label(int(host.get('memoryBytes') or 0))} · {report.get('message')}")
    waive = bool(getattr(ctx.args, "ignore_host_requirements", False))
    waived: list[str] = []
    if not report.get("ok"):
        if not waive:
            raise SetupError(report.get("message") or "Host is below the supported floor.",
                             suggestion="Give the VM at least 4 vCPU and 16 GiB RAM, then run setup again "
                                        "(lab or proof of concept only: --ignore-host-requirements).")
        waived.append(str(report.get("message") or "host below the CPU/RAM floor"))
        _warn("Below the supported floor; continuing because of --ignore-host-requirements (not for production).")
    data_root = ctx.layout.data_root
    if data_root is not None:
        pre = storage_contract.preflight_data_root(data_root)
        _say(f"  Data root {data_root} · {pre['freeBytes'] / 1024**3:.0f} GiB free on {pre['mount'].get('mountPoint') or '?'} ({pre['mount'].get('fstype') or '?'})")
        for warning in pre["warnings"]:
            _warn(warning)
        if not pre["ok"]:
            if not waive:
                raise SetupError(" ".join(pre["errors"]), suggestion=f"Mount a larger disk at {data_root}, then run setup again "
                                                                    "(lab or proof of concept only: --ignore-host-requirements).")
            waived.append(" ".join(pre["errors"]))
            _warn("Data root below the free-space floor; continuing because of --ignore-host-requirements.")
    else:
        _say(f"  Data: Docker volumes (run `packetsafari-ops storage show` for details)")
    ctx.report["host"] = {"vcpus": host.get("vcpus"), "memoryBytes": host.get("memoryBytes"), "dataRoot": str(data_root or ""),
                          "requirementsWaived": waived}
    _ok("Host is suitable.")


def _connect(ctx: SetupContext) -> LocalApiClient:
    if ctx.client is None:
        explicit = getattr(ctx.args, "api_base_url_explicit", getattr(ctx.args, "api_base_url", None))
        base = detect_api_base_url(explicit, allow_netns=True)
        ctx.client = LocalApiClient(base)
    return ctx.client


def _wait_for_onboarding_api(ctx: SetupContext, *, timeout_seconds: int = 180) -> None:
    deadline = time.monotonic() + timeout_seconds
    last = ""
    while time.monotonic() < deadline:
        try:
            summary = _connect(ctx).health_summary()
            if summary.get("reachable") and summary.get("onboardingMode"):
                return
            if summary.get("reachable") and not summary.get("onboardingMode"):
                raise SetupError("The stack is not in onboarding mode; setup has already been finalized.",
                                 suggestion="Use `packetsafari-ops tui` → Configuration to change settings, or `packetsafari-ops iam` for accounts.")
            last = str(summary.get("error") or "not in onboarding mode")
        except ApiError as exc:
            last = str(exc)
        time.sleep(3)
        ctx.client = None
    raise SetupError(f"PacketSafari did not answer on the local API: {last}",
                     command="packetsafari-ops diagnostics logs --container packetsafari-backend",
                     suggestion="Check that the containers are running with `docker ps`, then run setup again.")


def _save_draft(ctx: SetupContext, values: dict) -> None:
    ctx.values.update(values)
    try:
        _connect(ctx).onboarding_save_draft(values)
    except ApiError as exc:
        raise SetupError(f"Saving the configuration draft failed: {exc}",
                         command="POST /api/v2/onprem/onboarding/draft",
                         suggestion="Check the backend log, then run setup again.") from exc
    ctx.save()


def _check_plain_http_port(url: str) -> None:
    """Without TLS the frontend serves http on port 3000. Another plain-http port only works behind the operator's own
    proxy, so accept it only when it answers; otherwise the readiness wait fails two steps later with 'connection
    refused' (gaia drill 3 Dec 2026)."""
    parts = urlsplit(url)
    if parts.scheme != "http" or (parts.port or 80) == 3000:
        return
    try:
        with urllib.request.urlopen(f"{url}/runtime-config.json", timeout=3) as response:
            if response.status < 500:
                return
    except (OSError, ValueError):
        pass
    raise SetupError(f"{url} does not answer. Without TLS PacketSafari serves http on port 3000.",
                     suggestion=f"Use http://{parts.hostname}:3000 now and run `sudo packetsafari-ops tls enable` after setup, "
                                "or put your own proxy in front first.")


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
WEB_ACCESS = [
    ("self-signed", "HTTPS, certificate made on this host", "Works at once; browsers warn until you install yours: `packetsafari-ops tls enable --mode files`."),
    ("files", "HTTPS with my certificate files", "PEM certificate (with chain) and key from your CA."),
    ("acme", "HTTPS from Let's Encrypt or an internal ACME server", "Needs a DNS record and port 80 reachable."),
    ("loopback", "Plain HTTP on this host only", "For a TLS reverse proxy of your own on this host."),
    ("http-all", "Plain HTTP on the network (labs only)", "No TLS, no secure cookies; doctor shows it yellow."),
]


def _ask_web_access(ctx: SetupContext) -> str:
    """Host name + how browsers reach the server. Default: HTTPS with a self-made certificate (secure from the first
    minute, nothing to type). Older answers files with public_url/http_bind keep working."""
    if "public_url" in ctx.answers and "web_access" not in ctx.answers:
        url = ask_text(ctx, "public_url", "Public URL", required=True, validator=_valid_url).rstrip("/")
        _check_plain_http_port(url)
        ctx.report["plainHttpBind"] = _decide_plain_http_bind(ctx, url)
        return url
    host = ask_text(ctx, "hostname", "Host name users type in the browser", default=_default_hostname().lower(), required=True,
                    validator=lambda v: None if _HOSTNAME_RE.match(v.lower()) else "Enter a host name such as packetsafari.example.org").lower()
    web = ask_choice(ctx, "web_access", "How do browsers reach PacketSafari?", WEB_ACCESS, default="self-signed")
    tls: dict = {"mode": web, "hostname": host}
    if web == "files":
        tls["cert"] = ask_text(ctx, "tls_cert", "Certificate file (PEM, chain included)", required=True,
                               validator=lambda v: None if Path(v).expanduser().is_file() else "File not found.")
        tls["key"] = ask_text(ctx, "tls_key", "Private key file (PEM, no passphrase)", required=True,
                              validator=lambda v: None if Path(v).expanduser().is_file() else "File not found.")
    elif web == "acme":
        tls["email"] = ask_text(ctx, "acme_email", "Email for expiry warnings", required=True, validator=_valid_email)
        if not ask_bool(ctx, "acme_accept_tos", "Accept the certificate authority's terms (letsencrypt.org/repository)?", default=False):
            raise SetupError("ACME needs the terms accepted.", suggestion="Choose another web access option, or accept the terms.")
    if web in ("self-signed", "files", "acme"):
        ctx.report["tls"] = tls
        ctx.report["plainHttpBind"] = "tls"
        return f"https://{host}"
    ctx.report.pop("tls", None)
    if web == "loopback":
        ctx.report["plainHttpBind"] = "loopback"
        return ask_text(ctx, "public_url", "Public URL of your own proxy", default=f"https://{host}", required=True,
                        validator=_valid_url).rstrip("/")
    _warn("Plain HTTP on all addresses (lab choice, recorded; doctor shows it yellow).")
    ctx.report["plainHttpBind"] = "all"
    return f"http://{host}:3000"


def step_deployment(ctx: SetupContext) -> None:
    from . import operations

    _wait_for_onboarding_api(ctx)
    current_policy = str(ctx.values.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "").strip()
    if not current_policy:
        env = operations.parse_env_file(ctx.layout.runtime_env_path) if ctx.layout.runtime_env_path.exists() else {}
        current_policy = str(env.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "connected")
    url = _ask_web_access(ctx)
    policy = ask_choice(ctx, "connectivity_policy", "How is this server connected?", [
        ("airgapped", "Air-gapped (no internet, ever)", "Internet features are turned off. Updates come from signed bundles."),
        ("restricted", "Restricted (internet only through approved hosts)", "Outbound traffic is allowed to approved hosts only."),
        ("connected", "Connected", "Outbound traffic to approved destinations such as the AI provider and feeds."),
    ], default=current_policy if current_policy in {"airgapped", "restricted", "connected"} else "connected")
    values: dict = {
        "APP_BASE_URL": url,
        "PACKETSAFARI_PUBLIC_BASE_URL": url,
        "PACKETSAFARI_AUTH_COOKIE_SECURE": url.startswith("https://"),
        "PACKETSAFARI_CONNECTIVITY_POLICY": policy,
    }
    if policy == "airgapped":
        values.update(AIRGAPPED_DEFAULTS)
    proxy_url = ""
    if policy != "airgapped":
        if ask_bool(ctx, "use_corporate_proxy", "Does outbound traffic go through a corporate proxy (Zscaler or similar)?", default=bool(ctx.answers.get("corporate_proxy_url"))):
            proxy_url = ask_text(ctx, "corporate_proxy_url", "Proxy URL (http://proxy.example:8080)", required=True, validator=_valid_url)
    _save_draft(ctx, values)
    if proxy_url:
        operations.configure_upstream_proxy(Namespace(
            runtime_root=ctx.args.runtime_root, container_runtime_root=ctx.args.container_runtime_root,
            proxy_url=proxy_url, http_proxy="", https_proxy="", no_proxy="localhost,127.0.0.1,::1", clear=False, restart=True,
        ))
        _ok(f"Corporate proxy set: {proxy_url}")
    if not url.startswith("https://"):
        _warn("Plain HTTP: passkeys and secure cookies are off. For production run `sudo packetsafari-ops tls enable` "
              "after setup (see `packetsafari-ops tls --help`), or put your own TLS proxy in front.")
    _ok(f"Public URL {url} · policy {policy}")


LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _decide_plain_http_bind(ctx: SetupContext, url: str) -> str:
    """D39: plain HTTP is bound to loopback unless the operator records the lab choice "all addresses".

    https URL -> "tls" (port 3000 goes to loopback when `tls enable` runs). http://localhost -> "loopback".
    http on a network name -> needs answer http_bind=all (prompt: explicit yes); doctor then shows it yellow."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        return "tls"
    if (parts.hostname or "").lower() in LOOPBACK_HOSTS:
        return "loopback"
    answer = str(ctx.answers.get("http_bind") or "").strip().lower()
    if answer == "all" or (not answer and ctx.interactive and ask_bool(
            ctx, "http_bind_all", "Plain HTTP on the network is for labs and tests only (no TLS, no secure cookies). "
            "Serve it on all addresses here?", default=False)):
        _warn("Plain HTTP on all addresses (lab choice, recorded; doctor shows it yellow).")
        return "all"
    raise SetupError(f"{url} is plain HTTP on the network; PacketSafari binds plain HTTP to this host only by default.",
                     suggestion="Use an https:// URL and run `sudo packetsafari-ops tls enable` after setup, or record the "
                                "lab choice with answer http_bind=all.")


def apply_plain_http_bind(layout, bind: str) -> None:
    """Write the bind decision into runtime.env (after finalize, which rewrites the file), keeping owner and mode."""
    from .envfile import parse_env_file, write_env_file

    if bind not in {"loopback", "all"}:
        return
    path = layout.runtime_env_path
    st = path.stat()
    env = parse_env_file(path)
    env["PACKETSAFARI_PLAIN_HTTP_BIND"] = bind
    if bind == "loopback":
        env["PACKETSAFARI_FRONTEND_PUBLISH"] = "127.0.0.1:3000"
    else:
        env.pop("PACKETSAFARI_FRONTEND_PUBLISH", None)  # template default: port 3000 on all addresses
    write_env_file(path, env)
    os.chown(path, st.st_uid, st.st_gid)
    os.chmod(path, st.st_mode & 0o777)


def _default_hostname() -> str:
    """The host's own name: the FQDN when it is a real name, else the short host name (never a reverse-DNS
    *.arpa name or localhost.localdomain)."""
    import socket
    try:
        short = socket.gethostname()
        fqdn = socket.getfqdn()
    except OSError:
        return "localhost"
    if fqdn and "." in fqdn and not fqdn.endswith(".arpa") and not fqdn.startswith("localhost") and fqdn.split(".")[0] == short.split(".")[0]:
        return fqdn
    return short or "localhost"


def step_identity(ctx: SetupContext) -> None:
    mode = ask_choice(ctx, "identity_mode", "How do users sign in?", [
        ("local", "Local accounts", "Administrators create users in PacketSafari. No external dependency."),
        ("oidc", "OpenID Connect (Entra ID, Keycloak, Okta…)", "Users sign in through your identity provider."),
        ("saml", "SAML 2.0", "Users sign in through your SAML identity provider."),
    ], default="local")
    values: dict = {"PACKETSAFARI_IDENTITY_LOCAL_LOGIN_ENABLED": True, "PACKETSAFARI_IDENTITY_SSO_ENABLED": mode != "local"}
    if mode == "oidc":
        values.update({
            "PACKETSAFARI_IDENTITY_SSO_PROTOCOL": "oidc",
            "PACKETSAFARI_IDENTITY_SSO_PROVIDER_NAME": ask_text(ctx, "sso_provider_name", "Button label", default="Organization SSO"),
            "PACKETSAFARI_IDENTITY_OIDC_ISSUER_URL": ask_text(ctx, "oidc_issuer_url", "Issuer URL", required=True, validator=_valid_url),
            "PACKETSAFARI_IDENTITY_OIDC_CLIENT_ID": ask_text(ctx, "oidc_client_id", "Client ID", required=True),
            "PACKETSAFARI_IDENTITY_OIDC_CLIENT_SECRET": ask_text(ctx, "oidc_client_secret", "Client secret", required=True, secret=True),
            "PACKETSAFARI_IDENTITY_OIDC_REDIRECT_URI": ask_text(ctx, "oidc_redirect_uri", "Redirect URI",
                                                                default=f"{ctx.values.get('APP_BASE_URL', '')}/api/v2/auth/oidc/callback"),
        })
    elif mode == "saml":
        values.update({
            "PACKETSAFARI_IDENTITY_SSO_PROTOCOL": "saml",
            "PACKETSAFARI_IDENTITY_SSO_PROVIDER_NAME": ask_text(ctx, "sso_provider_name", "Button label", default="Organization SSO"),
            "PACKETSAFARI_IDENTITY_SAML_METADATA_URL": ask_text(ctx, "saml_metadata_url", "IdP metadata URL", required=True, validator=_valid_url),
            "PACKETSAFARI_IDENTITY_SAML_SP_ENTITY_ID": ask_text(ctx, "saml_sp_entity_id", "SP entity ID", default=str(ctx.values.get("APP_BASE_URL", ""))),
            "PACKETSAFARI_IDENTITY_SAML_ACS_URL": ask_text(ctx, "saml_acs_url", "ACS URL",
                                                           default=f"{ctx.values.get('APP_BASE_URL', '')}/api/v2/auth/saml/acs"),
            "PACKETSAFARI_IDENTITY_SAML_IDP_CERTIFICATE_SHA256": ask_text(ctx, "saml_idp_cert_sha256", "IdP certificate SHA-256", required=True),
        })
    _save_draft(ctx, values)
    url = str(values.get("PACKETSAFARI_IDENTITY_OIDC_ISSUER_URL") or values.get("PACKETSAFARI_IDENTITY_SAML_METADATA_URL") or "")
    if url and _host_needs_approval(url):
        from . import operations
        try:
            result = operations.sync_identity_egress(ctx.args, [url], approved_by="packetsafari-ops setup")
        except Exception as exc:
            raise SetupError(f"Approving outbound access to the identity provider failed: {exc}",
                             command=operations.IDENTITY_SYNC_COMMAND,
                             suggestion="Check the URL. Loopback, metadata and link-local addresses are refused.") from exc
        hosts = [*result.get("approved", []), *result.get("alreadyApproved", [])]
        _ok("Outbound access through the egress proxy: " + (", ".join(hosts) or "nothing to approve"))
        if mode == "oidc" and (result.get("discovery") or {}).get("status") != "checked":
            _warn("The OIDC discovery document was not read through the proxy yet; JWKS and token hosts on other "
                  f"hostnames are approved by `{operations.IDENTITY_SYNC_COMMAND}` once the stack runs (`packetsafari-ops doctor` checks it).")
    _ok({"local": "Local accounts", "oidc": "OpenID Connect", "saml": "SAML"}[mode])


def step_mail(ctx: SetupContext) -> None:
    use_mail = ask_choice(ctx, "mail_mode", "Send email notifications and report links?", [
        ("none", "No email", "Reports are read in the browser. Password resets are done by an administrator."),
        ("smtp", "SMTP server", "Notification emails through your mail relay."),
    ], default="none")
    values: dict = {}
    if use_mail == "smtp":
        values.update({
            "PACKETSAFARI_MAIL_SERVER": ask_text(ctx, "smtp_server", "SMTP server", required=True),
            "PACKETSAFARI_MAIL_PORT": int(ask_text(ctx, "smtp_port", "SMTP port", default="587", validator=lambda v: None if v.isdigit() else "Enter a port number.")),
            "PACKETSAFARI_MAIL_USE_TLS": ask_bool(ctx, "smtp_tls", "Use STARTTLS?", default=True),
            "PACKETSAFARI_MAIL_DEFAULT_SENDER": ask_text(ctx, "smtp_sender", "Sender address", required=True, validator=_valid_email),
            "PACKETSAFARI_MAIL_USERNAME": ask_text(ctx, "smtp_username", "SMTP username (empty for none)"),
        })
        if values["PACKETSAFARI_MAIL_USERNAME"]:
            values["PACKETSAFARI_MAIL_PASSWORD"] = ask_text(ctx, "smtp_password", "SMTP password", secret=True)
    else:
        values.update({"PACKETSAFARI_MAIL_SERVER": "", "PACKETSAFARI_MAIL_DEFAULT_SENDER": "", "PACKETSAFARI_MAIL_USERNAME": ""})
    forward = ask_choice(ctx, "audit_forwarder", "Forward security audit logs to a SIEM?", [
        ("none", "Keep them on this host (journald, JSON)", "Collect them later with your log agent."),
        ("syslog", "Syslog", ""), ("splunk", "Splunk", ""), ("elasticsearch", "Elasticsearch", ""),
        ("opensearch", "OpenSearch", ""), ("loki", "Loki", ""),
    ], default="none")
    values.update({
        "AUDIT_LOG_ENABLED": True, "AUDIT_LOG_PERSIST": True,
        "AUDIT_FORWARDING_MODE": "stdout_json" if forward == "none" else "forwarder_profile",
        "AUDIT_FORWARDER_TYPE": forward,
    })
    _save_draft(ctx, values)
    _ok("Mail " + ("configured" if use_mail == "smtp" else "off") + " · audit log " + ("forwarded to " + forward if forward != "none" else "kept locally"))


def _host_needs_approval(base_url: str) -> bool:
    host = (urlsplit(base_url).hostname or "").lower()
    return bool(host) and host not in INTERNAL_HOSTS and not any(host.endswith(s) for s in INTERNAL_SUFFIXES)


def approve_ai_host(ctx_or_args, base_url: str) -> dict:
    """Approve the AI endpoint host for egress and restart Iron Proxy if it runs."""
    from . import operations

    args = ctx_or_args.args if isinstance(ctx_or_args, SetupContext) else ctx_or_args
    return operations.operate_intelligence_egress(Namespace(
        runtime_root=args.runtime_root, container_runtime_root=args.container_runtime_root,
        action="approve-ai-host", url=base_url, organization_id="", approved_by="packetsafari-ops setup", notes="setup wizard",
    ))


def step_ai(ctx: SetupContext) -> None:
    policy = str(ctx.values.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "connected")
    presets = [p for p in AI_PRESETS if policy != "airgapped" or p[0] in ("disabled", *LOCAL_AI_PROVIDERS)]
    while True:
        preset = ask_choice(ctx, "ai_provider", "Which AI model server will PacketSafari use?", presets, default="disabled")
        if preset == "disabled":
            _save_draft(ctx, {"PACKETSAFARI_FEATURE_DISABLE_ALL_AI": True})
            _ok("AI is off. Enable it later under Admin → AI settings.")
            return
        base_url = ask_text(ctx, "ai_base_url", "Model server URL", default=AI_DEFAULT_URLS[preset], required=True, validator=_valid_url).rstrip("/")
        api_key = ask_text(ctx, "ai_api_key", "API key (empty if the server needs none)", secret=True)
        default_model = ask_text(ctx, "ai_default_model", "Default model ID (empty to pick after discovery)")
        trust = ask_choice(ctx, "ai_trust", "Who runs this model server?", [
            ("internal", "We do, on our own network", "The model gets full packet detail. A team can still turn privacy mode on."),
            ("contracted", "A provider under a data agreement", "The model gets full packet detail. A team can still turn privacy mode on."),
            ("external", "Another provider", "Privacy mode is always on: the model gets stand-ins for identities and no payload."),
        ], default="internal" if preset in LOCAL_AI_PROVIDERS else "external")
        key_env = "OPENROUTER_API_KEY" if preset == "openrouter" else "OPENAI_API_KEY"
        values: dict = {
            "PACKETSAFARI_FEATURE_DISABLE_ALL_AI": False,
            "PACKETSAFARI_AI_PROVIDER_TYPE": preset,
            "PACKETSAFARI_AI_PROVIDER_AUTH_MODE": "environment",
            "PACKETSAFARI_AI_PROVIDER_BASE_URL": base_url,
            "PACKETSAFARI_AI_PROVIDER_ENV_VAR_NAME": key_env,
            "PACKETSAFARI_AI_PROVIDER_DEFAULT_MODEL": default_model,
            "PACKETSAFARI_AI_PROVIDER_TRUST": trust,
        }
        if api_key:
            values[key_env] = api_key
            ctx.secrets[key_env] = api_key
        _save_draft(ctx, values)
        if _host_needs_approval(base_url):
            try:
                result = approve_ai_host(ctx, base_url)
                _ok(f"Outbound access approved for {urlsplit(base_url).hostname}" + (" · proxy restarted" if result.get("restarted") else ""))
            except Exception as exc:
                raise SetupError(f"Approving outbound access failed: {exc}",
                                 command=f"packetsafari-ops egress approve-ai-host --url {base_url}",
                                 suggestion="Check the URL. Loopback, metadata and link-local addresses are refused.") from exc
        _say("  Testing the connection…")
        try:
            test = _connect(ctx).onboarding_ai_test(values, api_key=api_key)
        except ApiError as exc:
            test = {"data": {"ok": False, "error": str(exc)}}
        data = test.get("data") or {}
        if data.get("ok"):
            models = data.get("models") or []
            _ok(f"Connected to {base_url} · {len(models)} model(s)" + (": " + ", ".join(models[:5]) + ("…" if len(models) > 5 else "") if models else ""))
            ctx.report["ai"] = {"baseUrl": base_url, "providerType": preset, "modelCount": len(models), "models": models[:10]}
            return
        _warn(f"Connection failed: {data.get('error') or 'no answer'}")
        if not ctx.interactive:
            raise SetupError(f"AI endpoint test failed for {base_url}: {data.get('error') or 'no answer'}",
                             command="POST /api/v2/onprem/onboarding/ai-test",
                             suggestion="Check that the model server is running and reachable from this host, then run setup again.")
        retry = ask_choice(ctx, "_ai_retry", "What now?", [
            ("retry", "Change the settings and test again", ""),
            ("continue", "Keep these settings and continue", "You can fix the endpoint later under Admin → AI settings."),
            ("disable", "Turn AI off for now", ""),
        ], default="retry")
        if retry == "continue":
            ctx.report["ai"] = {"baseUrl": base_url, "providerType": preset, "modelCount": 0, "error": data.get("error")}
            return
        if retry == "disable":
            _save_draft(ctx, {"PACKETSAFARI_FEATURE_DISABLE_ALL_AI": True})
            _ok("AI is off.")
            return
        for key in ("ai_provider", "ai_base_url", "ai_api_key", "ai_default_model"):
            ctx.answers.pop(key, None)


def step_finalize(ctx: SetupContext) -> None:
    from . import operations

    client = _connect(ctx)
    values = {**{k: v for k, v in ctx.values.items()}, **ctx.secrets}
    # Resume after a finalize whose restart or readiness wait failed: onboarding is already off, so validate/finalize
    # would be refused (403); continue with the restart and the readiness wait (gaia drill 3 Dec 2026).
    summary = client.health_summary()
    state_mode = str((operations._read_json(ctx.layout.deployment_state_path, {}).get("deployment") or {}).get("mode") or "")
    if summary.get("reachable") and not summary.get("onboardingMode") and state_mode == "normal":
        _ok("Configuration was already applied; continuing with the restart.")
        _restart_and_wait(ctx)
        return
    try:
        check = client.onboarding_validate(values).get("data") or {}
    except ApiError as exc:
        raise SetupError(f"Validation failed: {exc}", command="POST /api/v2/onprem/onboarding/validate") from exc
    missing = check.get("missingKeys") or []
    connectivity = check.get("connectivity") or {}
    if missing:
        raise SetupError("Required settings are missing: " + ", ".join(missing),
                         suggestion="Run setup again; the step that owns the setting will ask for it.")
    if connectivity.get("status") not in (None, "ok"):
        raise SetupError("The settings violate the connectivity policy: " + json.dumps(connectivity.get("violations") or connectivity),
                         suggestion="Choose a local AI server for air-gapped hosts, or change the policy in the Deployment step.")
    license_info = check.get("license") or {}
    if license_info and not license_info.get("valid"):
        raise SetupError("The license token is missing or invalid.",
                         command="packetsafari-ops status --json",
                         suggestion="Install again with --license <file>, or ask PacketSafari for a new token.")
    try:
        client.onboarding_finalize(values)
    except ApiError as exc:
        raise SetupError(f"Applying the configuration failed: {exc}", command="POST /api/v2/onprem/onboarding/finalize") from exc
    _ok("Configuration written. Restarting PacketSafari…")
    _restart_and_wait(ctx)


def _restart_and_wait(ctx: SetupContext) -> None:
    from . import operations

    bind = str(ctx.report.get("plainHttpBind") or "")
    if bind:
        apply_plain_http_bind(ctx.layout, bind)
    tls_choice = ctx.report.get("tls") or {}
    if tls_choice:
        from . import tls as tls_commands
        try:
            result = tls_commands.enable(ctx.layout, mode=tls_choice["mode"], hostname=tls_choice["hostname"],
                                         cert=tls_choice.get("cert", ""), key=tls_choice.get("key", ""),
                                         email=tls_choice.get("email", ""), accept_tos=tls_choice["mode"] == "acme",
                                         restart=None, say=lambda _t: None)
        except tls_commands.TlsError as exc:
            raise SetupError(f"HTTPS could not be configured: {exc}", command="packetsafari-ops tls enable",
                             suggestion=exc.hint or "Fix the certificate input, then run setup again.") from exc
        ctx.report["tlsResult"] = {"publicUrl": result["publicUrl"], "selfSigned": bool(result.get("selfSigned"))}
    operations.grant_app_state_files(ctx.layout)
    try:
        operations.docker_compose_up(ctx.layout, pull_policy="never")
    except Exception as exc:
        raise SetupError(f"Restart failed: {exc}", command="docker compose up -d",
                         suggestion="Run `packetsafari-ops diagnostics restart`, then run setup again.") from exc
    doctor_args = Namespace(runtime_root=ctx.args.runtime_root, container_runtime_root=ctx.args.container_runtime_root,
                            profile="onprem", manifest=None, api_base_url=getattr(ctx.args, "api_base_url", None))
    try:
        payload = operations.wait_for_doctor_ok(doctor_args, timeout_seconds=300)
    except Exception as exc:
        raise SetupError(f"PacketSafari did not become ready: {exc}", command="packetsafari-ops doctor",
                         suggestion="Look at `packetsafari-ops diagnostics logs`, fix the cause, then run setup again.") from exc
    ctx.report["doctor"] = {str(c.get("name")): bool(c.get("ok")) for c in payload.get("checks") or [] if isinstance(c, dict)}
    ctx.client = None
    _ok("PacketSafari is running and ready.")


def step_admin(ctx: SetupContext) -> None:
    from . import operations

    email = ask_text(ctx, "admin_email", "Administrator email", required=True, validator=_valid_email)
    username = ask_text(ctx, "admin_username", "Administrator username", default="admin")
    if "admin_password" in ctx.answers:
        password = str(ctx.answers["admin_password"])
    elif not ctx.interactive:
        raise SetupError("Administrator password is required.", suggestion="Add \"admin_password\" to the answers file (delete the file afterwards).")
    else:
        while True:
            password = getpass.getpass("  Administrator password (13+ characters): ")
            if len(password) <= 12:
                _warn("Use at least 13 characters.")
                continue
            if getpass.getpass("  Repeat password: ") != password:
                _warn("The passwords differ.")
                continue
            break
    tmp_dir = Path(ctx.layout.tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="setup-admin-", dir=tmp_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(password + "\n")
        os.chmod(tmp_path, 0o600)
        out_path = tmp_dir / "setup-admin-result.json"
        go = operations._runs_go_set(ctx.layout)
        if go:
            # Go set: the app binary's own subcommand (no shell or Python in the image); same JSON result.
            service = operations.active_runtime_service(ctx.layout, "app")
            command = ["/packetsafari-api", "create-admin", "-email", email, "-username", username, "-password-stdin"]
            manual = f"docker exec -it packetsafari-app /packetsafari-api create-admin -email {email}"
        else:
            service = operations.active_backend_service(ctx.layout)
            command = ["python3", "/app/scripts/create_initial_admin.py", "--email", email, "--username", username, "--password-stdin"]
            manual = f"docker exec -it packetsafari-backend python3 /app/scripts/create_initial_admin.py --email {email}"
        try:
            # exec-ok: Go set runs /packetsafari-api create-admin (command above); Python set python3
            operations.docker_compose_exec(ctx.layout, service, command, stdin_path=tmp_path, stdout_path=out_path)
            result = json.loads(out_path.read_text(encoding="utf-8") or "{}")
        except Exception as exc:
            result = {}
            try:
                result = json.loads(out_path.read_text(encoding="utf-8") or "{}")
            except Exception:
                pass
            if result.get("reason") != "admin_exists":
                raise SetupError(f"Creating the administrator failed: {exc}",
                                 command=manual,
                                 suggestion="Run that command by hand, then run setup again.") from exc
        finally:
            out_path.unlink(missing_ok=True)
    finally:
        tmp_path.unlink(missing_ok=True)
    if result.get("reason") == "admin_exists":
        _ok("An administrator already exists; nothing to do.")
    else:
        _ok(f"Administrator {email} created.")
    ctx.report["admin"] = {"email": email, "username": username}


def step_backup(ctx: SetupContext) -> None:
    from . import offsite_backup

    if ask_bool(ctx, "local_backup", "Back up this server every night at 02:30, keeping 7 (pauses the app ~20 s)?", default=True):
        try:
            result = offsite_backup.schedule_local(ctx.layout)
        except Exception as exc:
            raise SetupError(f"Scheduling the nightly backup failed: {exc}", command="packetsafari-ops backup schedule",
                             suggestion="Run that command after setup, or answer no here.") from exc
        ctx.report["backup"] = {"time": result["time"], "keep": result["keep"]}
        _ok(f"Nightly local backup at {result['time']}, keeping {result['keep']} · off-site: `packetsafari-ops backup offsite setup`")
    else:
        ctx.report["backup"] = {}
        _warn("No scheduled backup. Run `packetsafari-ops backup` yourself, or `packetsafari-ops backup schedule` later.")


def step_done(ctx: SetupContext) -> None:
    doctor = ctx.report.get("doctor") or {}
    ai = ctx.report.get("ai") or {}
    admin = ctx.report.get("admin") or {}
    url = str(ctx.values.get("APP_BASE_URL") or "")
    _say("")
    _say(f"{BOLD}Setup complete{RESET}")
    for name, ok in doctor.items():
        _say(f"  {GREEN + '✓' if ok else RED + '✗'}{RESET} {name.replace('_', ' ')}")
    if ai.get("baseUrl"):
        _say(f"  {GREEN + '✓' if ai.get('modelCount') else YELLOW + '!'}{RESET} AI endpoint {ai['baseUrl']} · {ai.get('modelCount', 0)} model(s)")
        if ai.get("modelCount"):
            _say("    Next: Admin → AI settings → select the model → Qualify selected model.")
    else:
        _say(f"  {DIM}·{RESET} AI off")
    if admin:
        _say(f"  {GREEN}✓{RESET} Administrator {admin.get('email')}")
    data_root = ctx.layout.data_root
    tls_result = ctx.report.get("tlsResult") or {}
    backup = ctx.report.get("backup") or {}
    url = str(tls_result.get("publicUrl") or url)
    _say("")
    _say(f"  Data: {data_root or 'Docker volumes'} · Backups: {ctx.layout.backup_dir}"
         + (f" (nightly {backup['time']}, keep {backup['keep']})" if backup else " (none scheduled)"))
    _say("  Logs: journald, 7 days or 2 GB · Audit log: on")
    if tls_result.get("selfSigned"):
        _say("  HTTPS: certificate made on this host; browsers warn until you install yours "
             "(`sudo packetsafari-ops tls enable --mode files --hostname … --cert … --key …`).")
    answers_path = ctx.layout.state_dir / "setup-answers.json"
    try:
        export_answers(ctx, str(answers_path))
        os.chmod(answers_path, 0o600)
        _say(f"  Answers (no secrets) saved to {answers_path}: `setup --answers` repeats this install.")
    except OSError:
        pass
    _say(f"  Open {BOLD}{url}{RESET} and sign in.")
    _say("")


STEP_FUNCTIONS = {
    "host": step_host, "deployment": step_deployment, "identity": step_identity, "mail": step_mail,
    "ai": step_ai, "finalize": step_finalize, "admin": step_admin, "backup": step_backup, "done": step_done,
}


# ----------------------------------------------------------------------------- driver

def _load_answers(path: str) -> dict:
    if not path:
        return {}
    try:
        payload = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SetupError(f"Cannot read answers file {path}: {exc}", suggestion="Export one with `packetsafari-ops setup --export-answers answers.json`.") from exc
    if not isinstance(payload, dict):
        raise SetupError("The answers file must be a JSON object.")
    return payload


def export_answers(ctx: SetupContext, path: str) -> None:
    """Non-secret answers in the form `--answers` accepts. Secrets are left blank."""
    values = ctx.values
    tls = ctx.report.get("tls") or {}
    bind = str(ctx.report.get("plainHttpBind") or "")
    web = tls.get("mode") or {"loopback": "loopback", "all": "http-all"}.get(bind, "")
    host = tls.get("hostname") or (urlsplit(str(values.get("APP_BASE_URL", ""))).hostname or "")
    answers = {
        **({"hostname": host, "web_access": web} if web else {}),
        **({"tls_cert": tls.get("cert", ""), "tls_key": tls.get("key", "")} if web == "files" else {}),
        **({"acme_email": tls.get("email", ""), "acme_accept_tos": True} if web == "acme" else {}),
        **({"public_url": values.get("APP_BASE_URL", "")} if web in ("loopback", "") else {}),
        "local_backup": bool(ctx.report.get("backup")),
        "connectivity_policy": values.get("PACKETSAFARI_CONNECTIVITY_POLICY", "connected"),
        "identity_mode": "oidc" if values.get("PACKETSAFARI_IDENTITY_SSO_ENABLED") and values.get("PACKETSAFARI_IDENTITY_SSO_PROTOCOL") == "oidc"
        else "saml" if values.get("PACKETSAFARI_IDENTITY_SSO_ENABLED") else "local",
        "mail_mode": "smtp" if values.get("PACKETSAFARI_MAIL_SERVER") else "none",
        "smtp_server": values.get("PACKETSAFARI_MAIL_SERVER", ""),
        "smtp_port": str(values.get("PACKETSAFARI_MAIL_PORT", "587")),
        "smtp_sender": values.get("PACKETSAFARI_MAIL_DEFAULT_SENDER", ""),
        "smtp_username": values.get("PACKETSAFARI_MAIL_USERNAME", ""),
        "smtp_password": "",
        "audit_forwarder": values.get("AUDIT_FORWARDER_TYPE", "none"),
        "ai_provider": "disabled" if values.get("PACKETSAFARI_FEATURE_DISABLE_ALL_AI") else values.get("PACKETSAFARI_AI_PROVIDER_TYPE", "disabled"),
        "ai_base_url": values.get("PACKETSAFARI_AI_PROVIDER_BASE_URL", ""),
        "ai_api_key": "",
        "ai_default_model": values.get("PACKETSAFARI_AI_PROVIDER_DEFAULT_MODEL", ""),
        "admin_email": (ctx.report.get("admin") or {}).get("email", ""),
        "admin_username": (ctx.report.get("admin") or {}).get("username", "admin"),
        "admin_password": "",
    }
    Path(path).expanduser().write_text(json.dumps(answers, indent=2) + "\n", encoding="utf-8")


def _print_failure(step: str, exc: SetupError) -> None:
    _say("")
    _say(f"{RED}{BOLD}✗ {STEP_TITLES.get(step, step)} failed{RESET}")
    _say(f"  What failed:  {exc.what}")
    if exc.command:
        _say(f"  Command:      {exc.command}")
    if exc.suggestion:
        _say(f"  Try:          {exc.suggestion}")
    _say(f"  Then run {BOLD}sudo packetsafari-ops setup{RESET} again; it continues from this step.")
    _say("")


def run_setup(args: Namespace) -> int:
    from . import operations

    layout = operations.runtime_layout(args.runtime_root, args.container_runtime_root)
    if not operations.supports_onprem_host_actions(layout):
        print("Setup runs on managed on-prem hosts (runtime root /opt/packetsafari).", file=sys.stderr)
        return 1
    interactive = bool(sys.stdin.isatty() and sys.stdout.isatty()) and not bool(getattr(args, "non_interactive", False))
    ctx = SetupContext(layout=layout, args=args, interactive=interactive)
    try:
        ctx.answers = _load_answers(str(getattr(args, "answers", "") or ""))
    except SetupError as exc:
        _print_failure("host", exc)
        return 1
    if ctx.state_path.exists():
        try:
            saved = json.loads(ctx.state_path.read_text(encoding="utf-8"))
            ctx.state = {"steps": saved.get("steps") or {}}
            ctx.values = dict(saved.get("values") or {})
            ctx.report = dict(saved.get("report") or {})
        except (OSError, ValueError):
            ctx.state = {}
    if getattr(args, "export_answers", ""):
        export_answers(ctx, str(args.export_answers))
        print(f"Answers written to {args.export_answers} (secrets blank).")
        return 0
    if getattr(args, "restart", False):
        ctx.state = {}
        ctx.report = {}
    steps = [s for s in STEP_ORDER]
    total = len(steps)
    _say(f"{BOLD}PacketSafari setup{RESET}  {DIM}· Ctrl+C stops; run again to continue{RESET}")
    for index, step in enumerate(steps, 1):
        if ctx.done(step) and step != "done":
            _say(f"{DIM}◇  Step {index}/{total} · {STEP_TITLES[step]} · done{RESET}")
            continue
        _header(STEP_TITLES[step], index, total)
        try:
            STEP_FUNCTIONS[step](ctx)
        except KeyboardInterrupt:
            _say("")
            _say(f"{YELLOW}Stopped. Run `sudo packetsafari-ops setup` to continue from {STEP_TITLES[step]}.{RESET}")
            return 130
        except SetupError as exc:
            ctx.mark(step, "failed", exc.what)
            _print_failure(step, exc)
            return 1
        except Exception as exc:  # unexpected: still give the operator a next action
            ctx.mark(step, "failed", str(exc))
            _print_failure(step, SetupError(str(exc), suggestion="Check `packetsafari-ops diagnostics logs` and run setup again."))
            return 1
        ctx.mark(step, "done")
    return 0
