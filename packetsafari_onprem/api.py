from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from urllib.parse import urlsplit
from urllib import error, request


class ApiError(RuntimeError):
    pass


DEFAULT_BASE_URLS = (
    "http://127.0.0.1:3000",
    "http://127.0.0.1:80",
    "http://127.0.0.1:8080",
    "http://localhost:3000",
    "http://localhost:80",
    "http://localhost:8080",
)


# Go set: the app accepts onboarding calls only from loopback (httpx.ClientIP after the frontend proxy), and a host
# request through the frontend arrives from the Docker gateway. As root, the ops tool therefore talks to the app from
# inside the app container's network namespace (host curl under nsenter): the app sees 127.0.0.1, and only host root
# can do this, which is what "local access" means. Base URL form: netns://<container>:<port>.
NETNS_APP_CONTAINER = "packetsafari-app"
NETNS_APP_PORT = 8080


def _netns_base_url() -> str:
    if os.geteuid() != 0 or not shutil.which("nsenter") or not shutil.which("curl") or not shutil.which("docker"):
        return ""
    try:
        out = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", NETNS_APP_CONTAINER],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return f"netns://{NETNS_APP_CONTAINER}:{NETNS_APP_PORT}" if out.returncode == 0 and out.stdout.strip() == "true" else ""


def _netns_request(base_url: str, method: str, path: str, data: bytes | None, headers: dict[str, str], timeout: int) -> tuple[int, str]:
    target = base_url[len("netns://"):]
    container, _, port = target.partition(":")
    pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", container], capture_output=True, text=True, timeout=10)
    if pid.returncode != 0 or not pid.stdout.strip().isdigit() or pid.stdout.strip() == "0":
        raise OSError(f"container {container} is not running")
    command = ["nsenter", f"--net=/proc/{pid.stdout.strip()}/ns/net", "curl", "-sS", "--max-time", str(timeout),
               "-X", method, "-o", "-", "-w", "\n%{http_code}"]
    for key, value in headers.items():
        command += ["-H", f"{key}: {value}"]
    if data is not None:
        command += ["--data-binary", "@-"]
    command.append(f"http://127.0.0.1:{port or NETNS_APP_PORT}{path}")
    result = subprocess.run(command, input=data, capture_output=True, timeout=timeout + 10)
    if result.returncode != 0:
        raise OSError(result.stderr.decode("utf-8", errors="replace").strip() or f"curl exit {result.returncode}")
    body, _, code = result.stdout.decode("utf-8", errors="replace").rpartition("\n")
    return int(code or 0), body


def _probe_url(base_url: str) -> bool:
    candidate = str(base_url or "").strip().rstrip("/")
    if not candidate:
        return False
    if candidate.startswith("netns://"):
        try:
            code, _ = _netns_request(candidate, "GET", "/api/v2/onprem/status", None, {"Accept": "application/json"}, 5)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return False
        return 0 < code < 500
    try:
        req = request.Request(f"{candidate}/api/v2/onprem/status", method="GET", headers={"Accept": "application/json"})
        with request.urlopen(req, timeout=2) as response:
            return response.status < 500
    except error.HTTPError as exc:
        return exc.code < 500
    except OSError:
        return False


def detect_api_base_url(preferred: str | None = None, *, allow_netns: bool = False) -> str:
    """HTTP base URL of the local API. allow_netns (setup's API client only): with no explicit URL, prefer the app's
    network namespace, the only way the Go app treats the host as local; HTTP checks (doctor) never get it."""
    candidates: list[str] = []
    if preferred:
        candidates.append(preferred)
    env_candidate = str(os.getenv("PACKETSAFARI_API_BASE_URL") or "").strip()
    if env_candidate:
        candidates.append(env_candidate)
    if allow_netns and not candidates:
        netns = _netns_base_url()
        if netns and _probe_url(netns):
            return netns
    candidates.extend(DEFAULT_BASE_URLS)

    seen: set[str] = set()
    for candidate in candidates:
        normalized = str(candidate or "").strip().rstrip("/")
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        if _probe_url(normalized):
            return normalized
    return str(preferred or env_candidate or DEFAULT_BASE_URLS[0]).strip().rstrip("/")


@dataclass(slots=True)
class LocalApiClient:
    base_url: str = detect_api_base_url()

    def _url(self, path: str) -> str:
        return f"{self.base_url.rstrip('/')}{path}"

    def with_detected_base_url(self) -> "LocalApiClient":
        self.base_url = detect_api_base_url(self.base_url)
        return self

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.base_url.startswith("netns://"):
            try:
                code, raw = _netns_request(self.base_url, method.upper(), path, data, headers, 15)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                raise ApiError(str(exc)) from exc
            if code >= 400:
                raise ApiError(f"{code}: {raw}")
            return self._decode(path, raw)
        req = request.Request(self._url(path), method=method.upper(), data=data, headers=headers)
        try:
            with request.urlopen(req, timeout=15) as response:
                raw = response.read().decode("utf-8")
        except error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise ApiError(f"{exc.code} {exc.reason}: {body}") from exc
        except OSError as exc:
            raise ApiError(str(exc)) from exc
        return self._decode(path, raw)

    @staticmethod
    def _decode(path: str, raw: str) -> dict:
        try:
            payload_obj = json.loads(raw or "{}")
        except json.JSONDecodeError as exc:
            raise ApiError(f"Invalid JSON from {path}: {exc}") from exc
        if not isinstance(payload_obj, dict):
            raise ApiError(f"Unexpected response from {path}")
        return payload_obj

    def onboarding_schema(self) -> dict:
        return self._request("GET", "/api/v2/onprem/onboarding/schema")

    def onboarding_validate(self, values: dict) -> dict:
        return self._request("POST", "/api/v2/onprem/onboarding/validate", {"values": values})

    def onboarding_save_draft(self, values: dict) -> dict:
        return self._request("POST", "/api/v2/onprem/onboarding/draft", {"values": values})

    def onboarding_finalize(self, values: dict) -> dict:
        return self._request("POST", "/api/v2/onprem/onboarding/finalize", {"values": values})

    def onboarding_ai_test(self, values: dict, *, api_key: str = "", timeout_seconds: int = 10) -> dict:
        payload = {"values": values, "timeout_seconds": timeout_seconds}
        if api_key:
            payload["api_key"] = api_key
        return self._request("POST", "/api/v2/onprem/onboarding/ai-test", payload)

    def onprem_status(self) -> dict:
        return self._request("GET", "/api/v2/onprem/status")

    def health_summary(self) -> dict[str, object]:
        try:
            payload = self.onprem_status().get("data") or {}
            if not isinstance(payload, dict):
                payload = {}
            return {
                "reachable": True,
                "baseUrl": self.base_url,
                "onPremises": bool(payload.get("onPremises")),
                "onboardingMode": bool(payload.get("onboardingMode")),
                "raw": payload,
            }
        except ApiError as exc:
            return {
                "reachable": False,
                "baseUrl": self.base_url,
                "error": str(exc),
            }
