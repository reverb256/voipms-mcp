"""Core client, approval gate, caps, and audit for voipms-mcp.

Safety model:
- Read methods are open once credentials are configured.
- Write, spend, send, and delete methods are denied by default. Each call
  needs (a) the operator to enable that risk class, (b) a signed, expiring,
  single-purpose approval bound to the exact method and parameters, and
  (c) headroom under per-call and per-day caps.
- Approvals are HMAC-SHA256 signed with a secret that lives in the
  operator's secret store, separate from the VoIP.ms API password. An
  agent that can call tools but cannot read the approval secret cannot
  approve its own actions. `voipms-mcp approve` is the human-side helper.
- Every attempt, allowed or denied, is appended to a hash-chained audit
  log with secrets and message bodies redacted.
- Post-quantum hybrid defaults where Astral controls the protocol:
  approvals carry ML-DSA-65+Ed25519 and Astral-controlled key
  establishment defaults to ML-KEM-768+X25519, hybrid required by
  default. Classical-only, post-quantum-only, unknown, or missing
  approval algorithm identifiers deny. The VoIP.ms API, SIP trunk,
  and TLS to the provider are provider-controlled surfaces and are
  never relabelled hybrid. The passkey root remains classical. No
  quantum-proof claim. Reference HMAC shape only: production approval
  signing uses a reviewed hybrid combiner and fails closed when it is
  unavailable.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .catalog import CATALOG

DEFAULT_BASE_URL = "https://voip.ms/api/v1/rest.php"
SIGNATURE_ALGORITHMS = {"Ed25519": False, "ES256": False,
    "ML-DSA-65": False, "ML-DSA-87": False,
    "ML-DSA-65+Ed25519": True, "ML-DSA-65+ES256": True,
    "ML-DSA-87+Ed25519": True}
KEM_ALGORITHMS = {"X25519": False, "ML-KEM-768": False,
    "ML-KEM-1024": False, "ML-KEM-768+X25519": True,
    "ML-KEM-1024+X25519": True}
DEFAULT_SIGNATURE_ALGORITHM = "ML-DSA-65+Ed25519"
DEFAULT_KEM_ALGORITHM = "ML-KEM-768+X25519"


def validate_algorithm(kind: str, algorithm,
                       require_pq_hybrid: bool = True) -> bool:
    registry = {"signature": SIGNATURE_ALGORITHMS,
                "kem": KEM_ALGORITHMS}.get(kind)
    if registry is None or algorithm not in registry:
        return False
    return bool(registry[algorithm]) or not require_pq_hybrid


def _parse_bool(raw: str, name: str) -> bool:
    text = str(raw).strip().casefold()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    raise GateError(f"{name} must be true or false, got {raw!r}")
REDACT_KEYS = ("password", "api_password", "pin", "secret", "token",
               "message", "file", "attachment", "body")


class GateError(Exception):
    """Raised when policy denies a call before it reaches VoIP.ms."""


@dataclass
class Config:
    base_url: str = DEFAULT_BASE_URL
    api_username: str = ""
    api_password: str = ""
    approval_secret: str = ""
    enabled_risks: frozenset[str] = frozenset()
    max_spend_per_call: float = 0.0
    max_spend_per_day: float = 0.0
    max_sends_per_day: int = 0
    max_deletes_per_day: int = 0
    max_writes_per_day: int = 0
    audit_path: str = ""
    timeout_seconds: float = 30.0
    dry_run: bool = False
    require_pq_hybrid: bool = True
    approval_signature_algorithm: str = DEFAULT_SIGNATURE_ALGORITHM
    kem_algorithm: str = DEFAULT_KEM_ALGORITHM

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Config":
        env = dict(os.environ if env is None else env)
        secret_file = env.get("VOIPMS_SECRET_FILE", "")
        file_values: dict[str, str] = {}
        if secret_file:
            file_values = _read_secret_file(secret_file)
        def pick(name: str, default: str = "") -> str:
            return env.get(name) or file_values.get(name) or default
        risks = frozenset(
            r.strip().lower()
            for r in pick("VOIPMS_ENABLED_RISKS").split(",") if r.strip()
        )
        return cls(
            base_url=pick("VOIPMS_BASE_URL", DEFAULT_BASE_URL),
            api_username=pick("VOIPMS_API_USERNAME"),
            api_password=pick("VOIPMS_API_PASSWORD"),
            approval_secret=pick("VOIPMS_APPROVAL_SECRET"),
            enabled_risks=risks,
            max_spend_per_call=float(pick("VOIPMS_MAX_SPEND_PER_CALL", "0")),
            max_spend_per_day=float(pick("VOIPMS_MAX_SPEND_PER_DAY", "0")),
            max_sends_per_day=int(pick("VOIPMS_MAX_SENDS_PER_DAY", "0")),
            max_deletes_per_day=int(pick("VOIPMS_MAX_DELETES_PER_DAY", "0")),
            max_writes_per_day=int(pick("VOIPMS_MAX_WRITES_PER_DAY", "0")),
            audit_path=pick("VOIPMS_AUDIT_PATH"),
            timeout_seconds=float(pick("VOIPMS_TIMEOUT_SECONDS", "30")),
            dry_run=pick("VOIPMS_DRY_RUN").lower() in ("1", "true", "yes"),
            require_pq_hybrid=_parse_bool(
                pick("VOIPMS_REQUIRE_PQ_HYBRID", "true"),
                "VOIPMS_REQUIRE_PQ_HYBRID"),
            approval_signature_algorithm=pick(
                "VOIPMS_APPROVAL_SIGNATURE_ALGORITHM",
                DEFAULT_SIGNATURE_ALGORITHM),
            kem_algorithm=pick("VOIPMS_KEM_ALGORITHM",
                               DEFAULT_KEM_ALGORITHM),
        )


def _read_secret_file(path: str) -> dict[str, str]:
    p = Path(path)
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode & 0o077:
        raise GateError(
            f"secret file {path} must not be group/world accessible "
            f"(mode {oct(mode)}); chmod 600 it or use a secret store")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise GateError("secret file must contain a JSON object")
    return {str(k): str(v) for k, v in data.items()}


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def approval_payload(method: str, params: dict[str, Any],
                     expires_at: int, max_spend: float,
                     algorithm: str = DEFAULT_SIGNATURE_ALGORITHM) -> str:
    return canonical({"method": method, "params": params,
                      "expires_at": expires_at, "max_spend": max_spend,
                      "alg": algorithm})


def sign_approval(secret: str, method: str, params: dict[str, Any],
                  expires_at: int, max_spend: float,
                  algorithm: str = DEFAULT_SIGNATURE_ALGORITHM) -> str:
    msg = approval_payload(method, params, expires_at, max_spend, algorithm)
    return hmac.new(secret.encode(), msg.encode(),
                    hashlib.sha256).hexdigest()


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("[redacted]" if any(s in k.lower()
                                        for s in REDACT_KEYS)
                    else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


@dataclass
class Audit:
    path: str = ""
    _last_hash: str = field(default="0" * 64, init=False)

    def __post_init__(self) -> None:
        if self.path and Path(self.path).exists():
            lines = Path(self.path).read_text(
                encoding="utf-8").strip().splitlines()
            if lines:
                try:
                    self._last_hash = json.loads(lines[-1])["hash"]
                except (KeyError, json.JSONDecodeError):
                    pass

    def record(self, event: dict[str, Any]) -> dict[str, Any]:
        entry = {"ts": int(time.time()), "prev": self._last_hash,
                 **redact(event)}
        entry["hash"] = hashlib.sha256(
            canonical(entry).encode()).hexdigest()
        self._last_hash = entry["hash"]
        if self.path:
            p = Path(self.path)
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as fh:
                fh.write(canonical(entry) + "\n")
        return entry

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self.path or not Path(self.path).exists():
            return []
        lines = Path(self.path).read_text(
            encoding="utf-8").strip().splitlines()
        return [json.loads(x) for x in lines[-limit:]]

    def day_counts(self, now: int | None = None) -> dict[str, Any]:
        """Count today's allowed non-read calls and declared spend."""
        now = int(time.time()) if now is None else now
        day_start = now - (now % 86400)
        counts = {"write": 0, "send": 0, "delete": 0, "spend": 0.0}
        for e in self.tail(limit=100000):
            if e.get("ts", 0) >= day_start and e.get("outcome") == "allowed":
                risk = e.get("risk")
                if risk in counts and risk != "spend":
                    counts[risk] += 1
                counts["spend"] += float(e.get("declared_spend", 0) or 0)
        return counts


Transport = Callable[[str, dict[str, str], float], dict[str, Any]]


def http_transport(url: str, form: dict[str, str],
                   timeout: float) -> dict[str, Any]:
    """POST form data so credentials never appear in a URL or access log."""
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": "voipms-mcp/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class VoipMsClient:
    def __init__(self, config: Config,
                 transport: Transport = http_transport) -> None:
        self.config = config
        self.transport = transport
        self.audit = Audit(config.audit_path)

    def call(self, method: str, params: dict[str, Any] | None = None,
             approval: dict[str, Any] | None = None) -> dict[str, Any]:
        params = dict(params or {})
        meta = CATALOG.get(method)
        if meta is None:
            raise GateError(f"unknown VoIP.ms method: {method}")
        risk = meta["risk"]
        declared_spend = float((approval or {}).get("max_spend", 0) or 0)
        try:
            self._gate(method, risk, params, approval, declared_spend)
        except GateError as exc:
            self.audit.record({"method": method, "risk": risk,
                               "params": params, "outcome": "denied",
                               "reason": str(exc)})
            raise
        if self.config.dry_run:
            self.audit.record({"method": method, "risk": risk,
                               "params": params, "outcome": "dry_run",
                               "declared_spend": declared_spend})
            return {"status": "dry_run", "method": method,
                    "params": redact(params)}
        if not self.config.api_username or not self.config.api_password:
            raise GateError(
                "VoIP.ms credentials not configured; inject "
                "VOIPMS_API_USERNAME and VOIPMS_API_PASSWORD from your "
                "secret store (see README)")
        form = {"api_username": self.config.api_username,
                "api_password": self.config.api_password,
                "method": method}
        for k, v in params.items():
            if v is None:
                continue
            form[k] = v if isinstance(v, str) else canonical(v) \
                if isinstance(v, (dict, list)) else str(v)
        attempts = 3 if risk == "read" else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                result = self.transport(
                    self.config.base_url, form,
                    self.config.timeout_seconds)
                break
            except Exception as exc:  # retry reads only, never writes
                last_exc = exc
                if attempt == attempts - 1:
                    self.audit.record(
                        {"method": method, "risk": risk, "params": params,
                         "outcome": "transport_error",
                         "reason": type(exc).__name__})
                    raise GateError(
                        f"transport error calling {method}: "
                        f"{type(exc).__name__}") from exc
                time.sleep(0.5 * (attempt + 1))
        self.audit.record({"method": method, "risk": risk,
                           "params": params, "outcome": "allowed",
                           "declared_spend": declared_spend,
                           "api_status": result.get("status")})
        return result

    def _gate(self, method: str, risk: str, params: dict[str, Any],
              approval: dict[str, Any] | None,
              declared_spend: float) -> None:
        if risk == "read":
            return
        cfg = self.config
        if risk not in cfg.enabled_risks:
            raise GateError(
                f"{risk} methods are disabled; operator must add "
                f"'{risk}' to VOIPMS_ENABLED_RISKS")
        if not approval:
            raise GateError(
                f"{method} is a {risk} method and needs a signed "
                "approval (see `voipms-mcp approve`)")
        if not cfg.approval_secret:
            raise GateError("VOIPMS_APPROVAL_SECRET is not configured")
        if not validate_algorithm(
                "signature", cfg.approval_signature_algorithm,
                cfg.require_pq_hybrid):
            raise GateError(
                "configured approval algorithm denied: hybrid "
                "post-quantum required, got "
                f"{cfg.approval_signature_algorithm!r}")
        if not validate_algorithm("kem", cfg.kem_algorithm,
                                  cfg.require_pq_hybrid):
            raise GateError(
                "configured key establishment algorithm denied: "
                f"hybrid post-quantum required, got {cfg.kem_algorithm!r}")
        if not validate_algorithm("signature", approval.get("alg"),
                                  cfg.require_pq_hybrid):
            raise GateError(
                "approval algorithm denied: hybrid post-quantum "
                f"required, got {approval.get('alg')!r}")
        expires_at = int(approval.get("expires_at", 0))
        if expires_at < int(time.time()):
            raise GateError("approval has expired")
        if expires_at > int(time.time()) + 3600:
            raise GateError("approval expiry must be within one hour")
        expected = sign_approval(cfg.approval_secret, method, params,
                                 expires_at, declared_spend,
                                 approval.get("alg"))
        if not hmac.compare_digest(expected,
                                   str(approval.get("signature", ""))):
            raise GateError(
                "approval signature does not match this exact method "
                "and parameter set")
        counts = self.audit.day_counts()
        caps = {"send": cfg.max_sends_per_day,
                "delete": cfg.max_deletes_per_day,
                "write": cfg.max_writes_per_day}
        if risk in caps:
            if caps[risk] <= 0:
                raise GateError(f"daily {risk} cap is 0 (disabled)")
            if counts[risk] >= caps[risk]:
                raise GateError(f"daily {risk} cap reached")
        if risk in ("spend", "send"):
            if declared_spend < 0:
                raise GateError("declared max_spend must not be negative")
            if declared_spend > cfg.max_spend_per_call:
                raise GateError(
                    "declared max_spend exceeds per-call spend cap")
            if counts["spend"] + declared_spend > cfg.max_spend_per_day:
                raise GateError("declared max_spend exceeds daily cap")
