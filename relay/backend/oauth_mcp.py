"""OAuth 2.1 (RFC 9728 / 8414 / 7591 / 7636 PKCE S256) + Streamable HTTP MCP server for Relay."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request as UrlRequest, build_opener

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .crypto import decrypt_secret, encrypt_secret
from .notify import send_ha_notification

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-03-26"
ACCESS_TOKEN_TTL_SECONDS = 86400  # 24 hours
REFRESH_TOKEN_TTL_SECONDS = 90 * 86400  # 90 days rolling
AUTH_CODE_TTL_SECONDS = 300  # 5 minutes
MAX_FAILED_PASSCODE_ATTEMPTS = 5
MAX_GLOBAL_FAILED_PASSCODE_ATTEMPTS = 20
PASSCODE_LOCKOUT_SECONDS = 600  # 10 minutes
MAX_AUDIT_ENTRIES = 60
CF_JWKS_CACHE_TTL_SECONDS = 3600  # 1 hour
CF_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS = 60
CF_JWKS_MAX_BYTES = 64 * 1024  # 64 KB
TOKEN_LAST_USED_THROTTLE_SECONDS = 300  # 5 minutes
CONSENT_CSRF_TTL_SECONDS = 600  # 10 minutes
DCR_RATE_LIMIT_WINDOW_SECONDS = 600  # 10 minutes
DCR_MAX_REGISTRATIONS_PER_IP = 10
DCR_MAX_GLOBAL_REGISTRATIONS = 50
MAX_REDIRECT_URI_LENGTH = 2048

VALID_MILESTONE_STATUSES = ("planned", "approved", "running", "done", "failed")
VALID_AUTHORS = ("user", "gemini", "antigravity", "system")
VALID_TOKEN_AUTH_METHODS = ("none", "client_secret_post", "client_secret_basic")
VALID_SCOPES = ("relay:read", "relay:write")

# In-memory short-lived state (auth codes, rate limits, CSRF tokens, CF JWKS cache)
_AUTH_CODES: Dict[str, Dict[str, Any]] = {}
_PASSCODE_FAILURES: Dict[str, List[float]] = {}
_CF_JWKS_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_CF_JWKS_LAST_FORCE_REFRESH: Dict[str, float] = {}
_CONSENT_CSRF_TOKENS: Dict[str, float] = {}
_DCR_ATTEMPTS: Dict[str, List[float]] = {}

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_CF_TEAM_DOMAIN_RE = re.compile(r"^[a-z0-9-]+\.cloudflareaccess\.com$")
_GLOBAL_LOCK_KEY = "__global__"


class RateLimitError(Exception):
    """Raised when an in-memory rate limit is exceeded."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise ValueError(f"Redirects are not permitted when fetching JWKS (HTTP {code}).")


_CF_JWKS_OPENER = build_opener(_NoRedirectHandler())


def _hash_ip(client_ip: str) -> str:
    return hashlib.sha256((client_ip or "unknown").encode("utf-8")).hexdigest()[:12]


def _mask_secret(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "•" * len(value)
    return f"••••{value[-4:]}"


def normalize_scope(raw: str, default: str = "relay:read relay:write") -> str:
    tokens = [t.strip() for t in (raw or "").split() if t.strip() in VALID_SCOPES]
    deduped = list(dict.fromkeys(tokens))
    if not deduped:
        return default
    return " ".join(deduped)


def _prune_ephemeral_state(now: float) -> None:
    for code, entry in list(_AUTH_CODES.items()):
        if float(entry.get("expires_at") or 0) <= now:
            _AUTH_CODES.pop(code, None)
    for key, timestamps in list(_PASSCODE_FAILURES.items()):
        fresh = [ts for ts in timestamps if now - ts < PASSCODE_LOCKOUT_SECONDS]
        if fresh:
            _PASSCODE_FAILURES[key] = fresh
        else:
            _PASSCODE_FAILURES.pop(key, None)
    for tok, exp in list(_CONSENT_CSRF_TOKENS.items()):
        if exp <= now:
            _CONSENT_CSRF_TOKENS.pop(tok, None)
    for key, timestamps in list(_DCR_ATTEMPTS.items()):
        fresh = [ts for ts in timestamps if now - ts < DCR_RATE_LIMIT_WINDOW_SECONDS]
        if fresh:
            _DCR_ATTEMPTS[key] = fresh
        else:
            _DCR_ATTEMPTS.pop(key, None)


def issue_consent_csrf_token() -> str:
    now = time.time()
    _prune_ephemeral_state(now)
    if len(_CONSENT_CSRF_TOKENS) > 512:
        oldest = sorted(_CONSENT_CSRF_TOKENS.items(), key=lambda kv: kv[1])[:128]
        for k, _ in oldest:
            _CONSENT_CSRF_TOKENS.pop(k, None)
    tok = secrets.token_urlsafe(24)
    _CONSENT_CSRF_TOKENS[tok] = now + CONSENT_CSRF_TTL_SECONDS
    return tok


def consume_consent_csrf_token(token: str) -> bool:
    now = time.time()
    _prune_ephemeral_state(now)
    if not token:
        return False
    exp = _CONSENT_CSRF_TOKENS.pop(token, None)
    return exp is not None and exp > now


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def normalize_slug(raw: str) -> str:
    slug = _SLUG_RE.sub("-", (raw or "").strip().lower()).strip("-")
    if not slug:
        raise ValueError("Project slug must contain at least one letter or digit.")
    return slug


def normalize_author(raw: Optional[str], default: str = "gemini") -> str:
    author = (raw or default).strip().lower()
    return author if author in VALID_AUTHORS else default


def _get_setting(conn: sqlite3.Connection, key: str) -> str:
    row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row and row["value"] is not None else ""


def _set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        """
        INSERT INTO app_settings (key, value, updated_at)
        VALUES (?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
        """,
        (key, value),
    )


def _hash_secret(secret: str, salt: Optional[str] = None) -> str:
    s = salt or secrets.token_hex(12)
    h = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), s.encode("utf-8"), 120_000).hex()
    return f"pbkdf2${s}${h}"


def _verify_hashed_secret(secret: str, stored: str) -> bool:
    if not stored or not secret:
        return False
    parts = stored.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2":
        return False
    _, salt, expected = parts
    actual = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(actual, expected)


def _generate_readable_passcode() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    parts = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "-".join(parts)


def ensure_mcp_credentials(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Ensure default MCP toggles, OAuth client credentials, consent passcode, and runner token exist."""
    if _get_setting(conn, "mcp_enabled") == "":
        _set_setting(conn, "mcp_enabled", "true")
    if _get_setting(conn, "mcp_allow_writes") == "":
        _set_setting(conn, "mcp_allow_writes", "true")
    if _get_setting(conn, "mcp_allow_dcr") == "":
        _set_setting(conn, "mcp_allow_dcr", "true")

    client_id = _get_setting(conn, "mcp_static_client_id").strip()
    client_secret_enc = _get_setting(conn, "mcp_static_client_secret_enc").strip()
    passcode_hash = _get_setting(conn, "mcp_passcode_hash").strip()
    passcode_enc = _get_setting(conn, "mcp_passcode_enc").strip()
    runner_hash = _get_setting(conn, "runner_token_hash").strip()
    runner_enc = _get_setting(conn, "runner_token_enc").strip()

    if not client_id:
        client_id = f"relay_client_{secrets.token_hex(12)}"
        _set_setting(conn, "mcp_static_client_id", client_id)

    client_secret = decrypt_secret(client_secret_enc) if client_secret_enc else ""
    if not client_secret:
        client_secret = f"relay_secret_{secrets.token_urlsafe(24)}"
        _set_setting(conn, "mcp_static_client_secret_enc", encrypt_secret(client_secret))

    passcode_plain = decrypt_secret(passcode_enc) if passcode_enc else ""
    if not passcode_hash:
        passcode_plain = _generate_readable_passcode()
        passcode_hash = _hash_secret(passcode_plain)
        _set_setting(conn, "mcp_passcode_hash", passcode_hash)
        _set_setting(conn, "mcp_passcode_enc", encrypt_secret(passcode_plain))

    runner_token = decrypt_secret(runner_enc) if runner_enc else ""
    if not runner_hash:
        runner_token = f"relay_run_{secrets.token_urlsafe(24)}"
        runner_hash = _sha256_hex(runner_token)
        _set_setting(conn, "runner_token_hash", runner_hash)
        _set_setting(conn, "runner_token_enc", encrypt_secret(runner_token))

    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "passcode": passcode_plain,
        "runner_token": runner_token,
    }


def rotate_mcp_credentials(conn: sqlite3.Connection, rotate_passcode: bool = False) -> Dict[str, Any]:
    client_id = f"relay_client_{secrets.token_hex(12)}"
    client_secret = f"relay_secret_{secrets.token_urlsafe(24)}"
    _set_setting(conn, "mcp_static_client_id", client_id)
    _set_setting(conn, "mcp_static_client_secret_enc", encrypt_secret(client_secret))
    if rotate_passcode:
        new_pass = _generate_readable_passcode()
        _set_setting(conn, "mcp_passcode_hash", _hash_secret(new_pass))
        _set_setting(conn, "mcp_passcode_enc", encrypt_secret(new_pass))
    _save_tokens(conn, [])
    return ensure_mcp_credentials(conn)


def rotate_runner_token(conn: sqlite3.Connection) -> str:
    token = f"relay_run_{secrets.token_urlsafe(24)}"
    _set_setting(conn, "runner_token_hash", _sha256_hex(token))
    _set_setting(conn, "runner_token_enc", encrypt_secret(token))
    return token


def verify_runner_token(conn: sqlite3.Connection, token: str) -> bool:
    if not token:
        return False
    stored = _get_setting(conn, "runner_token_hash").strip()
    if not stored:
        return False
    return hmac.compare_digest(_sha256_hex(token), stored)


def _load_tokens(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    enc = _get_setting(conn, "mcp_tokens_enc").strip()
    if not enc:
        return []
    raw = decrypt_secret(enc)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _save_tokens(conn: sqlite3.Connection, tokens: List[Dict[str, Any]]) -> None:
    _set_setting(conn, "mcp_tokens_enc", encrypt_secret(json.dumps(tokens)))


def _load_dynamic_clients(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    raw = _get_setting(conn, "mcp_dynamic_clients_json").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _save_dynamic_clients(conn: sqlite3.Connection, clients: Dict[str, Dict[str, Any]]) -> None:
    _set_setting(conn, "mcp_dynamic_clients_json", json.dumps(clients))


def append_audit_log(conn: sqlite3.Connection, action: str, detail: str = "", client_id: str = "") -> None:
    raw = _get_setting(conn, "mcp_audit_log_json").strip()
    entries: List[Dict[str, Any]] = []
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                entries = parsed
        except Exception:
            entries = []
    entries.insert(
        0,
        {
            "ts": _utc_now_iso(),
            "action": action,
            "detail": detail[:240],
            "client_id": client_id[:80],
        },
    )
    _set_setting(conn, "mcp_audit_log_json", json.dumps(entries[:MAX_AUDIT_ENTRIES]))


def resolve_public_origin(conn: sqlite3.Connection, headers: Mapping[str, str], url: Any) -> str:
    configured = _get_setting(conn, "mcp_public_url").strip().rstrip("/")
    if configured:
        return configured
    lower_headers = {k.lower(): v for k, v in headers.items()}
    proto = (lower_headers.get("x-forwarded-proto") or getattr(url, "scheme", "http") or "http").split(",")[0].strip()
    host = (lower_headers.get("x-forwarded-host") or lower_headers.get("host") or getattr(url, "netloc", "")).split(",")[0].strip()
    return f"{proto}://{host}".rstrip("/")


def _normalize_cf_team_domain(raw: str) -> str:
    cleaned = (raw or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if "://" in cleaned:
        if not cleaned.lower().startswith("https://"):
            raise ValueError("Cloudflare Team Domain must use https://")
    elif "." not in cleaned:
        cleaned = f"https://{cleaned}.cloudflareaccess.com"
    else:
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise ValueError("Cloudflare Team Domain must use https://")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ValueError("Cloudflare Team Domain must not contain userinfo.")
    if parsed.port not in (None, 443):
        raise ValueError("Cloudflare Team Domain must not specify a non-443 port.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Cloudflare Team Domain must not include a path, query, or fragment.")
    hostname = (parsed.hostname or "").lower()
    if not _CF_TEAM_DOMAIN_RE.fullmatch(hostname):
        raise ValueError("Cloudflare Team Domain must match https://<team>.cloudflareaccess.com")
    return f"https://{hostname}"


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _jwk_to_rsa_public_key(jwk: Dict[str, Any]) -> Any:
    if jwk.get("kty") != "RSA" or not jwk.get("n") or not jwk.get("e"):
        return None
    n = int.from_bytes(_b64url_decode(str(jwk["n"])), "big")
    e = int.from_bytes(_b64url_decode(str(jwk["e"])), "big")
    return rsa.RSAPublicNumbers(e, n).public_key()


def _fetch_cf_jwks(team_domain: str, *, force_refresh: bool = False) -> Dict[str, Any]:
    now = time.time()
    cached = _CF_JWKS_CACHE.get(team_domain)
    if not force_refresh and cached and (now - cached[0]) < CF_JWKS_CACHE_TTL_SECONDS:
        return cached[1]
    if force_refresh and cached:
        last_force = _CF_JWKS_LAST_FORCE_REFRESH.get(team_domain, 0.0)
        if (now - last_force) < CF_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS:
            return cached[1]
    if force_refresh:
        _CF_JWKS_LAST_FORCE_REFRESH[team_domain] = now
    certs_url = f"{team_domain.rstrip('/')}/cdn-cgi/access/certs"
    req = UrlRequest(certs_url, headers={"Accept": "application/json", "User-Agent": "Relay-MCP/0.2"})
    with _CF_JWKS_OPENER.open(req, timeout=5) as resp:
        raw = resp.read(CF_JWKS_MAX_BYTES + 1)
    if len(raw) > CF_JWKS_MAX_BYTES:
        raise ValueError("Cloudflare JWKS response exceeds 64 KB limit.")
    data = json.loads(raw.decode("utf-8"))
    keys_by_kid: Dict[str, Any] = {}
    for jwk in data.get("keys") or []:
        kid = str(jwk.get("kid") or "").strip()
        pub = _jwk_to_rsa_public_key(jwk)
        if kid and pub is not None:
            keys_by_kid[kid] = pub
    _CF_JWKS_CACHE[team_domain] = (now, keys_by_kid)
    return keys_by_kid


def verify_cf_access_jwt(
    conn: sqlite3.Connection,
    jwt_token: str,
    *,
    jwks_override: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Cryptographically verifies a Cloudflare Access `Cf-Access-Jwt-Assertion` JWT
    (RS256 signature against Cloudflare's JWKS + issuer, audience, and expiry checks).
    """
    if _get_setting(conn, "mcp_enabled") == "false":
        return None
    if _get_setting(conn, "mcp_cf_access_enabled") != "true":
        return None
    team_domain = _get_setting(conn, "mcp_cf_team_domain").strip().rstrip("/")
    expected_aud = _get_setting(conn, "mcp_cf_aud").strip()
    token = (jwt_token or "").strip()
    if not team_domain or not expected_aud or not token:
        return None

    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        signature = _b64url_decode(sig_b64)
    except Exception:
        return None

    if header.get("alg") != "RS256":
        return None
    kid = str(header.get("kid") or "").strip()
    if not kid:
        return None

    now = time.time()
    skew = 30
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or float(exp) <= (now - skew):
        return None
    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and float(nbf) > (now + skew):
        return None

    iss = str(payload.get("iss") or "").strip().rstrip("/").lower()
    if iss != team_domain.lower():
        return None

    aud_claim = payload.get("aud")
    aud_list = aud_claim if isinstance(aud_claim, list) else ([aud_claim] if isinstance(aud_claim, str) else [])
    if not any(hmac.compare_digest(str(a), expected_aud) for a in aud_list):
        return None

    try:
        if jwks_override is not None:
            keys_by_kid = jwks_override
        else:
            keys_by_kid = _fetch_cf_jwks(team_domain, force_refresh=False)
            if kid not in keys_by_kid:
                keys_by_kid = _fetch_cf_jwks(team_domain, force_refresh=True)
    except Exception:
        return None

    pub_key = keys_by_kid.get(kid)
    if pub_key is None:
        return None

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        return None

    email = str(payload.get("email") or payload.get("sub") or "Cloudflare Access").strip()
    return {
        "session_id": "cf_access",
        "client_id": "cloudflare_access",
        "client_name": f"Cloudflare Access ({email})",
        "email": email,
        "scope": "relay:read relay:write",
    }


def get_mcp_status(
    conn: sqlite3.Connection,
    request_origin: str = "",
    *,
    include_secrets: bool = False,
) -> Dict[str, Any]:
    creds = ensure_mcp_credentials(conn)
    origin = (_get_setting(conn, "mcp_public_url").strip().rstrip("/") or request_origin.rstrip("/"))
    now = time.time()
    tokens = [t for t in _load_tokens(conn) if float(t.get("refresh_expires_at") or 0) > now]
    sessions = [
        {
            "session_id": t["session_id"],
            "client_id": t.get("client_id", ""),
            "client_name": t.get("client_name", "OAuth Client"),
            "scope": t.get("scope", ""),
            "created_at": t.get("created_at", ""),
            "last_used_at": t.get("last_used_at", ""),
        }
        for t in tokens
    ]
    audit_raw = _get_setting(conn, "mcp_audit_log_json").strip()
    audit: List[Dict[str, Any]] = []
    if audit_raw:
        try:
            parsed = json.loads(audit_raw)
            if isinstance(parsed, list):
                audit = parsed
        except Exception:
            audit = []

    return {
        "enabled": _get_setting(conn, "mcp_enabled") != "false",
        "allow_writes": _get_setting(conn, "mcp_allow_writes") != "false",
        "allow_dcr": _get_setting(conn, "mcp_allow_dcr") != "false",
        "cf_access_enabled": _get_setting(conn, "mcp_cf_access_enabled") == "true",
        "cf_team_domain": _get_setting(conn, "mcp_cf_team_domain").strip(),
        "cf_aud": _get_setting(conn, "mcp_cf_aud").strip(),
        "public_url": _get_setting(conn, "mcp_public_url").strip(),
        "endpoint_url": f"{origin}/mcp" if origin else "/mcp",
        "client_id": creds["client_id"],
        "client_secret": creds["client_secret"] if include_secrets else _mask_secret(creds["client_secret"]),
        "passcode": creds["passcode"] if include_secrets else _mask_secret(creds["passcode"]),
        "runner_token": creds["runner_token"] if include_secrets else _mask_secret(creds["runner_token"]),
        "secrets_masked": not include_secrets,
        "sessions": sessions,
        "audit_log": audit[:25],
    }


def save_mcp_settings(
    conn: sqlite3.Connection,
    *,
    enabled: Optional[bool] = None,
    allow_writes: Optional[bool] = None,
    allow_dcr: Optional[bool] = None,
    public_url: Optional[str] = None,
    passcode: Optional[str] = None,
    cf_access_enabled: Optional[bool] = None,
    cf_team_domain: Optional[str] = None,
    cf_aud: Optional[str] = None,
) -> None:
    if enabled is not None:
        _set_setting(conn, "mcp_enabled", "true" if enabled else "false")
    if allow_writes is not None:
        _set_setting(conn, "mcp_allow_writes", "true" if allow_writes else "false")
    if allow_dcr is not None:
        _set_setting(conn, "mcp_allow_dcr", "true" if allow_dcr else "false")
    if cf_access_enabled is not None:
        _set_setting(conn, "mcp_cf_access_enabled", "true" if cf_access_enabled else "false")
    if cf_team_domain is not None:
        normalized = _normalize_cf_team_domain(cf_team_domain)
        _set_setting(conn, "mcp_cf_team_domain", normalized)
    if cf_aud is not None:
        _set_setting(conn, "mcp_cf_aud", cf_aud.strip())
    if public_url is not None:
        cleaned = public_url.strip().rstrip("/")
        if cleaned:
            parsed = urlparse(cleaned)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("public_url must be a valid http:// or https:// URL.")
        _set_setting(conn, "mcp_public_url", cleaned)
    if passcode is not None and passcode.strip():
        p = passcode.strip()
        if len(p) < 6:
            raise ValueError("Passcode must be at least 6 characters.")
        _set_setting(conn, "mcp_passcode_hash", _hash_secret(p))
        _set_setting(conn, "mcp_passcode_enc", encrypt_secret(p))


def revoke_mcp_tokens(conn: sqlite3.Connection, session_id: Optional[str] = None) -> int:
    tokens = _load_tokens(conn)
    if not session_id:
        count = len(tokens)
        _save_tokens(conn, [])
        return count
    remaining = [t for t in tokens if t.get("session_id") != session_id]
    revoked = len(tokens) - len(remaining)
    _save_tokens(conn, remaining)
    return revoked


def build_protected_resource_metadata(origin: str) -> Dict[str, Any]:
    return {
        "resource": f"{origin}/mcp",
        "authorization_servers": [origin],
        "scopes_supported": ["relay:read", "relay:write"],
        "bearer_methods_supported": ["header"],
    }


def build_authorization_server_metadata(conn: sqlite3.Connection, origin: str) -> Dict[str, Any]:
    allow_dcr = _get_setting(conn, "mcp_allow_dcr") != "false"
    data: Dict[str, Any] = {
        "issuer": origin,
        "authorization_endpoint": f"{origin}/oauth/authorize",
        "token_endpoint": f"{origin}/oauth/token",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["relay:read", "relay:write"],
    }
    if allow_dcr:
        data["registration_endpoint"] = f"{origin}/oauth/register"
    return data


def _validate_redirect_uri(uri: str) -> bool:
    if not uri or len(uri) > MAX_REDIRECT_URI_LENGTH:
        return False
    if "#" in uri or any(ord(ch) < 0x20 or ch.isspace() for ch in uri):
        return False
    parsed = urlparse(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and parsed.netloc and parsed.hostname:
        return True
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def _check_dcr_rate_limit(client_ip: str) -> None:
    now = time.time()
    _prune_ephemeral_state(now)
    ip_key = _hash_ip(client_ip)
    ip_recent = [ts for ts in _DCR_ATTEMPTS.get(ip_key, []) if now - ts < DCR_RATE_LIMIT_WINDOW_SECONDS]
    global_recent = [ts for ts in _DCR_ATTEMPTS.get(_GLOBAL_LOCK_KEY, []) if now - ts < DCR_RATE_LIMIT_WINDOW_SECONDS]
    if len(ip_recent) >= DCR_MAX_REGISTRATIONS_PER_IP or len(global_recent) >= DCR_MAX_GLOBAL_REGISTRATIONS:
        raise RateLimitError("Too many client registrations. Please try again later.")
    ip_recent.append(now)
    global_recent.append(now)
    _DCR_ATTEMPTS[ip_key] = ip_recent
    _DCR_ATTEMPTS[_GLOBAL_LOCK_KEY] = global_recent


def register_dynamic_client(conn: sqlite3.Connection, body: Dict[str, Any], *, client_ip: str = "global") -> Dict[str, Any]:
    if _get_setting(conn, "mcp_allow_dcr") == "false":
        raise PermissionError("Dynamic client registration is disabled.")
    _check_dcr_rate_limit(client_ip)
    redirect_uris = body.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris:
        raise ValueError("redirect_uris must be a non-empty list.")
    if len(redirect_uris) > 10:
        raise ValueError("Too many redirect_uris (max 10).")
    for uri in redirect_uris:
        if not isinstance(uri, str) or not _validate_redirect_uri(uri):
            raise ValueError(f"Invalid redirect_uri: {uri}")

    auth_method = str(body.get("token_endpoint_auth_method") or "none").strip()
    if auth_method not in VALID_TOKEN_AUTH_METHODS:
        raise ValueError(f"Unsupported token_endpoint_auth_method: {auth_method}")

    client_id = f"relay_dcr_{secrets.token_hex(12)}"
    client_secret = ""
    if auth_method != "none":
        client_secret = f"relay_dcr_sec_{secrets.token_urlsafe(24)}"
    client_name = str(body.get("client_name") or "MCP Client").strip()[:80]

    clients = _load_dynamic_clients(conn)
    clients[client_id] = {
        "client_id": client_id,
        "client_secret_hash": _sha256_hex(client_secret) if client_secret else "",
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": auth_method,
        "created_at": _utc_now_iso(),
    }
    # Keep at most 50 recent DCR clients
    if len(clients) > 50:
        for old_key in list(clients.keys())[:-50]:
            clients.pop(old_key, None)
    _save_dynamic_clients(conn, clients)

    resp: Dict[str, Any] = {
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        "client_id_issued_at": int(time.time()),
    }
    if client_secret:
        resp["client_secret"] = client_secret
        resp["client_secret_expires_at"] = 0
    return resp


def _load_static_redirect_allowlist(conn: sqlite3.Connection) -> Optional[List[str]]:
    raw = _get_setting(conn, "mcp_static_redirect_uris").strip()
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            items = [str(u).strip() for u in parsed if str(u).strip()]
            return items or None
    except Exception:
        pass
    items = [u.strip() for u in re.split(r"[\n,]+", raw) if u.strip()]
    return items or None


def _lookup_client(conn: sqlite3.Connection, client_id: str) -> Optional[Dict[str, Any]]:
    creds = ensure_mcp_credentials(conn)
    if client_id and hmac.compare_digest(client_id, creds["client_id"]):
        return {
            "client_id": creds["client_id"],
            "client_secret_plain": creds["client_secret"],
            "client_name": "Static OAuth Client",
            "redirect_uris": _load_static_redirect_allowlist(conn),
            "token_endpoint_auth_method": "client_secret_post",
        }
    dcr = _load_dynamic_clients(conn).get(client_id)
    if dcr:
        return dcr
    return None


def is_valid_client_redirect(conn: sqlite3.Connection, client_id: str, redirect_uri: str) -> Tuple[bool, str]:
    if not _validate_redirect_uri(redirect_uri):
        return False, "Invalid redirect_uri."
    client = _lookup_client(conn, client_id)
    if not client:
        return False, "Unknown client_id."
    allowed = client.get("redirect_uris")
    if allowed is not None and redirect_uri not in allowed:
        return False, "redirect_uri does not match registered client."
    return True, str(client.get("client_name") or client_id)


def render_consent_page(
    *,
    client_id: str,
    client_name: str,
    redirect_uri: str,
    state: str,
    scope: str,
    code_challenge: str,
    code_challenge_method: str,
    csrf_token: str = "",
    error: str = "",
) -> str:
    err_html = f'<div class="err">{html.escape(error)}</div>' if error else ""
    safe_scope = normalize_scope(scope)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize Relay MCP</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#121417; color:#f2efe9; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; padding:16px; }}
  .card {{ width:100%; max-width:420px; background:#1b1e24; border:1px solid #2c313b; border-radius:14px; padding:24px; box-sizing:border-box; }}
  h1 {{ font-size:20px; margin:0 0 8px; }}
  p {{ color:#b6b0a6; font-size:14px; line-height:1.45; margin:0 0 16px; }}
  label {{ display:block; font-size:12px; color:#b6b0a6; margin-bottom:6px; text-transform:uppercase; letter-spacing:.04em; }}
  input[type=password] {{ width:100%; box-sizing:border-box; padding:10px 12px; border-radius:10px; border:1px solid #353b47; background:#121417; color:#f2efe9; font-size:15px; margin-bottom:16px; }}
  .err {{ background:rgba(201,82,43,.18); border:1px solid #c9522b; color:#ffb49d; padding:10px 12px; border-radius:10px; font-size:13px; margin-bottom:14px; }}
  .row {{ display:flex; gap:10px; }}
  button {{ flex:1; padding:10px 14px; border-radius:10px; border:none; font-size:14px; font-weight:600; cursor:pointer; }}
  .approve {{ background:#de6841; color:#fff; }}
  .deny {{ background:#2a2f39; color:#e5e0d8; }}
  .meta {{ font-size:12px; color:#8d877e; margin-bottom:10px; word-break:break-all; }}
  .meta code {{ color:#d4cec4; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Authorize Relay MCP</h1>
    <p><strong>{html.escape(client_name)}</strong> is requesting access to your Relay message board, docs, and milestones.</p>
    <div class="meta">Scopes: <code>{html.escape(safe_scope)}</code></div>
    <div class="meta">Redirect URI: <code>{html.escape(redirect_uri)}</code></div>
    {err_html}
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
      <input type="hidden" name="client_id" value="{html.escape(client_id)}">
      <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}">
      <input type="hidden" name="state" value="{html.escape(state)}">
      <input type="hidden" name="scope" value="{html.escape(safe_scope)}">
      <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}">
      <input type="hidden" name="code_challenge_method" value="{html.escape(code_challenge_method)}">
      <label for="passcode">Relay OAuth Passcode</label>
      <input id="passcode" name="passcode" type="password" autocomplete="off" placeholder="XXXX-XXXX-XXXX" required autofocus>
      <div class="row">
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
      </div>
    </form>
  </div>
</body>
</html>"""


def _check_passcode_lockout(key: str) -> Optional[int]:
    now = time.time()
    _prune_ephemeral_state(now)
    ip_recent = [ts for ts in _PASSCODE_FAILURES.get(key, []) if now - ts < PASSCODE_LOCKOUT_SECONDS]
    if len(ip_recent) >= MAX_FAILED_PASSCODE_ATTEMPTS:
        return int(PASSCODE_LOCKOUT_SECONDS - (now - ip_recent[0]))
    global_recent = [ts for ts in _PASSCODE_FAILURES.get(_GLOBAL_LOCK_KEY, []) if now - ts < PASSCODE_LOCKOUT_SECONDS]
    if len(global_recent) >= MAX_GLOBAL_FAILED_PASSCODE_ATTEMPTS:
        return int(PASSCODE_LOCKOUT_SECONDS - (now - global_recent[0]))
    return None


def _record_passcode_failure(key: str) -> None:
    now = time.time()
    ip_recent = [ts for ts in _PASSCODE_FAILURES.get(key, []) if now - ts < PASSCODE_LOCKOUT_SECONDS]
    ip_recent.append(now)
    _PASSCODE_FAILURES[key] = ip_recent
    global_recent = [ts for ts in _PASSCODE_FAILURES.get(_GLOBAL_LOCK_KEY, []) if now - ts < PASSCODE_LOCKOUT_SECONDS]
    global_recent.append(now)
    _PASSCODE_FAILURES[_GLOBAL_LOCK_KEY] = global_recent


def create_authorization_code(
    conn: sqlite3.Connection,
    *,
    client_id: str,
    redirect_uri: str,
    scope: str,
    code_challenge: str,
    code_challenge_method: str,
    passcode: str,
    client_ip: str = "global",
) -> Tuple[Optional[str], Optional[str]]:
    if _get_setting(conn, "mcp_enabled") == "false":
        return None, "MCP server is disabled."
    ip_key = _hash_ip(client_ip)
    lock_secs = _check_passcode_lockout(ip_key)
    if lock_secs is not None:
        return None, f"Too many failed attempts. Try again in {max(1, lock_secs // 60)} min."

    ok, client_name = is_valid_client_redirect(conn, client_id, redirect_uri)
    if not ok:
        return None, client_name

    if not code_challenge or code_challenge_method != "S256":
        return None, "PKCE S256 code_challenge is required."

    stored_hash = _get_setting(conn, "mcp_passcode_hash")
    if not _verify_hashed_secret(passcode.strip(), stored_hash):
        _record_passcode_failure(ip_key)
        append_audit_log(conn, "oauth_passcode_failed", f"ip_hash={ip_key}", client_id)
        return None, "Invalid passcode."

    _PASSCODE_FAILURES.pop(ip_key, None)
    code = f"relay_code_{secrets.token_urlsafe(24)}"
    _AUTH_CODES[code] = {
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uri": redirect_uri,
        "scope": normalize_scope(scope),
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "expires_at": time.time() + AUTH_CODE_TTL_SECONDS,
    }
    append_audit_log(conn, "oauth_code_issued", client_name, client_id)
    return code, None


def _verify_client_secret(client: Dict[str, Any], provided_secret: str) -> bool:
    if client.get("token_endpoint_auth_method") == "none":
        return True
    if "client_secret_plain" in client:
        return hmac.compare_digest(provided_secret, str(client["client_secret_plain"]))
    expected_hash = str(client.get("client_secret_hash") or "")
    if not expected_hash:
        return True
    return hmac.compare_digest(_sha256_hex(provided_secret), expected_hash)


def exchange_token(
    conn: sqlite3.Connection,
    *,
    grant_type: str,
    client_id: str,
    client_secret: str,
    code: str = "",
    redirect_uri: str = "",
    code_verifier: str = "",
    refresh_token: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if _get_setting(conn, "mcp_enabled") == "false":
        return None, "MCP server is disabled."

    now = time.time()
    _prune_ephemeral_state(now)
    tokens = [t for t in _load_tokens(conn) if float(t.get("refresh_expires_at") or 0) > now]

    if grant_type == "authorization_code":
        entry = _AUTH_CODES.pop(code, None)
        if not entry or float(entry["expires_at"]) < now:
            return None, "invalid_grant"
        eff_client_id = client_id or entry["client_id"]
        if eff_client_id != entry["client_id"]:
            return None, "invalid_client"
        client = _lookup_client(conn, eff_client_id)
        if not client or not _verify_client_secret(client, client_secret):
            return None, "invalid_client"
        if redirect_uri and redirect_uri != entry["redirect_uri"]:
            return None, "invalid_grant"
        if not code_verifier or _pkce_s256(code_verifier) != entry["code_challenge"]:
            return None, "invalid_grant"

        access_tok = f"relay_at_{secrets.token_urlsafe(32)}"
        refresh_tok = f"relay_rt_{secrets.token_urlsafe(32)}"
        session_id = f"sess_{secrets.token_hex(6)}"
        tokens.append(
            {
                "session_id": session_id,
                "client_id": eff_client_id,
                "client_name": entry["client_name"],
                "scope": entry["scope"],
                "access_hash": _sha256_hex(access_tok),
                "refresh_hash": _sha256_hex(refresh_tok),
                "access_expires_at": now + ACCESS_TOKEN_TTL_SECONDS,
                "refresh_expires_at": now + REFRESH_TOKEN_TTL_SECONDS,
                "created_at": _utc_now_iso(),
                "last_used_at": _utc_now_iso(),
                "last_used_epoch": now,
            }
        )
        _save_tokens(conn, tokens)
        append_audit_log(conn, "oauth_token_issued", entry["client_name"], eff_client_id)
        return {
            "access_token": access_tok,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
            "refresh_token": refresh_tok,
            "scope": entry["scope"],
        }, None

    if grant_type == "refresh_token":
        if not refresh_token:
            return None, "invalid_grant"
        rt_hash = _sha256_hex(refresh_token)
        target = next((t for t in tokens if hmac.compare_digest(str(t.get("refresh_hash") or ""), rt_hash)), None)
        if not target:
            return None, "invalid_grant"
        if client_id and client_id != target.get("client_id"):
            return None, "invalid_client"
        client = _lookup_client(conn, str(target.get("client_id") or ""))
        if not client or not _verify_client_secret(client, client_secret):
            return None, "invalid_client"

        new_access = f"relay_at_{secrets.token_urlsafe(32)}"
        new_refresh = f"relay_rt_{secrets.token_urlsafe(32)}"
        target["access_hash"] = _sha256_hex(new_access)
        target["refresh_hash"] = _sha256_hex(new_refresh)
        target["access_expires_at"] = now + ACCESS_TOKEN_TTL_SECONDS
        target["refresh_expires_at"] = now + REFRESH_TOKEN_TTL_SECONDS
        target["last_used_at"] = _utc_now_iso()
        target["last_used_epoch"] = now
        _save_tokens(conn, tokens)
        return {
            "access_token": new_access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
            "refresh_token": new_refresh,
            "scope": target.get("scope", "relay:read relay:write"),
        }, None

    return None, "unsupported_grant_type"


def verify_bearer_token(conn: sqlite3.Connection, bearer_token: str) -> Optional[Dict[str, Any]]:
    if not bearer_token or _get_setting(conn, "mcp_enabled") == "false":
        return None
    if verify_runner_token(conn, bearer_token):
        return {
            "session_id": "runner",
            "client_id": "runner",
            "client_name": "Runner / CLI Token",
            "scope": "relay:read relay:write",
        }
    now = time.time()
    tok_hash = _sha256_hex(bearer_token)
    tokens = _load_tokens(conn)
    for t in tokens:
        if hmac.compare_digest(str(t.get("access_hash") or ""), tok_hash):
            if float(t.get("access_expires_at") or 0) <= now:
                return None
            last_epoch = float(t.get("last_used_epoch") or 0.0)
            if (now - last_epoch) >= TOKEN_LAST_USED_THROTTLE_SECONDS:
                t["last_used_at"] = _utc_now_iso()
                t["last_used_epoch"] = now
                _save_tokens(conn, tokens)
            return {
                "session_id": t.get("session_id", ""),
                "client_id": t.get("client_id", ""),
                "client_name": t.get("client_name", "OAuth Client"),
                "scope": t.get("scope", "relay:read relay:write"),
            }
    return None


# --- Shared domain helpers used by both MCP tools and REST endpoints ---


def get_project_by_slug(conn: sqlite3.Connection, slug: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM projects WHERE slug = ?", (slug.strip().lower(),)).fetchone()


def upsert_document(conn: sqlite3.Connection, project_id: int, name: str, content: str, updated_by: str) -> Dict[str, Any]:
    clean_name = name.strip()
    if not clean_name or "/" in clean_name or ".." in clean_name:
        raise ValueError("Invalid document name.")
    conn.execute(
        """
        INSERT INTO documents (project_id, name, content, updated_by, updated_at)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(project_id, name) DO UPDATE SET
            content = excluded.content,
            updated_by = excluded.updated_by,
            updated_at = CURRENT_TIMESTAMP
        """,
        (project_id, clean_name, content, normalize_author(updated_by, "user")),
    )
    conn.execute("UPDATE projects SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", (project_id,))
    row = conn.execute("SELECT * FROM documents WHERE project_id = ? AND name = ?", (project_id, clean_name)).fetchone()
    return dict(row)


def insert_message(
    conn: sqlite3.Connection,
    project_id: int,
    author: str,
    body: str,
    kind: str = "chat",
    milestone_id: Optional[int] = None,
) -> Dict[str, Any]:
    cur = conn.execute(
        """
        INSERT INTO messages (project_id, author, kind, body, milestone_id)
        VALUES (?, ?, ?, ?, ?)
        """,
        (project_id, normalize_author(author, "user"), (kind or "chat").strip().lower(), body, milestone_id),
    )
    conn.execute("UPDATE projects SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", (project_id,))
    row = conn.execute("SELECT * FROM messages WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


def create_milestone_record(
    conn: sqlite3.Connection,
    project_row: sqlite3.Row,
    *,
    number: str,
    title: str,
    plan_markdown: str = "",
    auto_approve: bool = False,
    created_by: str = "gemini",
    on_notify: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    status = "approved" if auto_approve else "planned"
    author = normalize_author(created_by, "gemini")
    project_id = int(project_row["id"])
    cur = conn.execute(
        """
        INSERT INTO milestones (project_id, number, title, status, plan_snapshot, created_by)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (project_id, str(number).strip(), title.strip(), status, plan_markdown or "", author),
    )
    milestone_id = int(cur.lastrowid)
    if plan_markdown:
        upsert_document(conn, project_id, "PLAN.md", plan_markdown, author)
    msg_body = f"**Milestone {number}: {title}** ({status})"
    if plan_markdown:
        msg_body += "\n\nUpdated `PLAN.md`."
    insert_message(conn, project_id, author, msg_body, kind="plan", milestone_id=milestone_id)
    row = conn.execute("SELECT * FROM milestones WHERE id = ?", (milestone_id,)).fetchone()
    notify_args = ("plan", f"Relay · {project_row['name']}", f"Milestone {number}: {title} ({status})")
    if on_notify is not None:
        on_notify(*notify_args)
    else:
        send_ha_notification(*notify_args)
    return dict(row)


def update_milestone_record(
    conn: sqlite3.Connection,
    milestone_id: int,
    *,
    status: Optional[str] = None,
    report: Optional[str] = None,
    second_eyes: Optional[str] = None,
    commit_hash: Optional[str] = None,
    usage_footer: Optional[str] = None,
    author: str = "antigravity",
    post_thread_update: bool = True,
    on_notify: Optional[Callable[[str, str, str], None]] = None,
) -> Tuple[Dict[str, Any], str]:
    existing = conn.execute(
        """
        SELECT m.*, p.slug AS project_slug, p.name AS project_name
        FROM milestones m
        JOIN projects p ON p.id = m.project_id
        WHERE m.id = ?
        """,
        (milestone_id,),
    ).fetchone()
    if not existing:
        raise LookupError(f"Milestone {milestone_id} not found.")

    new_status = existing["status"]
    if status is not None:
        s = status.strip().lower()
        if s not in VALID_MILESTONE_STATUSES:
            raise ValueError(f"Invalid status '{s}'. Expected one of: {', '.join(VALID_MILESTONE_STATUSES)}.")
        new_status = s

    new_report = existing["report"] if report is None else report
    new_second_eyes = existing["second_eyes"] if second_eyes is None else second_eyes
    new_commit = existing["commit_hash"] if commit_hash is None else commit_hash

    conn.execute(
        """
        UPDATE milestones
        SET status = ?, report = ?, second_eyes = ?, commit_hash = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (new_status, new_report, new_second_eyes, new_commit, milestone_id),
    )
    conn.execute("UPDATE projects SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", (existing["project_id"],))

    if post_thread_update and status is not None and new_status in ("done", "failed"):
        lines = [f"**Milestone {existing['number']}: {existing['title']}** — `{new_status}`"]
        if new_report:
            lines.append(new_report.strip())
        if new_second_eyes:
            lines.append(f"**Second Eyes:** {new_second_eyes.strip()}")
        if new_commit:
            lines.append(f"**Commit:** `{new_commit.strip()}`")
        if usage_footer and usage_footer.strip():
            lines.append(usage_footer.strip())
        insert_message(
            conn,
            int(existing["project_id"]),
            normalize_author(author, "antigravity"),
            "\n\n".join(lines),
            kind="report",
            milestone_id=milestone_id,
        )
        notify_msg = f"M{existing['number']} {existing['title']} → {new_status}"
        if new_second_eyes and new_second_eyes.strip().lower() != "none":
            notify_msg += f" | Second Eyes: {new_second_eyes.strip()[:120]}"
        notify_args = ("milestone_done", f"Relay · {existing['project_name']}", notify_msg)
        if on_notify is not None:
            on_notify(*notify_args)
        else:
            send_ha_notification(*notify_args)

    updated = conn.execute("SELECT * FROM milestones WHERE id = ?", (milestone_id,)).fetchone()
    return dict(updated), str(existing["project_slug"])


# --- MCP Tool Definitions ---

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "list_projects",
        "description": "List Relay projects with open/approved/done milestone counts (excludes archived boards by default).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_archived": {"type": "boolean", "default": False, "description": "Include archived project boards."},
            },
        },
    },
    {
        "name": "create_project",
        "description": "Create a new project channel on Relay.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string", "description": "Short lowercase identifier, e.g. 'my-app'."},
                "name": {"type": "string", "description": "Display name."},
                "description": {"type": "string", "description": "Short summary of the project."},
            },
            "required": ["slug", "name"],
        },
    },
    {
        "name": "read_thread",
        "description": "Read recent messages from a project's message board thread.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string"},
                "limit": {"type": "integer", "default": 30, "minimum": 1, "maximum": 100},
            },
            "required": ["project_slug"],
        },
    },
    {
        "name": "post_message",
        "description": "Post a message to a project thread as gemini, antigravity, user, or system.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string"},
                "author": {"type": "string", "enum": list(VALID_AUTHORS), "default": "gemini"},
                "body": {"type": "string", "description": "Markdown message body."},
                "kind": {"type": "string", "default": "chat"},
                "milestone_id": {"type": "integer"},
            },
            "required": ["project_slug", "body"],
        },
    },
    {
        "name": "list_docs",
        "description": "List stored documents (e.g. GEMINI.md, CODEBASE_MAP.md, PLAN.md) for a project.",
        "inputSchema": {
            "type": "object",
            "properties": {"project_slug": {"type": "string"}},
            "required": ["project_slug"],
        },
    },
    {
        "name": "get_doc",
        "description": "Fetch the full contents of a project document such as GEMINI.md, CODEBASE_MAP.md, or PLAN.md.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string"},
                "name": {"type": "string"},
            },
            "required": ["project_slug", "name"],
        },
    },
    {
        "name": "put_doc",
        "description": "Create or overwrite a project document (e.g. GEMINI.md, CODEBASE_MAP.md, PLAN.md).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string"},
                "name": {"type": "string"},
                "content": {"type": "string"},
                "updated_by": {"type": "string", "enum": list(VALID_AUTHORS), "default": "gemini"},
            },
            "required": ["project_slug", "name", "content"],
        },
    },
    {
        "name": "list_milestones",
        "description": "List milestones for a project, optionally filtered by status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string"},
                "status": {"type": "string", "enum": list(VALID_MILESTONE_STATUSES)},
            },
            "required": ["project_slug"],
        },
    },
    {
        "name": "create_milestone",
        "description": "Create a milestone on a project. Optionally updates PLAN.md and sets status to 'approved' if auto_approve is true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string"},
                "number": {"type": "string", "description": "Milestone number or label, e.g. '1' or '4.2'."},
                "title": {"type": "string"},
                "plan_markdown": {"type": "string", "description": "Full PLAN.md content for this milestone."},
                "auto_approve": {"type": "boolean", "default": False},
                "created_by": {"type": "string", "enum": list(VALID_AUTHORS), "default": "gemini"},
            },
            "required": ["project_slug", "number", "title"],
        },
    },
    {
        "name": "update_milestone",
        "description": "Update a milestone's status, terse report, Second Eyes findings, and commit hash.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "milestone_id": {"type": "integer"},
                "status": {"type": "string", "enum": list(VALID_MILESTONE_STATUSES)},
                "report": {"type": "string"},
                "second_eyes": {"type": "string"},
                "commit_hash": {"type": "string"},
                "author": {"type": "string", "enum": list(VALID_AUTHORS), "default": "antigravity"},
            },
            "required": ["milestone_id"],
        },
    },
    {
        "name": "delete_milestone",
        "description": "Permanently delete a milestone by ID (e.g. to clear an unapproved or obsolete plan).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "milestone_id": {"type": "integer"},
            },
            "required": ["milestone_id"],
        },
    },
    {
        "name": "get_pending_work",
        "description": "Single-call inbox check returning work waiting for Gemini (completed/failed milestones to review) or Antigravity (approved milestones to execute).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {"type": "string", "enum": ["gemini", "antigravity", "all"], "default": "all"},
            },
        },
    },
]

_WRITE_TOOLS = {
    "create_project",
    "post_message",
    "put_doc",
    "create_milestone",
    "update_milestone",
    "delete_milestone",
}


def _tool_result(data: Any) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]}


def _tool_error(message: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _execute_tool(
    conn: sqlite3.Connection,
    name: str,
    args: Dict[str, Any],
    on_change: Optional[Callable[[str, str], None]] = None,
    session: Optional[Dict[str, Any]] = None,
    on_notify: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    scopes = set(normalize_scope(str((session or {}).get("scope") or "relay:read relay:write")).split())
    if name in _WRITE_TOOLS:
        if "relay:write" not in scopes:
            return _tool_error("Insufficient scope: 'relay:write' is required for this tool.")
        if _get_setting(conn, "mcp_allow_writes") == "false":
            return _tool_error("Writes via MCP are currently disabled in Relay settings.")
    else:
        if "relay:read" not in scopes and "relay:write" not in scopes:
            return _tool_error("Insufficient scope: 'relay:read' is required for this tool.")

    if name == "list_projects":
        include_archived = bool(args.get("include_archived", False))
        where_clause = "" if include_archived else "WHERE p.archived = 0"
        rows = conn.execute(
            f"""
            SELECT p.*,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'planned') AS planned_count,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'approved') AS approved_count,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'running') AS running_count,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'done') AS done_count
            FROM projects p
            {where_clause}
            ORDER BY p.updated_at DESC, p.id DESC
            """
        ).fetchall()
        return _tool_result([dict(r) for r in rows])

    if name == "create_project":
        slug = normalize_slug(str(args.get("slug") or ""))
        proj_name = str(args.get("name") or "").strip()
        if not proj_name:
            return _tool_error("name is required.")
        desc = str(args.get("description") or "").strip()
        existing = get_project_by_slug(conn, slug)
        if existing:
            return _tool_result(dict(existing))
        cur = conn.execute(
            "INSERT INTO projects (slug, name, description) VALUES (?, ?, ?)",
            (slug, proj_name, desc),
        )
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (cur.lastrowid,)).fetchone()
        if on_change:
            on_change("project", slug)
        return _tool_result(dict(row))

    if name == "read_thread":
        proj = get_project_by_slug(conn, str(args.get("project_slug") or ""))
        if not proj:
            return _tool_error(f"Project '{args.get('project_slug')}' not found.")
        limit = max(1, min(100, int(args.get("limit") or 30)))
        rows = conn.execute(
            "SELECT * FROM (SELECT * FROM messages WHERE project_id = ? ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
            (proj["id"], limit),
        ).fetchall()
        return _tool_result({"project": proj["slug"], "messages": [dict(r) for r in rows]})

    if name == "post_message":
        slug = str(args.get("project_slug") or "")
        proj = get_project_by_slug(conn, slug)
        if not proj:
            return _tool_error(f"Project '{slug}' not found.")
        body = str(args.get("body") or "").strip()
        if not body:
            return _tool_error("body is required.")
        msg = insert_message(
            conn,
            int(proj["id"]),
            str(args.get("author") or "gemini"),
            body,
            kind=str(args.get("kind") or "chat"),
            milestone_id=args.get("milestone_id"),
        )
        if on_change:
            on_change("message", str(proj["slug"]))
        return _tool_result(msg)

    if name == "list_docs":
        proj = get_project_by_slug(conn, str(args.get("project_slug") or ""))
        if not proj:
            return _tool_error(f"Project '{args.get('project_slug')}' not found.")
        rows = conn.execute(
            "SELECT id, name, updated_by, updated_at, LENGTH(content) AS size_bytes FROM documents WHERE project_id = ? ORDER BY name ASC",
            (proj["id"],),
        ).fetchall()
        return _tool_result({"project": proj["slug"], "docs": [dict(r) for r in rows]})

    if name == "get_doc":
        proj = get_project_by_slug(conn, str(args.get("project_slug") or ""))
        if not proj:
            return _tool_error(f"Project '{args.get('project_slug')}' not found.")
        doc_name = str(args.get("name") or "").strip()
        row = conn.execute(
            "SELECT * FROM documents WHERE project_id = ? AND name = ?",
            (proj["id"], doc_name),
        ).fetchone()
        if not row:
            return _tool_error(f"Document '{doc_name}' not found in '{proj['slug']}'.")
        return _tool_result(dict(row))

    if name == "put_doc":
        proj = get_project_by_slug(conn, str(args.get("project_slug") or ""))
        if not proj:
            return _tool_error(f"Project '{args.get('project_slug')}' not found.")
        doc = upsert_document(
            conn,
            int(proj["id"]),
            str(args.get("name") or ""),
            str(args.get("content") or ""),
            str(args.get("updated_by") or "gemini"),
        )
        if on_change:
            on_change("doc", str(proj["slug"]))
        return _tool_result(doc)

    if name == "list_milestones":
        proj = get_project_by_slug(conn, str(args.get("project_slug") or ""))
        if not proj:
            return _tool_error(f"Project '{args.get('project_slug')}' not found.")
        status_filter = args.get("status")
        if status_filter:
            rows = conn.execute(
                "SELECT * FROM milestones WHERE project_id = ? AND status = ? ORDER BY id DESC",
                (proj["id"], status_filter),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM milestones WHERE project_id = ? ORDER BY id DESC",
                (proj["id"],),
            ).fetchall()
        return _tool_result({"project": proj["slug"], "milestones": [dict(r) for r in rows]})

    if name == "create_milestone":
        proj = get_project_by_slug(conn, str(args.get("project_slug") or ""))
        if not proj:
            return _tool_error(f"Project '{args.get('project_slug')}' not found.")
        ms = create_milestone_record(
            conn,
            proj,
            number=str(args.get("number") or ""),
            title=str(args.get("title") or ""),
            plan_markdown=str(args.get("plan_markdown") or ""),
            auto_approve=bool(args.get("auto_approve", False)),
            created_by=str(args.get("created_by") or "gemini"),
            on_notify=on_notify,
        )
        if on_change:
            on_change("milestone", str(proj["slug"]))
        return _tool_result(ms)

    if name == "update_milestone":
        ms, proj_slug = update_milestone_record(
            conn,
            int(args["milestone_id"]),
            status=args.get("status"),
            report=args.get("report"),
            second_eyes=args.get("second_eyes"),
            commit_hash=args.get("commit_hash"),
            author=str(args.get("author") or "antigravity"),
            on_notify=on_notify,
        )
        if on_change:
            on_change("milestone", proj_slug)
        return _tool_result(ms)

    if name == "delete_milestone":
        ms_id = int(args["milestone_id"])
        row = conn.execute(
            """
            SELECT m.id, p.slug AS project_slug
            FROM milestones m
            JOIN projects p ON p.id = m.project_id
            WHERE m.id = ?
            """,
            (ms_id,),
        ).fetchone()
        if not row:
            return _tool_error(f"Milestone {ms_id} not found.")
        conn.execute("DELETE FROM milestones WHERE id = ?", (ms_id,))
        proj_slug = str(row["project_slug"])
        if on_change:
            on_change("milestone", proj_slug)
        return _tool_result({"deleted": ms_id, "project_slug": proj_slug})

    if name == "get_pending_work":
        role = str(args.get("role") or "all").strip().lower()
        out: Dict[str, Any] = {}
        if role in ("antigravity", "all"):
            rows = conn.execute(
                """
                SELECT m.id, p.slug AS project_slug, p.name AS project_name, m.number, m.title, m.status, m.updated_at
                FROM milestones m
                JOIN projects p ON p.id = m.project_id
                WHERE m.status = 'approved' AND p.archived = 0
                ORDER BY m.updated_at ASC, m.id ASC
                """
            ).fetchall()
            out["approved_for_antigravity"] = [dict(r) for r in rows]
        if role in ("gemini", "all"):
            rows = conn.execute(
                """
                SELECT m.id, p.slug AS project_slug, p.name AS project_name, m.number, m.title, m.status,
                       m.report, m.second_eyes, m.commit_hash, m.updated_at
                FROM milestones m
                JOIN projects p ON p.id = m.project_id
                WHERE m.status IN ('done', 'failed') AND p.archived = 0
                ORDER BY m.updated_at DESC, m.id DESC
                LIMIT 10
                """
            ).fetchall()
            out["recent_results_for_gemini"] = [dict(r) for r in rows]
        proj_rows = conn.execute(
            "SELECT slug, name, updated_at FROM projects WHERE archived = 0 ORDER BY updated_at DESC LIMIT 20"
        ).fetchall()
        out["projects"] = [dict(r) for r in proj_rows]
        return _tool_result(out)

    return _tool_error(f"Unknown tool: {name}")


def handle_mcp_rpc(
    conn: sqlite3.Connection,
    payload: Dict[str, Any],
    session: Dict[str, Any],
    on_change: Optional[Callable[[str, str], None]] = None,
    on_notify: Optional[Callable[[str, str, str], None]] = None,
) -> Optional[Dict[str, Any]]:
    req_id = payload.get("id")
    method = str(payload.get("method") or "")
    params = payload.get("params") or {}

    # Notifications have no id and expect no response body.
    if method.startswith("notifications/") or req_id is None and method == "initialized":
        return None

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or MCP_PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_proto or MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "relay-mcp", "version": "0.3.4"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        client_id = str(session.get("client_id") or "")
        detail = f"project={arguments.get('project_slug', arguments.get('milestone_id', ''))}"
        try:
            result = _execute_tool(conn, tool_name, arguments, on_change=on_change, session=session, on_notify=on_notify)
            action = f"tool_failed:{tool_name}" if result.get("isError") else f"tool:{tool_name}"
            append_audit_log(conn, action, detail, client_id)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except (ValueError, LookupError) as exc:
            append_audit_log(conn, f"tool_failed:{tool_name}", f"{detail} err={type(exc).__name__}", client_id)
            return {"jsonrpc": "2.0", "id": req_id, "result": _tool_error(str(exc))}
        except Exception:
            logger.exception("Unexpected error executing MCP tool '%s'", tool_name)
            append_audit_log(conn, f"tool_failed:{tool_name}", f"{detail} err=internal", client_id)
            return {"jsonrpc": "2.0", "id": req_id, "result": _tool_error("Internal server error.")}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }
