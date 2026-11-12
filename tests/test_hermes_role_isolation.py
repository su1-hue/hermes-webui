"""Phase 2 — open sign-in + role-gated tools: per-user isolation tests.

Covers the Phase-2 contract end-to-end:

  * any verified Authentik user signs in and gets their own isolated profile
    (even with an empty ``groups`` claim, or no ``email`` claim at all);
  * admin is determined ONLY by ``hermes-admins`` group membership — the old
    operator-email rule is gone, so ``su1@vr2.in`` without that group is NOT an
    admin;
  * the server-side role gate refuses non-admins on host-touching routes
    (terminal / MCP / cron / git) with 403 while leaving the workspace-confined
    ``/api/file`` and ``/api/workspace`` routes open to everyone;
  * the non-admin agent toolset is forced to the safe allowlist (no
    terminal / file / cron / MCP / code-execution);
  * the OIDC crypto checks are intact: a tampered signature, issuer, audience,
    nonce or expiry is still rejected;
  * the OIDC callback never returns a 5xx or raw JSON;
  * per-user profile homes are filesystem-isolated (alice's data is not under
    bob's home).

Unit-style: the routes are driven directly with a fake request handler and the
upstream OIDC provider is faked by monkeypatching
``api.auth_oidc.complete_authorization_code_flow``. The token-crypto tests use
REAL HS256 JWTs through the real ``api.auth_oidc._validate_id_token`` so no
signature / issuer / audience / nonce / expiry check is weakened. A temp server
instance runs on a free 127.0.0.1 port (never 12363, the production port).

Run with the project's one command (only already-installed packages):

    /home/realmont/services/odysseus/venv/bin/python -m pytest \
        tests/test_hermes_role_isolation.py -q
"""

from __future__ import annotations

import io
import json
import re
import socket
import time
import urllib.parse
from types import SimpleNamespace

import pytest

import api.auth as auth
import api.auth_oidc as auth_oidc
import api.profiles as profiles
import api.routes as routes
import api.streaming as streaming


# ---------------------------------------------------------------------------
# Fake request handler (same contract as tests/test_sso_phase_c_isolation.py)
# ---------------------------------------------------------------------------


class FakeHeaders(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class RouteFakeHandler:
    """Minimal BaseHTTPRequestHandler stand-in for route unit tests."""

    def __init__(self):
        self.headers = FakeHeaders({"Host": "localhost:8787"})
        self.request = SimpleNamespace(
            method="GET", path="/", scheme="http", host="localhost:8787"
        )
        self.wfile = io.BytesIO()
        self.status = None
        self.sent_headers = []

    def send_response(self, status):
        self.status = status

    def send_header(self, key, value):
        self.sent_headers.append((key, value))

    def end_headers(self):
        pass

    def header_values(self, name):
        needle = name.lower()
        return [value for key, value in self.sent_headers if key.lower() == needle]


def _body(handler) -> str:
    return handler.wfile.getvalue().decode("utf-8", "replace")


def _get(handler, path, query="") -> RouteFakeHandler:
    routes.handle_get(handler, SimpleNamespace(path=path, query=query))
    return handler


def _is_clean_html(body: str) -> bool:
    return "<html" in body.lower() or body.lstrip().lower().startswith("<!doctype")


@pytest.fixture(autouse=True)
def _clear_request_profile():
    """Every test starts with a clean thread-local profile context."""
    profiles.clear_request_profile()
    yield
    profiles.clear_request_profile()


# ---------------------------------------------------------------------------
# Harness guard — temp instance on a free 127.0.0.1 port, never 12363
# ---------------------------------------------------------------------------


def test_temp_instance_is_loopback_and_not_production_port(base_url):
    parsed = urllib.parse.urlparse(base_url)
    assert parsed.scheme == "http"
    assert parsed.hostname in ("127.0.0.1", "localhost")
    # 12363 is the LIVE Hermes WebUI port — the test must never bind it.
    assert parsed.port != 12363
    # The session-scoped temp server is actually accepting connections.
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5):
        pass


# ---------------------------------------------------------------------------
# Admin = hermes-admins group ONLY (real identity derivation)
# ---------------------------------------------------------------------------


def test_admin_only_via_hermes_admins_group():
    result = {
        "email": "admin@ex.com",
        "subject": "sub-a",
        "claims": {"groups": ["hermes-admins", "hermes-users"]},
    }
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is True
    assert ident["profile"] == "default"
    assert "hermes-admins" in ident["groups"]


def test_hermes_admins_group_as_comma_string_is_admin():
    # Groups may arrive as a single comma-separated string claim.
    result = {
        "email": "admin@ex.com",
        "subject": "sub-a",
        "claims": {"groups": "hermes-admins,hermes-users"},
    }
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is True
    assert ident["profile"] == "default"


def test_su1_without_hermes_admins_is_not_admin():
    # The operator-email admin rule was removed: even the primary operator
    # address is NOT an admin unless it is in the hermes-admins group.
    result = {
        "email": "su1@vr2.in",
        "subject": "sub-su1",
        "claims": {"groups": ["hermes-users"]},
    }
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is False
    assert ident["profile"] != "default"
    assert re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", ident["profile"])


def test_no_groups_is_not_admin_and_gets_own_profile():
    result = {"email": "alice@ex.com", "subject": "sub-alice", "claims": {}}
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is False
    assert ident["groups"] == []
    assert ident["profile"] != "default"


def test_profile_slug_is_deterministic_and_stable():
    p1 = routes._hermes_profile_for_identity("alice@ex.com", "sub-alice")
    p2 = routes._hermes_profile_for_identity("Alice@Ex.com", "sub-alice")
    assert p1 == p2  # case-insensitive local-part
    assert p1 != "default"
    assert re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", p1)


# ---------------------------------------------------------------------------
# Open sign-in via _enforce_allowlist (allow_any)
# ---------------------------------------------------------------------------


def test_allow_any_accepts_user_with_no_groups():
    # Open sign-in: a verified user with an empty groups claim is allowed in.
    auth_oidc._enforce_allowlist(
        {"sub": "s", "groups": []},
        allow_claim="groups",
        allow_values=["hermes-users", "hermes-admins"],
        allow_any=True,
    )  # no raise


def test_allow_any_accepts_user_with_missing_groups_claim():
    auth_oidc._enforce_allowlist(
        {"sub": "s"},
        allow_claim="groups",
        allow_values=["hermes-users", "hermes-admins"],
        allow_any=True,
    )  # no raise


def test_strict_allowlist_accepts_matching_group():
    auth_oidc._enforce_allowlist(
        {"groups": ["hermes-users"]},
        allow_claim="groups",
        allow_values=["hermes-users", "hermes-admins"],
        allow_any=False,
    )  # no raise


def test_strict_allowlist_rejects_non_matching_group():
    with pytest.raises(auth_oidc.OIDCAuthError) as excinfo:
        auth_oidc._enforce_allowlist(
            {"groups": ["some-other-group"]},
            allow_claim="groups",
            allow_values=["hermes-users", "hermes-admins"],
            allow_any=False,
        )
    assert excinfo.value.status_code == 403


def test_strict_allowlist_rejects_missing_group_claim():
    with pytest.raises(auth_oidc.OIDCAuthError) as excinfo:
        auth_oidc._enforce_allowlist(
            {"sub": "s"},
            allow_claim="groups",
            allow_values=["hermes-users", "hermes-admins"],
            allow_any=False,
        )
    assert excinfo.value.status_code == 403


# ---------------------------------------------------------------------------
# OIDC callback — real identity derivation + first-login + session binding
# (the upstream provider is faked by monkeypatching
#  api.auth_oidc.complete_authorization_code_flow; the REAL
#  routes._hermes_identity_from_oidc runs)
# ---------------------------------------------------------------------------


def _callback(monkeypatch, *, result, query="state=abc&code=xyz"):
    cap = {"create_profile": [], "session": [], "register": []}
    monkeypatch.setattr(
        auth_oidc, "complete_authorization_code_flow",
        lambda *a, **k: result,
    )
    monkeypatch.setattr(
        profiles, "create_profile_api",
        lambda name, *a, **k: cap["create_profile"].append(name),
    )
    monkeypatch.setattr(
        auth, "create_session",
        lambda **kw: cap["session"].append(kw) or "tok.sig",
    )
    monkeypatch.setattr(auth, "set_auth_cookie", lambda *a, **k: None)
    monkeypatch.setattr(
        auth, "_build_profile_cookie_header", lambda name, _v: f"profile={name}"
    )
    monkeypatch.setattr(
        routes, "_register_oidc_user",
        lambda identity: cap["register"].append(identity),
    )
    h = _get(RouteFakeHandler(), "/api/auth/oidc/callback", query)
    return h, cap


def _callback_raise(monkeypatch, exc, *, query="state=abc&code=xyz"):
    def _raise(*_a, **_k):
        raise exc

    monkeypatch.setattr(auth_oidc, "complete_authorization_code_flow", _raise)
    return _get(RouteFakeHandler(), "/api/auth/oidc/callback", query)


def test_callback_no_groups_user_gets_own_profile_and_autocreate(monkeypatch):
    result = {
        "next_path": None,
        "subject": "sub-alice",
        "email": "alice@ex.com",
        "claims": {"sub": "sub-alice", "email": "alice@ex.com", "groups": []},
    }
    h, cap = _callback(monkeypatch, result=result)

    expected_profile = routes._hermes_profile_for_identity("alice@ex.com", "sub-alice")
    assert h.status == 302
    assert cap["create_profile"] == [expected_profile]
    assert cap["session"] and cap["session"][0]["bound_profile"] == expected_profile
    assert cap["session"][0]["auth_type"] == "oidc"
    assert cap["session"][0]["username"] == "alice@ex.com"
    assert cap["session"][0]["extra"]["admin"] is False
    assert cap["register"][0]["profile"] == expected_profile
    assert any(f"profile={expected_profile}" in c for c in h.header_values("Set-Cookie"))


def test_callback_su1_without_admins_is_not_admin(monkeypatch):
    result = {
        "next_path": None,
        "subject": "sub-su1",
        "email": "su1@vr2.in",
        "claims": {"sub": "sub-su1", "email": "su1@vr2.in", "groups": ["hermes-users"]},
    }
    h, cap = _callback(monkeypatch, result=result)

    assert h.status == 302
    assert cap["session"][0]["extra"]["admin"] is False
    assert cap["session"][0]["bound_profile"] != "default"
    # A non-admin still gets their per-user profile auto-created.
    assert cap["create_profile"] == [cap["session"][0]["bound_profile"]]


def test_callback_hermes_admins_admin_binds_default_without_autocreate(monkeypatch):
    result = {
        "next_path": None,
        "subject": "sub-root",
        "email": "root@ex.com",
        "claims": {"sub": "sub-root", "email": "root@ex.com", "groups": ["hermes-admins"]},
    }
    h, cap = _callback(monkeypatch, result=result)

    assert h.status == 302
    assert cap["session"][0]["extra"]["admin"] is True
    assert cap["session"][0]["bound_profile"] == "default"
    assert cap["create_profile"] == []  # default already exists; no auto-create
    assert any("profile=default" in c for c in h.header_values("Set-Cookie"))


def test_callback_missing_email_uses_sub_as_username(monkeypatch):
    # A user whose ID token carries no email claim still gets a session.
    result = {
        "next_path": None,
        "subject": "sub-noemail",
        "email": "",
        "claims": {"sub": "sub-noemail", "groups": []},
    }
    h, cap = _callback(monkeypatch, result=result)

    assert h.status == 302
    assert cap["session"][0]["username"] == "sub-noemail"
    assert cap["session"][0]["extra"]["admin"] is False
    assert cap["session"][0]["bound_profile"] != "default"
    assert cap["create_profile"] == [cap["session"][0]["bound_profile"]]


def test_callback_registers_user_in_registry(monkeypatch):
    result = {
        "next_path": None,
        "subject": "sub-bob",
        "email": "bob@ex.com",
        "claims": {"sub": "sub-bob", "email": "bob@ex.com", "groups": ["hermes-users"]},
    }
    _h, cap = _callback(monkeypatch, result=result)

    assert len(cap["register"]) == 1
    reg = cap["register"][0]
    assert reg["email"] == "bob@ex.com"
    assert reg["sub"] == "sub-bob"
    assert reg["is_admin"] is False
    assert "hermes-users" in reg["groups"]


# ---------------------------------------------------------------------------
# /api/admin/users — admin sees all users + profiles; non-admin denied
# ---------------------------------------------------------------------------


def test_admin_users_sees_all_users_and_profiles(monkeypatch):
    monkeypatch.setattr(
        auth,
        "ensure_trusted_auth_session",
        lambda h: {"admin": True, "username": "root", "bound_profile": "default"},
    )
    monkeypatch.setattr(
        routes,
        "_load_user_registry",
        lambda: {
            "sub-a": {
                "email": "alice@ex.com",
                "sub": "sub-a",
                "profile": "alice-abc123",
                "admin": False,
                "groups": ["hermes-users"],
                "first_login": "2026-11-01",
                "last_login": "2026-11-02",
            },
            "sub-b": {
                "email": "root@ex.com",
                "sub": "sub-b",
                "profile": "default",
                "admin": True,
                "groups": ["hermes-admins"],
                "first_login": "2026-11-01",
                "last_login": "2026-11-03",
            },
        },
    )
    monkeypatch.setattr(profiles, "get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(
        profiles, "list_profiles_api",
        lambda *a, **k: [{"name": "default"}, {"name": "alice-abc123"}],
    )

    h = _get(RouteFakeHandler(), "/api/admin/users")
    assert h.status == 200
    payload = json.loads(_body(h))
    assert payload["admin"] is True
    assert payload["profiles"] == ["default", "alice-abc123"]
    # The admin sees EVERY registered user (all-users view).
    emails = {u["email"] for u in payload["users"]}
    assert emails == {"alice@ex.com", "root@ex.com"}


def test_admin_users_forbidden_for_non_admin(monkeypatch):
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": False, "username": "alice"},
    )
    h = _get(RouteFakeHandler(), "/api/admin/users")
    assert h.status == 403


def test_admin_users_forbidden_without_session(monkeypatch):
    monkeypatch.setattr(auth, "ensure_trusted_auth_session", lambda h: None)
    h = _get(RouteFakeHandler(), "/api/admin/users")
    assert h.status == 403


# ---------------------------------------------------------------------------
# Server-side host-route gate — non-admins refused on terminal/MCP/cron/git
# ---------------------------------------------------------------------------


def _gate(monkeypatch, session_info, *, auth_enabled=True, path="/api/terminal/status"):
    monkeypatch.setattr(auth, "is_auth_enabled", lambda: auth_enabled)
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session", lambda h: session_info
    )
    h = RouteFakeHandler()
    refused = routes._hermes_host_route_refused(
        h, SimpleNamespace(path=path, query="")
    )
    return refused, h


def test_host_route_refused_for_non_admin_oidc_session(monkeypatch):
    refused, h = _gate(monkeypatch, {"auth_type": "oidc", "admin": False})
    assert refused is True
    assert h.status == 403
    assert "hermes-admins" in _body(h)


@pytest.mark.parametrize(
    "gated_path",
    [
        "/api/terminal/status",
        "/api/terminal/run",
        "/api/mcp/servers",
        "/api/crons/list",
        "/api/git/status",
    ],
)
def test_host_route_refused_for_all_gated_prefixes(monkeypatch, gated_path):
    refused, h = _gate(
        monkeypatch, {"auth_type": "oidc", "admin": False}, path=gated_path
    )
    assert refused is True
    assert h.status == 403


def test_host_route_not_gated_for_workspace_and_file_routes(monkeypatch):
    # /api/file/* and /api/workspace/* are workspace-confined to the caller's
    # own profile home, so they are NOT admin-only.
    for open_path in ("/api/file/read", "/api/workspace/list"):
        refused, h = _gate(
            monkeypatch, {"auth_type": "oidc", "admin": False}, path=open_path
        )
        assert refused is False, f"{open_path} should not be gated"
        assert h.status is None  # no error response was sent


def test_host_route_allowed_for_admin(monkeypatch):
    refused, h = _gate(monkeypatch, {"auth_type": "oidc", "admin": True})
    assert refused is False
    assert h.status is None


def test_host_route_fail_closed_when_session_missing(monkeypatch):
    # No trusted session at all -> refuse (fail closed), not let through.
    refused, h = _gate(monkeypatch, None)
    assert refused is True
    assert h.status == 403


def test_host_route_allowed_when_auth_disabled(monkeypatch):
    # The auth-disabled operator path has no per-user identity to gate.
    refused, h = _gate(
        monkeypatch, None, auth_enabled=False, path="/api/terminal/status"
    )
    assert refused is False
    assert h.status is None


def test_host_route_allowed_for_trusted_password_session(monkeypatch):
    # A trusted/password (operator) session is not a per-user OIDC profile.
    refused, h = _gate(monkeypatch, {"auth_type": "password", "admin": False})
    assert refused is False
    assert h.status is None


def test_chokepoint_get_terminal_non_admin_is_403(monkeypatch):
    # The gate is wired into handle_get before normal dispatch.
    monkeypatch.setattr(auth, "is_auth_enabled", lambda: True)
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"auth_type": "oidc", "admin": False},
    )
    h = _get(RouteFakeHandler(), "/api/terminal/status")
    assert h.status == 403
    assert "hermes-admins" in _body(h)


def test_chokepoint_post_crons_non_admin_is_403(monkeypatch):
    # The gate is wired into handle_post before normal dispatch.
    monkeypatch.setattr(auth, "is_auth_enabled", lambda: True)
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"auth_type": "oidc", "admin": False},
    )
    handler = RouteFakeHandler()
    handled = routes.handle_post(
        handler, SimpleNamespace(path="/api/crons/list", query="")
    )
    assert handled is True
    assert handler.status == 403
    assert "hermes-admins" in _body(handler)


# ---------------------------------------------------------------------------
# Non-admin agent toolset restriction (streaming.py)
# ---------------------------------------------------------------------------


def test_non_admin_profile_forced_to_safe_toolsets():
    full = ["terminal", "file", "cron", "mcp", "code_execution", "web"]
    out = streaming._apply_non_admin_toolset_restriction("alice-abc123", full)
    assert out == list(streaming._NON_ADMIN_TOOLSETS)


def test_safe_toolsets_exclude_all_host_tools():
    out = streaming._apply_non_admin_toolset_restriction("alice-abc123", ["terminal"])
    for host_tool in ("terminal", "file", "cron", "mcp", "code_execution"):
        assert host_tool not in out


def test_default_profile_keeps_full_toolsets():
    full = ["terminal", "file", "cron", "mcp"]
    assert (
        streaming._apply_non_admin_toolset_restriction("default", full) == full
    )


def test_auth_disabled_operator_keeps_full_toolsets():
    full = ["terminal", "file", "cron", "mcp"]
    assert streaming._apply_non_admin_toolset_restriction(None, full) == full


# ---------------------------------------------------------------------------
# Token crypto — tampered tokens are still rejected (REAL _validate_id_token)
# ---------------------------------------------------------------------------

_OIDC_SECRET = "test-provider-secret"
_OIDC_ISSUER = "https://issuer.example"
_OIDC_CLIENT_ID = "webui-client"
_OIDC_NONCE = "nonce-role"
_OIDC_JWKS = "https://issuer.example/jwks"

_BASE_CLAIMS = {
    "iss": _OIDC_ISSUER,
    "aud": _OIDC_CLIENT_ID,
    "exp": 32503680000,  # far future
    "nonce": _OIDC_NONCE,
    "sub": "sub-role",
}


def _signed_hs256_jwt(secret, header, claims):
    import hashlib
    import hmac

    header_b64 = auth_oidc._b64u(
        json.dumps(header, separators=(",", ":")).encode("utf-8")
    )
    claims_b64 = auth_oidc._b64u(
        json.dumps(claims, separators=(",", ":")).encode("utf-8")
    )
    signed = f"{header_b64}.{claims_b64}".encode("ascii")
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
    return f"{header_b64}.{claims_b64}.{auth_oidc._b64u(digest)}"


def _validate(token, **over):
    kwargs = dict(
        client_id=_OIDC_CLIENT_ID,
        issuer=_OIDC_ISSUER,
        nonce=_OIDC_NONCE,
        jwks_uri=_OIDC_JWKS,
        client_secret=_OIDC_SECRET,
    )
    kwargs.update(over)
    return auth_oidc._validate_id_token(token, **kwargs)


def test_valid_hs256_id_token_accepted():
    token = _signed_hs256_jwt(_OIDC_SECRET, {"alg": "HS256"}, dict(_BASE_CLAIMS))
    claims = _validate(token)
    assert claims["sub"] == "sub-role"


def test_rejects_token_signed_with_wrong_secret():
    token = _signed_hs256_jwt(
        "attacker-secret", {"alg": "HS256"}, dict(_BASE_CLAIMS)
    )
    with pytest.raises(auth_oidc.OIDCAuthError, match="signature verification failed"):
        _validate(token)


def test_rejects_tampered_issuer():
    claims = dict(_BASE_CLAIMS)
    claims["iss"] = "https://evil.example"
    token = _signed_hs256_jwt(_OIDC_SECRET, {"alg": "HS256"}, claims)
    with pytest.raises(auth_oidc.OIDCAuthError, match="issuer did not match"):
        _validate(token)


def test_rejects_tampered_audience():
    claims = dict(_BASE_CLAIMS)
    claims["aud"] = "other-client"
    token = _signed_hs256_jwt(_OIDC_SECRET, {"alg": "HS256"}, claims)
    with pytest.raises(auth_oidc.OIDCAuthError, match="audience did not include"):
        _validate(token)


def test_rejects_tampered_nonce():
    claims = dict(_BASE_CLAIMS)
    claims["nonce"] = "someone-elses-nonce"
    token = _signed_hs256_jwt(_OIDC_SECRET, {"alg": "HS256"}, claims)
    with pytest.raises(auth_oidc.OIDCAuthError, match="nonce did not match"):
        _validate(token)


def test_rejects_expired_token():
    claims = dict(_BASE_CLAIMS)
    claims["exp"] = int(time.time()) - 1000
    token = _signed_hs256_jwt(_OIDC_SECRET, {"alg": "HS256"}, claims)
    with pytest.raises(auth_oidc.OIDCAuthError, match="expired"):
        _validate(token)


def test_complete_authorization_code_flow_end_to_end(monkeypatch):
    """Full code -> token -> verified-claims path, crypto checks intact."""
    secret = "e2e-client-secret"
    nonce = "nonce-e2e"
    claims = dict(_BASE_CLAIMS, nonce=nonce, sub="sub-e2e", email="e2e@ex.com")
    claims["groups"] = ["hermes-users"]
    token = _signed_hs256_jwt(secret, {"alg": "HS256"}, claims)

    monkeypatch.setattr(
        auth_oidc,
        "_resolve_oidc_config",
        lambda: {
            "issuer": _OIDC_ISSUER,
            "client_id": _OIDC_CLIENT_ID,
            "client_secret": secret,
            "redirect_uri": "https://host.example/api/auth/oidc/callback",
            "scopes": ["openid", "email"],
            "allow_claim": "groups",
            "allow_values": ["hermes-users", "hermes-admins"],
            "allow_any": False,
            "token_auth_method": "auto",
        },
    )

    def _consume(state):
        if state != "state-e2e":
            return None
        return {"nonce": nonce, "code_verifier": "verifier-e2e", "next_path": "/"}

    monkeypatch.setattr(auth_oidc, "_consume_pending_flow", _consume)
    monkeypatch.setattr(
        auth_oidc,
        "_get_discovery_document",
        lambda issuer: {
            "issuer": issuer,
            "token_endpoint": "https://issuer.example/token",
            "jwks_uri": _OIDC_JWKS,
        },
    )
    form: dict = {}
    monkeypatch.setattr(
        auth_oidc,
        "_post_form_json",
        lambda url, f, headers=None: form.update(f) or {"id_token": token},
    )

    result = auth_oidc.complete_authorization_code_flow(
        "https://host.example", "state-e2e", "code-e2e"
    )

    assert result["subject"] == "sub-e2e"
    assert result["email"] == "e2e@ex.com"
    assert result["claims"]["groups"] == ["hermes-users"]
    # PKCE verifier and grant type were sent to the token endpoint.
    assert form["code_verifier"] == "verifier-e2e"
    assert form["grant_type"] == "authorization_code"


def test_complete_authorization_code_flow_rejects_disallowed_group(monkeypatch):
    """With strict (non-open) sign-in, a group outside the allowlist is 403."""
    secret = "strict-secret"
    nonce = "nonce-strict"
    claims = dict(_BASE_CLAIMS, nonce=nonce, sub="sub-x")
    claims["groups"] = ["some-other-group"]
    token = _signed_hs256_jwt(secret, {"alg": "HS256"}, claims)

    monkeypatch.setattr(
        auth_oidc,
        "_resolve_oidc_config",
        lambda: {
            "issuer": _OIDC_ISSUER,
            "client_id": _OIDC_CLIENT_ID,
            "client_secret": secret,
            "redirect_uri": "https://host.example/api/auth/oidc/callback",
            "scopes": ["openid", "email"],
            "allow_claim": "groups",
            "allow_values": ["hermes-users", "hermes-admins"],
            "allow_any": False,
            "token_auth_method": "auto",
        },
    )
    monkeypatch.setattr(
        auth_oidc,
        "_consume_pending_flow",
        lambda state: {"nonce": nonce, "code_verifier": "v", "next_path": "/"}
        if state == "state-s"
        else None,
    )
    monkeypatch.setattr(
        auth_oidc,
        "_get_discovery_document",
        lambda issuer: {
            "issuer": issuer,
            "token_endpoint": "https://issuer.example/token",
            "jwks_uri": _OIDC_JWKS,
        },
    )
    monkeypatch.setattr(
        auth_oidc, "_post_form_json",
        lambda url, f, headers=None: {"id_token": token},
    )

    with pytest.raises(auth_oidc.OIDCAuthError) as excinfo:
        auth_oidc.complete_authorization_code_flow(
            "https://host.example", "state-s", "code-s"
        )
    assert excinfo.value.status_code == 403


# ---------------------------------------------------------------------------
# OIDC callback — never 5xx, never raw JSON; one-shot state retry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("upstream_status", [500, 502, 503])
def test_callback_upstream_5xx_maps_to_424_clean_html(monkeypatch, upstream_status):
    h = _callback_raise(
        monkeypatch,
        auth_oidc.OIDCAuthError("upstream failure", status_code=upstream_status),
    )
    assert h.status == 424
    assert h.status < 500, "the OIDC callback must never return a 5xx"
    body = _body(h)
    assert not body.lstrip().startswith("{"), "callback leaked raw JSON"
    assert _is_clean_html(body)


def test_callback_invalid_state_gets_one_auto_retry(monkeypatch):
    h = _callback_raise(
        monkeypatch,
        auth_oidc.OIDCAuthError("invalid state", status_code=401),
    )
    assert h.status == 302
    assert h.header_values("Location") == ["/api/auth/oidc/start?next=/"]
    assert h.header_values("Set-Cookie")  # retry-guard cookie is armed


def test_callback_missing_state_is_clean_400(monkeypatch):
    h = _callback_raise(
        monkeypatch,
        Exception("unreachable"),  # never reached: state is missing first
        query="code=only-no-state",
    )
    assert h.status == 400
    body = _body(h)
    assert not body.lstrip().startswith("{")
    assert _is_clean_html(body)


# ---------------------------------------------------------------------------
# Per-user data isolation — profile homes are filesystem-distinct
# ---------------------------------------------------------------------------


def test_per_user_profile_homes_are_distinct_and_isolated(tmp_path, monkeypatch):
    # Redirect profile resolution to a temp base home so the test never
    # touches the real ~/.hermes. Named profiles resolve to
    # <base>/profiles/<name>.
    monkeypatch.setattr(profiles, "_DEFAULT_HERMES_HOME", tmp_path)

    profiles.set_request_profile("alice-abc123")
    alice_home = profiles.get_active_hermes_home()
    profiles.set_request_profile("bob-def456")
    bob_home = profiles.get_active_hermes_home()

    assert alice_home != bob_home
    assert "alice-abc123" in str(alice_home)
    assert "bob-def456" in str(bob_home)
    # Both live under the same profiles root, as siblings.
    assert alice_home.parent == bob_home.parent

    # A marker written under alice's home is NOT under bob's home.
    alice_home.mkdir(parents=True, exist_ok=True)
    marker = alice_home / "memory" / "note.md"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("alice-only data", encoding="utf-8")
    assert marker.exists()
    assert not (bob_home / "memory" / "note.md").exists()
    assert not any(bob_home.iterdir()) if bob_home.exists() else True
