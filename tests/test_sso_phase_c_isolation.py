"""Phase C — Authentik SSO per-user isolation tests (C3 matrix).

Unit-style tests (no real server): they drive ``api.routes.handle_get`` /
``handle_post`` and ``api.auth.check_auth`` directly with a fake request
handler and monkeypatched dependencies, covering the isolation contract added
by the SSO work:

  * the central session-profile gate (B4) — same-profile allowed, other-profile
    -> 409 ``session_profile_mismatch``, unprofiled session -> 404;
  * ``_profiles_match`` legacy/root semantics (a ``None`` row is the root
    profile, so legacy data stays visible under ``default``);
  * ``/api/admin/users`` (B5) — admin 200, non-admin 403, no-session 403;
  * ``/api/admin/switch`` (B5) — admin re-issues the session-bound profile
    cookie + audits, non-admin 403, invalid target 400, unknown profile 404;
  * the OIDC callback (B6 / Phase A) — first-login auto-create + session +
    profile pin, admin -> ``default`` (no auto-create), group-removal denial
    (403 -> clean HTML, no session), and the "never 5xx / never raw JSON"
    sweep across upstream error statuses plus the one-shot retry loop guard;
  * unauthenticated requests via ``check_auth`` — API 401, page 302 to OIDC
    start (SSO);
  * identity derivation — admin group / operator email -> ``default``,
    non-admin -> deterministic per-user profile.

Run with the project's one command (only already-installed packages):

    /home/realmont/services/odysseus/venv/bin/python -m pytest \
        tests/test_sso_phase_c_isolation.py -q
"""

from __future__ import annotations

import io
import json
import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import api.auth as auth
import api.profiles as profiles
import api.routes as routes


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


@pytest.fixture(autouse=True)
def _clear_request_profile():
    """Every test starts with a clean thread-local profile context."""
    profiles.clear_request_profile()
    yield
    profiles.clear_request_profile()


def _get(handler, path, query="") -> RouteFakeHandler:
    routes.handle_get(handler, SimpleNamespace(path=path, query=query))
    return handler


def _is_clean_html(body: str) -> bool:
    return "<html" in body.lower() or body.lstrip().lower().startswith("<!doctype")


# ---------------------------------------------------------------------------
# Central session-profile gate (B4) — the single IDOR enforcement point
# ---------------------------------------------------------------------------


def test_gate_allows_same_profile(monkeypatch):
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: True)
    h = RouteFakeHandler()
    assert routes._session_profile_gate(h, {"profile": "work"}, "sess1") is True
    assert h.status is None  # no error response was sent


def test_gate_blocks_other_profile_with_409_mismatch(monkeypatch):
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    h = RouteFakeHandler()
    assert routes._session_profile_gate(h, {"profile": "other"}, "sess1") is False
    assert h.status == 409
    assert "session_profile_mismatch" in _body(h)


def test_gate_blocks_unprofiled_session_with_404(monkeypatch):
    # Session has no profile; the request is bound to a non-root isolated
    # profile, so a profileless (legacy) session is not visible -> 404.
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "work")
    h = RouteFakeHandler()
    assert routes._session_profile_gate(h, {}, "sess1") is False
    assert h.status == 404


# ---------------------------------------------------------------------------
# _profiles_match — legacy / root semantics
# ---------------------------------------------------------------------------


def test_profiles_match_legacy_none_resolves_to_root():
    # A row with no profile is the root profile, so it matches 'default'.
    assert profiles._profiles_match(None, "default") is True
    assert profiles._profiles_match("", "default") is True


def test_profiles_match_same_profile():
    assert profiles._profiles_match("default", "default") is True
    assert profiles._profiles_match("work", "work") is True


def test_profiles_match_different_profile_is_false():
    assert profiles._profiles_match("work", "personal") is False
    assert profiles._profiles_match(None, "work") is False


# ---------------------------------------------------------------------------
# /api/admin/users (B5)
# ---------------------------------------------------------------------------


def test_admin_users_returns_registry_for_admin(monkeypatch):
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
                "profile": "alice-x",
                "admin": False,
                "groups": ["users"],
                "first_login": "2026-11-01",
                "last_login": "2026-11-02",
            }
        },
    )
    monkeypatch.setattr(profiles, "get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(
        profiles, "list_profiles_api",
        lambda *a, **k: [{"name": "default"}, {"name": "alice-x"}],
    )

    h = _get(RouteFakeHandler(), "/api/admin/users")
    assert h.status == 200
    payload = json.loads(_body(h))
    assert payload["admin"] is True
    assert payload["actor"] == "root"
    assert payload["profiles"] == ["default", "alice-x"]
    assert [u["email"] for u in payload["users"]] == ["alice@ex.com"]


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
# /api/admin/switch (B5)
# ---------------------------------------------------------------------------


def _post_admin_switch(body, monkeypatch, session_info):
    cap = {}

    def _j(_h, payload, *a, **k):
        cap["ok"] = payload
        cap["ok_kwargs"] = k
        return True

    handler = MagicMock()
    handler.command = "POST"
    handler.headers = {}

    monkeypatch.setattr(routes, "read_body", lambda _h: body)
    monkeypatch.setattr(routes, "_check_csrf", lambda _h: True)
    monkeypatch.setattr(routes, "_csrf_exempt_path", lambda _p: False)
    monkeypatch.setattr(
        routes, "_guard_request_session_visibility", lambda *_a, **_k: True
    )
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session", lambda _h: session_info
    )
    monkeypatch.setattr(
        profiles, "list_profiles_api",
        lambda *a, **k: [
            {"name": "default"},
            {"name": "work"},
            {"name": "personal"},
        ],
    )
    monkeypatch.setattr(profiles, "get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(auth, "parse_cookie", lambda _h, *_a, **_k: "tok.sig")
    monkeypatch.setattr(
        auth, "_build_profile_cookie_header", lambda name, _v: f"profile={name}"
    )
    monkeypatch.setattr(
        routes, "_audit_admin_event",
        lambda *a, **k: cap.setdefault("audit", []).append(a),
    )
    monkeypatch.setattr(routes, "j", _j)

    routes.handle_post(handler, SimpleNamespace(path="/api/admin/switch", query=""))
    return cap


def test_admin_switch_reissues_profile_cookie_and_audits(monkeypatch):
    cap = _post_admin_switch(
        {"profile": "work"}, monkeypatch, {"admin": True, "username": "root"}
    )
    assert cap["ok"] == {"ok": True, "profile": "work", "from": "default"}
    assert cap["ok_kwargs"]["extra_headers"]["Set-Cookie"] == "profile=work"
    # Every switch is appended to the audit log with actor + from/to.
    assert cap["audit"] and cap["audit"][0][0] == "switch"
    assert cap["audit"][0][1] == "root"
    assert cap["audit"][0][2] == {"from": "default", "to": "work"}


def test_admin_switch_forbidden_for_non_admin(monkeypatch):
    cap = _post_admin_switch(
        {"profile": "work"}, monkeypatch, {"admin": False, "username": "alice"}
    )
    assert cap["ok"] == {"error": "Forbidden"}
    assert "audit" not in cap


def test_admin_switch_rejects_invalid_profile(monkeypatch):
    cap = _post_admin_switch(
        {"profile": "bad/profile"}, monkeypatch, {"admin": True, "username": "root"}
    )
    assert cap["ok"] == {"error": "Invalid profile"}


def test_admin_switch_unknown_profile_is_404(monkeypatch):
    cap = _post_admin_switch(
        {"profile": "ghost"}, monkeypatch, {"admin": True, "username": "root"}
    )
    assert cap["ok"] == {"error": "Profile not found"}


# ---------------------------------------------------------------------------
# OIDC callback (B6 / Phase A) — identity binding + first-login + error contract
# ---------------------------------------------------------------------------


def _callback_success(monkeypatch, *, identity, query="state=abc&code=xyz"):
    import api.auth_oidc as auth_oidc

    cap = {"create_profile": [], "session": [], "register": []}
    monkeypatch.setattr(
        auth_oidc, "complete_authorization_code_flow",
        lambda *a, **k: {"id_token": "x", "next_path": None},
    )
    monkeypatch.setattr(
        routes, "_hermes_identity_from_oidc", lambda result: identity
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
    import api.auth_oidc as auth_oidc

    def _raise(*_a, **_k):
        raise exc

    monkeypatch.setattr(auth_oidc, "complete_authorization_code_flow", _raise)
    return _get(RouteFakeHandler(), "/api/auth/oidc/callback", query)


def test_oidc_callback_first_login_creates_profile_session_and_pin(monkeypatch):
    identity = {
        "email": "alice@ex.com",
        "sub": "sub-alice",
        "groups": ["users"],
        "is_admin": False,
        "profile": "alice-ex-com",
    }
    h, cap = _callback_success(monkeypatch, identity=identity)

    assert h.status == 302
    assert cap["create_profile"] == ["alice-ex-com"]
    assert cap["session"] and cap["session"][0]["bound_profile"] == "alice-ex-com"
    assert cap["session"][0]["auth_type"] == "oidc"
    assert cap["register"][0]["email"] == "alice@ex.com"
    # The browser is pinned to the identity's profile.
    assert any("profile=alice-ex-com" in c for c in h.header_values("Set-Cookie"))


def test_oidc_callback_admin_binds_to_default_without_auto_create(monkeypatch):
    identity = {
        "email": "root@ex.com",
        "sub": "sub-root",
        "groups": ["hermes-admins"],
        "is_admin": True,
        "profile": "default",
    }
    h, cap = _callback_success(monkeypatch, identity=identity)

    assert h.status == 302
    assert cap["create_profile"] == []  # default already exists; no auto-create
    assert cap["session"][0]["bound_profile"] == "default"
    assert any("profile=default" in c for c in h.header_values("Set-Cookie"))


def test_oidc_callback_group_removal_denied_clean_html_no_session(monkeypatch):
    import api.auth_oidc as auth_oidc

    session_calls = []
    monkeypatch.setattr(
        auth, "create_session",
        lambda **kw: session_calls.append(kw) or "tok.sig",
    )
    h = _callback_raise(
        monkeypatch,
        auth_oidc.OIDCAuthError("You no longer have access", status_code=403),
    )

    assert h.status == 403
    assert session_calls == []  # no session was minted
    body = _body(h)
    assert not body.lstrip().startswith("{"), "callback leaked raw JSON"
    assert _is_clean_html(body)


@pytest.mark.parametrize("upstream_status", [403, 404, 502, 503])
def test_oidc_callback_upstream_error_never_5xx_never_raw_json(
    monkeypatch, upstream_status
):
    import api.auth_oidc as auth_oidc

    expected = 424 if upstream_status >= 500 else upstream_status
    h = _callback_raise(
        monkeypatch,
        auth_oidc.OIDCAuthError("upstream", status_code=upstream_status),
    )

    assert h.status == expected
    assert h.status < 500, "the OIDC callback must never return a 5xx"
    body = _body(h)
    assert not body.lstrip().startswith("{"), "callback leaked raw JSON"
    assert _is_clean_html(body)


def test_oidc_callback_invalid_state_gets_one_auto_retry(monkeypatch):
    import api.auth_oidc as auth_oidc

    h = _callback_raise(
        monkeypatch,
        auth_oidc.OIDCAuthError("invalid state", status_code=401),
    )
    # First invalid/expired/replayed state -> exactly one fresh-flow redirect,
    # armed with the signed retry-guard cookie.
    assert h.status == 302
    assert h.header_values("Location") == ["/api/auth/oidc/start?next=/"]
    assert h.header_values("Set-Cookie")


def test_oidc_callback_invalid_state_loop_guard_blocks_second_retry(monkeypatch):
    import api.auth_oidc as auth_oidc

    # The retry-guard cookie is already present -> no second auto-retry; a
    # clean HTML error page is shown instead of looping.
    monkeypatch.setattr(auth_oidc, "retry_cookie_seen", lambda cookie: True)
    h = _callback_raise(
        monkeypatch,
        auth_oidc.OIDCAuthError("invalid state", status_code=401),
    )
    assert h.status == 401
    body = _body(h)
    assert not body.lstrip().startswith("{")
    assert _is_clean_html(body)


def test_oidc_callback_missing_state_is_clean_400(monkeypatch):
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
# Unauthenticated requests via check_auth (SSO)
# ---------------------------------------------------------------------------


def _unauth(monkeypatch, path, query=""):
    monkeypatch.setattr(auth, "is_auth_enabled", lambda: True)
    monkeypatch.setattr(auth, "is_oidc_auth_enabled", lambda: True)
    monkeypatch.setattr(auth, "verify_session", lambda cookie: False)
    monkeypatch.setattr(auth, "ensure_trusted_auth_session", lambda h: None)
    h = RouteFakeHandler()
    ok = auth.check_auth(h, SimpleNamespace(path=path, query=query))
    return ok, h


def test_check_auth_api_unauthenticated_is_401_json(monkeypatch):
    ok, h = _unauth(monkeypatch, "/api/sessions")
    assert ok is False
    assert h.status == 401
    assert _body(h).startswith("{")  # API responses are JSON


def test_check_auth_page_unauthenticated_redirects_to_oidc_start(monkeypatch):
    ok, h = _unauth(monkeypatch, "/dashboard")
    assert ok is False
    assert h.status == 302
    location = h.header_values("Location")[0]
    assert location.startswith("/api/auth/oidc/start?next=")


# ---------------------------------------------------------------------------
# Identity derivation from the verified OIDC result
# ---------------------------------------------------------------------------


def test_identity_admin_group_binds_to_default(monkeypatch):
    monkeypatch.setattr(routes, "_hermes_admin_emails", lambda: set())
    result = {
        "email": "admin@ex.com",
        "subject": "sub-a",
        "claims": {"groups": ["hermes-admins", "users"]},
    }
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is True
    assert ident["profile"] == "default"
    assert "hermes-admins" in ident["groups"]


def test_identity_operator_email_is_admin_without_group(monkeypatch):
    monkeypatch.setattr(routes, "_hermes_admin_emails", lambda: {"op@ex.com"})
    result = {"email": "OP@ex.com", "subject": "sub-op", "claims": {"groups": ["users"]}}
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is True
    assert ident["profile"] == "default"


def test_identity_non_admin_gets_deterministic_per_user_profile(monkeypatch):
    monkeypatch.setattr(routes, "_hermes_admin_emails", lambda: set())
    result = {"email": "Alice@Ex.com", "subject": "sub-alice", "claims": {"groups": ["users"]}}
    ident = routes._hermes_identity_from_oidc(result)
    assert ident["is_admin"] is False
    assert ident["profile"] != "default"
    assert ident["profile"] == routes._hermes_profile_for_identity("alice@ex.com", "sub-alice")
    assert re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", ident["profile"])
