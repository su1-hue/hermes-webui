"""Admin cross-profile session view — bug fix + contract tests.

Bug being fixed: when an admin (member of ``hermes-admins``, bound to the
``default`` profile) opened another user's chat, the page showed
"Failed to load session". Root cause: the session-ownership gate
(``_session_visible_to_active_profile``) had NO admin exception, so a cross-
profile read returned 409, the frontend then called the generic
``/api/profile/switch`` which refuses to move a bound session off its profile
(403), and the load failed.

This suite locks in the fix at the unit level (fake request handler +
monkeypatched deps, no real server traffic):

  * the ownership gate now lets an ADMIN (stored session flag from the verified
    OIDC groups claim — never the active profile or any client value) read a
    session of ANY profile, and is unchanged for non-admins (409 mismatch);
  * an admin reading a foreign session is AUDITED (``view_session``); same-
    profile reads and non-admins are not audited;
  * ``/api/profile/switch`` is admin-aware: an admin may switch into another
    user's existing profile (audited ``switch``/``via=profile_switch``) and
    switch back; a non-admin is still refused (403 bound session);
  * after switching, the admin is STILL an admin everywhere: the admin route
    (``/api/admin/users``), the host-route gate (terminal), and the ownership
    gate all use the stored flag, not the active profile;
  * a FORGED ``hermes_profile`` cookie does not make a non-admin an admin (the
    decision is the server-side session flag, never the client cookie);
  * a temp server instance runs on a free 127.0.0.1 port (never 12363, the
    production port) with a temp state dir, torn down after.

Run with the project's one command (only already-installed packages):

    /home/realmont/services/odysseus/venv/bin/python -m pytest \
        tests/test_hermes_admin_session_view.py -q
"""

from __future__ import annotations

import io
import json
import socket
import urllib.parse
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import api.auth as auth
import api.helpers as helpers
import api.profiles as profiles
import api.routes as routes


# ---------------------------------------------------------------------------
# Fake request handler (same contract as tests/test_sso_phase_c_isolation.py)
# ---------------------------------------------------------------------------


class FakeHeaders(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class RouteFakeHandler:
    """Minimal BaseHTTPRequestHandler stand-in for route unit tests."""

    def __init__(self, cookie=""):
        headers = {"Host": "localhost:8787"}
        if cookie:
            headers["Cookie"] = cookie
        self.headers = FakeHeaders(headers)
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
# Ownership gate (B4) — admin passes for any profile, non-admins unchanged
# ---------------------------------------------------------------------------


def test_gate_allows_admin_cross_profile(monkeypatch):
    # Admin (stored flag) reading alice's session while active is default.
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": True, "username": "root", "bound_profile": "default"},
    )
    h = RouteFakeHandler()
    assert routes._session_profile_gate(h, {"profile": "alice-x"}, "sid") is True
    assert h.status is None  # no error response was sent


def test_gate_still_blocks_non_admin_cross_profile_with_409(monkeypatch):
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "bob-x")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": False, "username": "bob", "bound_profile": "bob-x"},
    )
    h = RouteFakeHandler()
    assert routes._session_profile_gate(h, {"profile": "alice-x"}, "sid") is False
    assert h.status == 409
    assert "session_profile_mismatch" in _body(h)


def test_gate_no_session_still_blocked_cross_profile(monkeypatch):
    # No trusted session at all -> not an admin -> cross-profile is refused.
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(auth, "ensure_trusted_auth_session", lambda h: None)
    h = RouteFakeHandler()
    assert routes._session_profile_gate(h, {"profile": "alice-x"}, "sid") is False
    assert h.status == 409


# ---------------------------------------------------------------------------
# Admin cross-view audit
# ---------------------------------------------------------------------------


def test_admin_cross_view_is_audited(monkeypatch):
    cap = []
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": True, "username": "root"},
    )
    monkeypatch.setattr(routes, "_audit_admin_event", lambda *a, **k: cap.append(a))
    routes._audit_admin_cross_view(RouteFakeHandler(), "alice-x", "sid-123")
    assert cap == [
        ("view_session", "root", {"session_id": "sid-123", "profile": "alice-x"})
    ]


def test_admin_same_profile_view_is_not_audited(monkeypatch):
    cap = []
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: True)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "alice-x")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": True, "username": "root"},
    )
    monkeypatch.setattr(routes, "_audit_admin_event", lambda *a, **k: cap.append(a))
    routes._audit_admin_cross_view(RouteFakeHandler(), "alice-x", "sid")
    assert cap == []


def test_non_admin_cross_view_is_not_audited(monkeypatch):
    cap = []
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "bob-x")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": False, "username": "bob"},
    )
    monkeypatch.setattr(routes, "_audit_admin_event", lambda *a, **k: cap.append(a))
    routes._audit_admin_cross_view(RouteFakeHandler(), "alice-x", "sid")
    assert cap == []


# ---------------------------------------------------------------------------
# /api/profile/switch — admin-aware + audited
# ---------------------------------------------------------------------------


def _post_profile_switch(body, monkeypatch, session_info, *, active="default",
                         profiles_list=None):
    cap = {}

    def _j(_h, payload, *a, **k):
        cap["ok"] = payload
        cap["ok_kwargs"] = k
        return True

    handler = MagicMock()
    handler.command = "POST"
    handler.headers = {}
    handler._trusted_auth_session_rejected = False
    handler._trusted_auth_session_cookie_value = "tok.sig"

    names = [p["name"] for p in (profiles_list or [])]
    monkeypatch.setattr(routes, "read_body", lambda _h: body)
    monkeypatch.setattr(routes, "_check_csrf", lambda _h: True)
    monkeypatch.setattr(routes, "_csrf_exempt_path", lambda _p: False)
    # `j` lives in api.helpers; `bad()` (also in helpers) calls helpers.j, so
    # patch BOTH the routes-level and helpers-level names to the same capture.
    monkeypatch.setattr(routes, "j", _j)
    monkeypatch.setattr(helpers, "j", _j)
    monkeypatch.setattr(auth, "ensure_trusted_auth_session", lambda _h: session_info)
    monkeypatch.setattr(
        profiles, "switch_profile",
        lambda name, **k: cap.setdefault("switch", []).append(name)
        or {"active": name, "profiles": names},
    )
    monkeypatch.setattr(profiles, "_validate_profile_name", lambda name: None)
    monkeypatch.setattr(profiles, "list_profiles_api", lambda *a, **k: profiles_list or [])
    monkeypatch.setattr(profiles, "get_active_profile_name", lambda *a, **k: active)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: active)
    monkeypatch.setattr(
        routes, "_audit_admin_event",
        lambda *a, **k: cap.setdefault("audit", []).append(a),
    )
    monkeypatch.setattr(helpers, "build_profile_cookie", lambda name, **k: f"profile={name}")

    routes.handle_post(handler, SimpleNamespace(path="/api/profile/switch", query=""))
    return cap


def test_profile_switch_admin_can_switch_into_other_profile(monkeypatch):
    cap = _post_profile_switch(
        {"name": "alice-x"},
        monkeypatch,
        {"admin": True, "username": "root", "bound_profile": "default"},
        active="default",
        profiles_list=[{"name": "default"}, {"name": "alice-x"}],
    )
    # The switch is allowed and actually performed ...
    assert cap["switch"] == ["alice-x"]
    assert cap["ok"]["active"] == "alice-x"
    # ... with the session-bound profile cookie re-issued ...
    assert cap["ok_kwargs"]["extra_headers"]["Set-Cookie"] == "profile=alice-x"
    # ... and audited as an admin cross-profile switch.
    assert cap["audit"] and cap["audit"][0][0] == "switch"
    assert cap["audit"][0][1] == "root"
    assert cap["audit"][0][2] == {"from": "default", "to": "alice-x", "via": "profile_switch"}


def test_profile_switch_admin_switch_back_to_own_profile(monkeypatch):
    # Switching back to the admin's own bound profile (default) is allowed and
    # needs no cross-profile audit (it is the bound profile itself).
    cap = _post_profile_switch(
        {"name": "default"},
        monkeypatch,
        {"admin": True, "username": "root", "bound_profile": "default"},
        active="alice-x",
        profiles_list=[{"name": "default"}, {"name": "alice-x"}],
    )
    assert cap["switch"] == ["default"]
    assert cap["ok"]["active"] == "default"
    assert "audit" not in cap


def test_profile_switch_admin_refused_for_unknown_profile(monkeypatch):
    cap = _post_profile_switch(
        {"name": "ghost"},
        monkeypatch,
        {"admin": True, "username": "root", "bound_profile": "default"},
        active="default",
        profiles_list=[{"name": "default"}, {"name": "alice-x"}],
    )
    assert cap["ok"] == {"error": "Profile not found"}
    assert "switch" not in cap
    assert "audit" not in cap


def test_profile_switch_non_admin_refused_with_403(monkeypatch):
    cap = _post_profile_switch(
        {"name": "alice-x"},
        monkeypatch,
        {"admin": False, "username": "bob", "bound_profile": "bob-x"},
        active="bob-x",
        profiles_list=[{"name": "default"}, {"name": "bob-x"}, {"name": "alice-x"}],
    )
    assert cap["ok"] == {"error": "Profile is bound to the current session"}
    assert cap["ok_kwargs"]["status"] == 403
    assert "switch" not in cap  # switch_profile was never called
    assert "audit" not in cap


# ---------------------------------------------------------------------------
# "Still admin everywhere" after switching into another profile
# ---------------------------------------------------------------------------


def test_admin_still_admin_on_admin_route_after_switch(monkeypatch):
    # Active profile is now alice-x, but the stored admin flag still grants
    # access to /api/admin/users.
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": True, "username": "root", "bound_profile": "default"},
    )
    monkeypatch.setattr(
        routes, "_load_user_registry",
        lambda: {"sub-a": {"email": "alice@ex.com", "sub": "sub-a",
                           "profile": "alice-x", "admin": False,
                           "groups": ["users"], "first_login": "2026-11-01",
                           "last_login": "2026-11-02"}},
    )
    monkeypatch.setattr(profiles, "get_active_profile_name", lambda *a, **k: "alice-x")
    monkeypatch.setattr(
        profiles, "list_profiles_api",
        lambda *a, **k: [{"name": "default"}, {"name": "alice-x"}],
    )
    h = _get(RouteFakeHandler(), "/api/admin/users")
    assert h.status == 200
    payload = json.loads(_body(h))
    assert payload["admin"] is True


def test_admin_still_admin_on_terminal_route_after_switch(monkeypatch):
    # The host-route gate uses the stored admin flag, not the active profile,
    # so a switched-in admin still reaches the terminal route.
    monkeypatch.setattr(auth, "is_auth_enabled", lambda: True)
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"auth_type": "oidc", "admin": True, "username": "root"},
    )
    h = RouteFakeHandler()
    refused = routes._hermes_host_route_refused(
        h, SimpleNamespace(path="/api/terminal/status", query="")
    )
    assert refused is False  # not refused -> admin allowed
    assert h.status is None


def test_admin_ownership_gate_reads_own_profile_while_switched_in(monkeypatch):
    # Active is alice-x; the admin can still read a default-profile session
    # because the decision uses the stored admin flag.
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "alice-x")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": True, "username": "root", "bound_profile": "default"},
    )
    assert (
        routes._session_visible_to_active_profile("default", RouteFakeHandler())
        is True
    )


# ---------------------------------------------------------------------------
# Forged hermes_profile cookie does NOT grant admin
# ---------------------------------------------------------------------------


def test_forged_profile_cookie_does_not_grant_admin_gate(monkeypatch):
    # Bob forges hermes_profile=default (an admin profile). The active profile
    # is forced to default to simulate the cookie "taking effect", but the
    # admin decision is the stored session flag (bob is not an admin).
    monkeypatch.setattr(routes, "_profiles_match", lambda row, active: False)
    monkeypatch.setattr(routes, "_get_active_profile_name", lambda *a, **k: "default")
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": False, "username": "bob", "bound_profile": "bob-x"},
    )
    h = RouteFakeHandler(cookie="hermes_profile=default")
    assert routes._session_visible_to_active_profile("alice-x", h) is False
    assert routes._session_profile_gate(h, {"profile": "alice-x"}, "sid") is False
    assert h.status == 409


def test_forged_profile_cookie_does_not_grant_admin_route(monkeypatch):
    monkeypatch.setattr(
        auth, "ensure_trusted_auth_session",
        lambda h: {"admin": False, "username": "bob", "bound_profile": "bob-x"},
    )
    monkeypatch.setattr(profiles, "get_active_profile_name", lambda *a, **k: "default")
    h = RouteFakeHandler(cookie="hermes_profile=default")
    _get(h, "/api/admin/users")
    assert h.status == 403


def test_forged_profile_cookie_does_not_grant_admin_switch(monkeypatch):
    cap = _post_profile_switch(
        {"name": "alice-x"},
        monkeypatch,
        {"admin": False, "username": "bob", "bound_profile": "bob-x"},
        active="default",  # forged cookie made active look like default
        profiles_list=[{"name": "default"}, {"name": "bob-x"}, {"name": "alice-x"}],
    )
    assert cap["ok"] == {"error": "Profile is bound to the current session"}
    assert cap["ok_kwargs"]["status"] == 403
    assert "switch" not in cap
    assert "audit" not in cap
