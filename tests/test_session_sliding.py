"""HEAVEN: session TTL is operator-tunable and slides on activity.

A long scan watched from the dashboard used to be cut short when the fixed
one-hour token lapsed mid-scan (the operator was bounced to the login wall, and
on deployments that restart the app on sign-in that stranded the running scan).
The TTL is now configurable via HEAVEN_SESSION_TTL and, with sliding enabled
(the default), every authenticated request re-arms the expiry, so an operator
actively using the console is never logged out from under a running scan.
HEAVEN_SESSION_SLIDING=0 restores an absolute, non-extending expiry.
"""

from __future__ import annotations

import time

from heaven.security.auth import AuthManager, Role


def _mgr():
    m = AuthManager(jwt_secret="t" * 64)  # >= 32 bytes: no InsecureKeyLengthWarning
    u = m.create_user("op", "Str0ng-Pass!2026", Role.ADMIN)
    return m, u


def test_session_ttl_is_env_configurable(monkeypatch):
    monkeypatch.setenv("HEAVEN_SESSION_TTL", "7200")
    m, _ = _mgr()
    res = m.authenticate("op", "Str0ng-Pass!2026")
    assert res is not None
    assert res["expires_in"] == 7200


def test_validate_session_slides_expiry(monkeypatch):
    monkeypatch.setenv("HEAVEN_SESSION_TTL", "1000")
    monkeypatch.setenv("HEAVEN_SESSION_SLIDING", "1")
    m, u = _mgr()
    tok = m._issue_token(u)
    # Simulate most of the TTL having elapsed.
    m._sessions[tok].expires_at = time.time() + 5
    before = m._sessions[tok].expires_at
    assert m.validate_session(tok) is not None
    after = m._sessions[tok].expires_at
    # Re-armed to roughly now + TTL, well beyond the old near-expiry value.
    assert after > before + 500


def test_sliding_can_be_disabled(monkeypatch):
    monkeypatch.setenv("HEAVEN_SESSION_TTL", "1000")
    monkeypatch.setenv("HEAVEN_SESSION_SLIDING", "0")
    m, u = _mgr()
    tok = m._issue_token(u)
    m._sessions[tok].expires_at = time.time() + 5
    before = m._sessions[tok].expires_at
    assert m.validate_session(tok) is not None
    after = m._sessions[tok].expires_at
    assert after == before   # absolute expiry, not extended on use


def test_expired_session_is_never_revived(monkeypatch):
    monkeypatch.setenv("HEAVEN_SESSION_SLIDING", "1")
    m, u = _mgr()
    tok = m._issue_token(u)
    m._sessions[tok].expires_at = time.time() - 1   # already past
    assert m.validate_session(tok) is None   # sliding never resurrects a dead session
