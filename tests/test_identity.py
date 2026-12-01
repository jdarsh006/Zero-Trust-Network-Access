"""IdP tests: authentication, generic errors, lockout, step-up, refresh, logout."""
from ztna.common import otp
from ztna.lab.scenarios import CAMPUS


def login(lab, user="ravi.researcher", device="dev-ravi-laptop", password=None):
    c = lab.client(user, device, CAMPUS)
    return c, c.login(user, password if password is not None else lab.creds["users"][user]["password"])


def test_login_success_returns_short_lived_token(lab):
    c, r = login(lab)
    assert r.status == 200
    body = r.json()
    assert body["expires_in"] == lab.settings.access_token_ttl_s and body["amr"] == ["pwd"]
    assert c.refresh_token and c.session_id


def test_bad_password_and_unknown_user_are_indistinguishable(lab):
    _, bad = login(lab, password="wrong-password")
    c = lab.client("nobody.here", "dev-ravi-laptop")
    unknown = c.login("nobody.here", "whatever")
    assert bad.status == unknown.status == 401
    assert bad.json()["error"] == unknown.json()["error"] == "invalid_credentials"


def test_lockout_after_repeated_failures(lab):
    for _ in range(lab.settings.lockout_threshold):
        login(lab, password="wrong")
    _, r = login(lab)  # correct password while locked
    assert r.status == 401
    lab.fake_clock.advance(lab.settings.lockout_duration_s + 1)
    _, r = login(lab)
    assert r.status == 200


def test_failed_logins_feed_risk_signal(lab):
    for _ in range(3):
        login(lab, password="wrong")
    c, _ = login(lab)
    r = c.get("/research/datasets/ds-pub-001")
    rec = lab.decision(r.headers.get("X-ZT-Decision-ID"))
    assert rec["risk_components"]["failed_logins"] == 15


def test_unauthenticated_request_rejected(lab):
    r = lab.clients["pep"].get("/research/datasets/ds-pub-001")
    assert r.status == 401 and r.json()["reason_code"] == "TOKEN_MISSING"


def test_step_up_wrong_code_and_reuse(lab):
    c, _ = login(lab)
    seed = lab.creds["users"]["ravi.researcher"]["totp_seed"]
    assert c.step_up(code="000000").status == 401
    code = otp.generate(seed, lab.fake_clock.now)
    assert c.step_up(code=code).status == 200
    assert c.step_up(code=code).status == 401  # same code cannot be replayed


def test_step_up_failure_limit_revokes_session(lab):
    c, _ = login(lab)
    for _ in range(lab.settings.otp_max_failures):
        c.step_up(code="000000")
    assert c.get("/research/datasets/ds-pub-001").json()["reason_code"] == "SESSION_REVOKED"


def test_refresh_rotates_and_old_refresh_token_fails(lab):
    c, _ = login(lab)
    old_rt = c.refresh_token
    assert c.refresh().status == 200
    assert c.refresh_token != old_rt
    replay = lab.clients["idp"].post("/auth/refresh", json={"refresh_token": old_rt})
    assert replay.status == 401


def test_logout_revokes_refresh(lab):
    c, _ = login(lab)
    c.logout()
    assert c.refresh().status == 401


def test_internal_introspection_requires_service_token(lab):
    r = lab.clients["idp"].get("/internal/sessions/s-anything")
    assert r.status == 401


def test_totp_seeds_encrypted_at_rest(lab):
    seed = lab.creds["users"]["ravi.researcher"]["totp_seed"]
    raw = (lab.settings.data_dir / "idp.db").read_bytes()
    assert seed.encode() not in raw
    assert lab.creds["users"]["ravi.researcher"]["password"].encode() not in raw


def test_password_hash_format_and_salt():
    from ztna.common.passwords import hash_password, verify_password
    a, b = hash_password("correct horse", n=2**12), hash_password("correct horse", n=2**12)
    assert a != b and a.startswith("scrypt$4096$8$1$")  # unique salt per hash
    assert verify_password("correct horse", a) and not verify_password("wrong", a)
    assert not verify_password("x", "md5$deadbeef")  # unknown scheme rejected
