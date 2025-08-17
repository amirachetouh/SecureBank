import pyotp
import pytest
from cryptography.exceptions import InvalidTag

from app.audit import verify_chain
from app.crypto import decrypt, encrypt
from app.extensions import db
from app.models import Account, AuditLog, User
from conftest import PWD, login


def acc_of(name):
    return Account.query.join(User).filter(User.username == name).first()


# ---------------- Authentification ----------------
def test_login_ok(client):
    r = login(client, "alice")
    assert "Comptes" in r.get_data(as_text=True)


def test_same_message_for_unknown_user_and_bad_password(client):
    a = login(client, "nobody").get_data(as_text=True)
    b = login(client, "alice", "wrong").get_data(as_text=True)
    assert "Identifiant ou mot de passe incorrect." in a and "Identifiant ou mot de passe incorrect." in b


def test_account_lockout_after_5_failures(client, app):
    for _ in range(5):
        login(client, "alice", "wrong")
    r = login(client, "alice")                      # bon mot de passe mais compte verrouillé
    assert "Identifiant ou mot de passe incorrect." in r.get_data(as_text=True)
    with app.app_context():
        assert User.query.filter_by(username="alice").one().is_locked()


def test_password_stored_with_argon2(app):
    with app.app_context():
        u = User.query.filter_by(username="alice").one()
        assert u.password_hash.startswith("$argon2id$") and PWD not in u.password_hash


def test_totp_required_when_enabled(client, app):
    secret = pyotp.random_base32()
    with app.app_context():
        u = User.query.filter_by(username="alice").one()
        u.totp_secret = secret
        db.session.commit()
    r = login(client, "alice")
    assert "Double authentification" in r.get_data(as_text=True)
    assert client.get("/").status_code == 302                     # pas encore connectée
    r = client.post("/2fa", data={"code": pyotp.TOTP(secret).now()}, follow_redirects=True)
    assert "Comptes" in r.get_data(as_text=True)


def test_weak_password_rejected(client):
    login(client, "admin")
    r = client.post("/admin/users/new", data={"username": "eve", "full_name": "Eve", "role": "client", "password": "azerty"})
    assert "12 caractères minimum" in r.get_data(as_text=True)


# ---------------- RBAC ----------------
@pytest.mark.parametrize("user,url,expected", [
    ("alice", "/admin/users", 403),
    ("alice", "/admin/audit", 403),
    ("alice", "/accounts/new", 403),
    ("agent", "/admin/users", 403),
    ("audit", "/transfer", 403),          # auditeur : lecture seule
    ("admin", "/transfer", 403),          # séparation des tâches
    ("admin", "/admin/users", 200),
    ("audit", "/admin/audit", 200),
    ("agent", "/accounts/new", 200),
])
def test_rbac_matrix(client, user, url, expected):
    login(client, user)
    assert client.get(url).status_code == expected


def test_anonymous_redirected(client):
    assert client.get("/admin/users").status_code in (302, 401)


# ---------------- IDOR ----------------
def test_client_cannot_view_other_account(client, app):
    with app.app_context():
        bob_acc = acc_of("bob").id
    login(client, "alice")
    assert client.get(f"/accounts/{bob_acc}").status_code == 404


def test_client_cannot_transfer_from_other_account(client, app):
    with app.app_context():
        bob_acc, alice_iban = acc_of("bob").id, acc_of("alice").iban
    login(client, "alice")
    r = client.post("/transfer", data={"from_account": bob_acc, "to_iban": alice_iban, "amount": "10"})
    assert r.status_code in (400, 403) or "Not a valid choice" in r.get_data(as_text=True)
    with app.app_context():
        assert acc_of("bob").balance_cents == 50_000


# ---------------- Virements ----------------
def test_transfer_ok_and_balances(client, app):
    with app.app_context():
        src, dst_iban = acc_of("alice").id, acc_of("bob").iban
    login(client, "alice")
    client.post("/transfer", data={"from_account": src, "to_iban": dst_iban, "amount": "250.50", "description": "loyer"})
    with app.app_context():
        assert acc_of("alice").balance_cents == 100_000 - 25_050
        assert acc_of("bob").balance_cents == 50_000 + 25_050


@pytest.mark.parametrize("amount", ["-10", "0", "999999"])
def test_transfer_invalid_amounts(client, app, amount):
    with app.app_context():
        src, dst_iban = acc_of("alice").id, acc_of("bob").iban
    login(client, "alice")
    client.post("/transfer", data={"from_account": src, "to_iban": dst_iban, "amount": amount})
    with app.app_context():
        assert acc_of("alice").balance_cents == 100_000


# ---------------- Chiffrement ----------------
def test_iban_encrypted_at_rest(app):
    with app.app_context():
        a = acc_of("alice")
        raw = db.session.execute(db.text("SELECT iban_enc FROM account WHERE id=:i"), {"i": a.id}).scalar()
        assert raw.startswith("v1:") and a.iban not in raw


def test_encryption_tamper_detected(app):
    with app.app_context():
        token = encrypt("DZ5800000000000000000001", "account.iban")
        with pytest.raises(InvalidTag):
            decrypt(token, "user.full_name")                     # mauvais contexte (AAD)
        tampered = token[:-4] + ("AAAA" if token[-4:] != "AAAA" else "BBBB")
        with pytest.raises(Exception):
            decrypt(tampered, "account.iban")


# ---------------- Audit ----------------
def test_audit_chain_detects_tampering(client, app):
    login(client, "alice")
    login(client, "bob", "wrong")
    with app.app_context():
        assert verify_chain() == (True, None)
        e = AuditLog.query.first()
        e.success = not e.success          # un attaquant tente d'effacer sa trace
        db.session.commit()
        ok, bad = verify_chain()
        assert not ok and bad == e.id


# ---------------- En-têtes / CSRF / XSS ----------------
def test_security_headers(client):
    h = client.get("/login").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Cache-Control"] == "no-store"


def test_csrf_enforced(app):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    r = c.post("/login", data={"username": "alice", "password": PWD})
    assert r.status_code == 400


def test_xss_escaped(client, app):
    login(client, "admin")
    client.post("/admin/users/new", data={"username": "xss", "full_name": "<script>alert(1)</script>",
                                          "role": "client", "password": "Str0ng!Passw0rd"})
    body = client.get("/admin/users").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body and "&lt;script&gt;" in body
