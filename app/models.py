from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from flask import current_app
from flask_login import UserMixin

from .crypto import decrypt, encrypt
from .extensions import db

_ph = PasswordHasher()  # Argon2id, paramètres par défaut recommandés (RFC 9106)
# Hash factice pour que la vérification prenne le même temps même si
# l'utilisateur n'existe pas (anti-énumération par timing).
DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    full_name_enc = db.Column(db.Text)                    # donnée personnelle chiffrée
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False)
    totp_secret_enc = db.Column(db.Text)                  # secret 2FA chiffré
    failed_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(db.DateTime)
    active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    accounts = db.relationship("Account", back_populates="owner")

    # --- mot de passe ---
    def set_password(self, password: str):
        self.password_hash = _ph.hash(password)

    def check_password(self, password: str) -> bool:
        try:
            ok = _ph.verify(self.password_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False
        if ok and _ph.check_needs_rehash(self.password_hash):
            self.set_password(password)          # mise à niveau transparente des paramètres
        return ok

    # --- verrouillage ---
    def is_locked(self) -> bool:
        return self.locked_until is not None and self.locked_until > utcnow()

    def register_failure(self):
        self.failed_attempts += 1
        if self.failed_attempts >= current_app.config["MAX_FAILED_LOGINS"]:
            self.locked_until = utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
            self.failed_attempts = 0

    def register_success(self):
        self.failed_attempts = 0
        self.locked_until = None

    # --- champs chiffrés ---
    @property
    def full_name(self):
        return decrypt(self.full_name_enc, "user.full_name") if self.full_name_enc else ""

    @full_name.setter
    def full_name(self, value):
        self.full_name_enc = encrypt(value, "user.full_name") if value else None

    @property
    def totp_secret(self):
        return decrypt(self.totp_secret_enc, "user.totp") if self.totp_secret_enc else None

    @totp_secret.setter
    def totp_secret(self, value):
        self.totp_secret_enc = encrypt(value, "user.totp") if value else None

    @property
    def is_active(self):               # utilisé par Flask-Login
        return self.active


class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    label = db.Column(db.String(64), nullable=False)
    iban_enc = db.Column(db.Text, nullable=False)
    iban_index = db.Column(db.String(64), unique=True, nullable=False)  # blind index HMAC
    balance_cents = db.Column(db.BigInteger, default=0, nullable=False)  # entiers : pas d'erreurs d'arrondi
    created_at = db.Column(db.DateTime, default=utcnow)

    owner = db.relationship("User", back_populates="accounts")

    @property
    def iban(self):
        return decrypt(self.iban_enc, "account.iban")

    @iban.setter
    def iban(self, value):
        from .crypto import blind_index
        self.iban_enc = encrypt(value, "account.iban")
        self.iban_index = blind_index(value)

    @property
    def balance(self):
        return self.balance_cents / 100


class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    from_account_id = db.Column(db.Integer, db.ForeignKey("account.id"), index=True)
    to_account_id = db.Column(db.Integer, db.ForeignKey("account.id"), index=True)
    amount_cents = db.Column(db.BigInteger, nullable=False)
    description_enc = db.Column(db.Text)
    created_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    from_account = db.relationship("Account", foreign_keys=[from_account_id])
    to_account = db.relationship("Account", foreign_keys=[to_account_id])

    @property
    def description(self):
        return decrypt(self.description_enc, "tx.description") if self.description_enc else ""

    @description.setter
    def description(self, value):
        self.description_enc = encrypt(value, "tx.description") if value else None


class AuditLog(db.Model):
    """Journal d'audit chaîné : chaque entrée contient le hash de la précédente.
    Supprimer ou modifier une ligne casse la chaîne -> détectable (voir verify_chain)."""
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=utcnow, nullable=False)
    user_id = db.Column(db.Integer)
    username = db.Column(db.String(64))
    action = db.Column(db.String(64), nullable=False)
    target = db.Column(db.String(255))
    ip = db.Column(db.String(45))
    success = db.Column(db.Boolean, default=True)
    prev_hash = db.Column(db.String(64))
    hash = db.Column(db.String(64), nullable=False)
