import time

import pyotp
from flask import Blueprint, current_app, flash, redirect, render_template, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from .audit import log_event
from .extensions import db
from .forms import ChangePasswordForm, LoginForm, TOTPForm
from .models import DUMMY_HASH, User, _ph

bp = Blueprint("auth", __name__)

GENERIC_ERROR = "Identifiant ou mot de passe incorrect."   # même message dans tous les cas (anti-énumération)
PENDING_2FA_TTL = 300


def _finish_login(user):
    session.clear()                 # nouvelle session -> pas de fixation de session
    session.permanent = True
    login_user(user)
    user.register_success()
    log_event("login", success=True, user=user)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("bank.dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data.strip()).first()
        if user is None:
            try:
                _ph.verify(DUMMY_HASH, form.password.data)    # temps constant
            except Exception:
                pass
            log_event("login", target=form.username.data[:64], success=False)
            flash(GENERIC_ERROR, "error")
        elif not user.active or user.is_locked():
            log_event("login_blocked", success=False, user=user)
            flash(GENERIC_ERROR, "error")        # on ne révèle pas que le compte est verrouillé
        elif not user.check_password(form.password.data):
            user.register_failure()
            log_event("login", success=False, user=user)
            flash(GENERIC_ERROR, "error")
        elif user.totp_secret:
            session.clear()
            session["pending_2fa"] = user.id
            session["pending_2fa_ts"] = int(time.time())
            return redirect(url_for("auth.two_factor"))
        else:
            _finish_login(user)
            return redirect(url_for("bank.dashboard"))
    return render_template("auth/login.html", form=form)


@bp.route("/2fa", methods=["GET", "POST"])
def two_factor():
    uid, ts = session.get("pending_2fa"), session.get("pending_2fa_ts", 0)
    if not uid or time.time() - ts > PENDING_2FA_TTL:
        session.clear()
        return redirect(url_for("auth.login"))
    user = db.session.get(User, uid)
    form = TOTPForm()
    if form.validate_on_submit():
        if user and not user.is_locked() and pyotp.TOTP(user.totp_secret).verify(form.code.data, valid_window=1):
            _finish_login(user)
            return redirect(url_for("bank.dashboard"))
        if user:
            user.register_failure()
            log_event("2fa", success=False, user=user)
            if user.is_locked():
                session.clear()
                flash(GENERIC_ERROR, "error")
                return redirect(url_for("auth.login"))
        flash("Code invalide.", "error")
    return render_template("auth/2fa.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("logout")
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.current.data):
            log_event("password_change", success=False)
            flash("Mot de passe actuel incorrect.", "error")
        else:
            current_user.set_password(form.new.data)
            log_event("password_change")
            flash("Mot de passe modifié.", "ok")
            return redirect(url_for("auth.profile"))
    return render_template("auth/profile.html", form=form)


@bp.route("/profile/2fa/setup", methods=["GET", "POST"])
@login_required
def setup_2fa():
    if current_user.totp_secret:
        flash("La double authentification est déjà active.", "ok")
        return redirect(url_for("auth.profile"))
    secret = session.get("new_totp") or pyotp.random_base32()
    session["new_totp"] = secret
    uri = pyotp.TOTP(secret).provisioning_uri(name=current_user.username, issuer_name="SecureBank")
    form = TOTPForm()
    if form.validate_on_submit():
        if pyotp.TOTP(secret).verify(form.code.data, valid_window=1):
            current_user.totp_secret = secret
            session.pop("new_totp", None)
            log_event("2fa_enabled")
            flash("Double authentification activée.", "ok")
            return redirect(url_for("auth.profile"))
        flash("Code invalide, réessayez.", "error")
    return render_template("auth/2fa_setup.html", form=form, secret=secret, uri=uri)
