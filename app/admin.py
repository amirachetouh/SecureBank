from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from .audit import log_event, verify_chain
from .extensions import db
from .forms import UserCreateForm
from .models import AuditLog, User
from .rbac import permission_required

bp = Blueprint("admin", __name__)


@bp.route("/users")
@login_required
@permission_required("users:manage")
def users():
    return render_template("admin/users.html", users=User.query.order_by(User.id).all())


@bp.route("/users/new", methods=["GET", "POST"])
@login_required
@permission_required("users:manage")
def user_new():
    form = UserCreateForm()
    if form.validate_on_submit():
        if User.query.filter_by(username=form.username.data).first():
            flash("Identifiant déjà utilisé.", "error")
        else:
            u = User(username=form.username.data, role=form.role.data)
            u.full_name = form.full_name.data
            u.set_password(form.password.data)
            db.session.add(u)
            db.session.flush()
            log_event("user_create", target=f"user:{u.id} role={u.role}")
            flash("Utilisateur créé.", "ok")
            return redirect(url_for("admin.users"))
    return render_template("admin/user_new.html", form=form)


@bp.route("/users/<int:uid>/toggle", methods=["POST"])
@login_required
@permission_required("users:manage")
def user_toggle(uid):
    u = db.session.get(User, uid) or abort(404)
    if u.id == current_user.id:
        flash("Vous ne pouvez pas désactiver votre propre compte.", "error")
        return redirect(url_for("admin.users"))
    u.active = not u.active
    log_event("user_toggle", target=f"user:{u.id} active={u.active}")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:uid>/unlock", methods=["POST"])
@login_required
@permission_required("users:manage")
def user_unlock(uid):
    u = db.session.get(User, uid) or abort(404)
    u.register_success()
    log_event("user_unlock", target=f"user:{u.id}")
    flash("Compte déverrouillé.", "ok")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@login_required
@permission_required("audit:read")
def audit():
    ok, bad_id = verify_chain()
    logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(300).all()
    return render_template("admin/audit.html", logs=logs, chain_ok=ok, bad_id=bad_id)
