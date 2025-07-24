import secrets
from decimal import Decimal

from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from .audit import log_event
from .crypto import blind_index, mask_iban
from .extensions import db
from .forms import AccountCreateForm, TransferForm
from .models import Account, Transaction, User
from .rbac import CLIENT, has_permission, permission_required

bp = Blueprint("bank", __name__)


# ---------- utilitaires ----------
def generate_iban(country="DZ") -> str:
    """IBAN de démonstration avec clé de contrôle ISO 13616 (mod 97) valide."""
    bban = "".join(secrets.choice("0123456789") for _ in range(20))
    rearranged = bban + "".join(str(ord(c) - 55) for c in country) + "00"
    check = 98 - int(rearranged) % 97
    return f"{country}{check:02d}{bban}"


def new_account(owner, label, initial_cents=0):
    acc = Account(owner=owner, label=label, balance_cents=initial_cents)
    acc.iban = generate_iban()
    db.session.add(acc)
    return acc


def visible_accounts():
    """Comptes que l'utilisateur courant a le droit de voir."""
    if has_permission(current_user, "accounts:read_all"):
        return Account.query.order_by(Account.id).all()
    if has_permission(current_user, "accounts:read_own"):
        return Account.query.filter_by(owner_id=current_user.id).order_by(Account.id).all()
    return []


def get_account_or_403(account_id):
    """Protection IDOR : un client ne peut accéder qu'à SES comptes,
    même en modifiant l'identifiant dans l'URL."""
    acc = db.session.get(Account, account_id)
    if acc is None:
        abort(404)
    if has_permission(current_user, "accounts:read_all"):
        return acc
    if has_permission(current_user, "accounts:read_own") and acc.owner_id == current_user.id:
        return acc
    log_event("idor_attempt", target=f"account:{account_id}", success=False)
    abort(404)          # 404 plutôt que 403 : on ne confirme pas l'existence du compte


# ---------- vues ----------
@bp.route("/")
@login_required
def dashboard():
    accounts = visible_accounts()
    return render_template("bank/dashboard.html", accounts=accounts, mask=mask_iban)


@bp.route("/accounts/<int:account_id>")
@login_required
@permission_required("accounts:read_all", "accounts:read_own")
def account_detail(account_id):
    acc = get_account_or_403(account_id)
    txs = (Transaction.query
           .filter((Transaction.from_account_id == acc.id) | (Transaction.to_account_id == acc.id))
           .order_by(Transaction.created_at.desc()).limit(100).all())
    log_event("account_view", target=f"account:{acc.id}")
    return render_template("bank/account.html", acc=acc, txs=txs, mask=mask_iban)


@bp.route("/accounts/new", methods=["GET", "POST"])
@login_required
@permission_required("accounts:create")
def account_new():
    form = AccountCreateForm()
    clients = User.query.filter_by(role=CLIENT, active=True).order_by(User.username).all()
    form.owner.choices = [(u.id, f"{u.username} — {u.full_name}") for u in clients]
    if form.validate_on_submit():
        owner = db.session.get(User, form.owner.data)
        if owner is None or owner.role != CLIENT:
            abort(400)
        acc = new_account(owner, form.label.data, int(Decimal(form.initial.data) * 100))
        db.session.flush()
        log_event("account_create", target=f"account:{acc.id}")
        flash("Compte créé.", "ok")
        return redirect(url_for("bank.account_detail", account_id=acc.id))
    return render_template("bank/account_new.html", form=form)


@bp.route("/transfer", methods=["GET", "POST"])
@login_required
@permission_required("transactions:create_any", "transactions:create_own")
def transfer():
    form = TransferForm()
    if has_permission(current_user, "transactions:create_any"):
        sources = Account.query.order_by(Account.id).all()
    else:
        sources = Account.query.filter_by(owner_id=current_user.id).all()
    form.from_account.choices = [(a.id, f"{a.label} — {mask_iban(a.iban)} ({a.balance:,.2f} DA)") for a in sources]

    if form.validate_on_submit():
        allowed_ids = {a.id for a in sources}
        if form.from_account.data not in allowed_ids:        # empêche la falsification du formulaire
            log_event("transfer", target=f"forbidden_source:{form.from_account.data}", success=False)
            abort(403)
        amount = int((Decimal(form.amount.data) * 100).quantize(Decimal(1)))
        src = db.session.get(Account, form.from_account.data)
        dst = Account.query.filter_by(iban_index=blind_index(form.to_iban.data.strip())).first()

        if dst is None:
            flash("Bénéficiaire introuvable.", "error")
        elif dst.id == src.id:
            flash("Le compte bénéficiaire doit être différent.", "error")
        elif amount <= 0 or amount > src.balance_cents:
            log_event("transfer", target=f"insufficient:{src.id}", success=False)
            flash("Solde insuffisant.", "error")
        else:
            try:
                # Mise à jour atomique : si une étape échoue, rien n'est écrit.
                src.balance_cents -= amount
                dst.balance_cents += amount
                tx = Transaction(from_account=src, to_account=dst, amount_cents=amount, created_by=current_user.id)
                tx.description = form.description.data or ""
                db.session.add(tx)
                db.session.flush()
                log_event("transfer", target=f"tx:{tx.id} {src.id}->{dst.id} {amount}", commit=False)
                db.session.commit()
            except Exception:
                db.session.rollback()
                raise
            flash(f"Virement de {amount / 100:,.2f} DA effectué.", "ok")
            return redirect(url_for("bank.account_detail", account_id=src.id))
    return render_template("bank/transfer.html", form=form)
