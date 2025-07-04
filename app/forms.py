import re

from flask_wtf import FlaskForm
from wtforms import DecimalField, PasswordField, SelectField, StringField
from wtforms.validators import DataRequired, Length, NumberRange, Regexp, ValidationError

from .rbac import ROLES


def strong_password(form, field):
    """Politique : 12+ caractères, majuscule, minuscule, chiffre, caractère spécial."""
    p = field.data or ""
    rules = [len(p) >= 12, re.search(r"[A-Z]", p), re.search(r"[a-z]", p),
             re.search(r"\d", p), re.search(r"[^A-Za-z0-9]", p)]
    if not all(rules):
        raise ValidationError("12 caractères minimum, avec majuscule, minuscule, chiffre et caractère spécial.")


class LoginForm(FlaskForm):
    username = StringField("Identifiant", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Mot de passe", validators=[DataRequired(), Length(max=128)])


class TOTPForm(FlaskForm):
    code = StringField("Code à 6 chiffres", validators=[DataRequired(), Regexp(r"^\d{6}$")])


class ChangePasswordForm(FlaskForm):
    current = PasswordField("Mot de passe actuel", validators=[DataRequired()])
    new = PasswordField("Nouveau mot de passe", validators=[DataRequired(), strong_password])


class UserCreateForm(FlaskForm):
    username = StringField("Identifiant", validators=[
        DataRequired(), Length(3, 64), Regexp(r"^[a-zA-Z0-9_.-]+$", message="Caractères autorisés : lettres, chiffres, _ . -")])
    full_name = StringField("Nom complet", validators=[DataRequired(), Length(max=128)])
    role = SelectField("Rôle", choices=[(r, r) for r in ROLES])
    password = PasswordField("Mot de passe initial", validators=[DataRequired(), strong_password])


class AccountCreateForm(FlaskForm):
    owner = SelectField("Titulaire (client)", coerce=int)
    label = StringField("Libellé", validators=[DataRequired(), Length(max=64)])
    initial = DecimalField("Dépôt initial (DA)", places=2, default=0,
                           validators=[NumberRange(min=0, max=100_000_000)])


class TransferForm(FlaskForm):
    from_account = SelectField("Compte débité", coerce=int)
    to_iban = StringField("IBAN du bénéficiaire", validators=[
        DataRequired(), Regexp(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$", message="IBAN invalide")])
    amount = DecimalField("Montant (DA)", places=2, validators=[
        DataRequired(), NumberRange(min=0.01, max=10_000_000)])
    description = StringField("Motif", validators=[Length(max=140)])
