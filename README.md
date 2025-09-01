# SecureBank - Application de gestion bancaire sécurisée

Projet de démonstration couvrant trois volets :

1. **Sécurisation d'une application bancaire** : authentification forte, RBAC, chiffrement.
2. **Tests de sécurité** avec Kali Linux et Burp Suite (méthodologie OWASP).
3. **Sécurité réseau et durcissement** des serveurs et postes de travail.

## Fonctionnalités de sécurité

| Domaine | Mise en oeuvre |
|---|---|
| Mots de passe | Argon2id, 12 caractères minimum avec majuscule, minuscule, chiffre et caractère spécial |
| Connexion | Verrouillage après 5 échecs (15 min), message d'erreur générique, temps de réponse constant |
| 2FA | TOTP (Google Authenticator, Aegis, FreeOTP) |
| Sessions | Cookies HttpOnly, Secure et SameSite=Strict, expiration après 15 min, nouvelle session à chaque connexion |
| RBAC | 4 rôles (admin, agent, client, auditor), contrôle par permissions, séparation des tâches |
| IDOR | Vérification du propriétaire de chaque compte, erreur 404 pour les comptes des autres clients |
| Chiffrement | AES-256-GCM pour les IBAN, noms, motifs de virement et secrets 2FA, index HMAC pour la recherche |
| Web | Protection CSRF sur tous les formulaires, CSP stricte, en-têtes de sécurité, protection XSS |
| Audit | Journal chaîné par SHA-256, détection des modifications et suppressions |
| Infrastructure | nginx avec TLS et limitation de débit, service systemd isolé, scripts de durcissement Linux et Windows |

## Rôles et permissions

| Permission | admin | agent | client | auditor |
|---|:-:|:-:|:-:|:-:|
| Gérer les utilisateurs | X | | | |
| Lire le journal d'audit | X | | | X |
| Voir tous les comptes | X | X | | X |
| Voir ses propres comptes | | | X | |
| Ouvrir un compte | | X | | |
| Virement depuis n'importe quel compte | | X | | |
| Virement depuis ses propres comptes | | | X | |

L'administrateur ne peut pas effectuer de virements (séparation des tâches).

## Structure du projet

```
app/            code de l'application Flask (auth, rbac, crypto, audit, bank, admin, templates)
tests/          28 tests automatisés (auth, RBAC, IDOR, chiffrement, audit, CSRF, XSS)
docs/           guide de tests Kali/Burp, architecture et modèle de menaces
hardening/      scripts de durcissement Linux et Windows, configuration nginx, service systemd
gen_key.py      génération des clés secrètes
run.py          point d'entrée de l'application
config.py       configuration
```

## Technologies

- Python 3, Flask, SQLAlchemy, Flask-Login, Flask-WTF
- cryptography (AES-256-GCM), argon2-cffi, pyotp
- pytest
- nginx, systemd, UFW, fail2ban, auditd
- Kali Linux, Burp Suite, nmap, sqlmap, nikto

## Installation (environnement local)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python gen_key.py > .env
flask --app run seed-demo
COOKIE_SECURE=0 python run.py
```

- `gen_key.py` génère `SECRET_KEY` et `SECUREBANK_KEY` dans le fichier `.env`.
- `seed-demo` crée 4 comptes de démonstration (admin, agent1, client1, auditor1) et affiche leurs mots de passe une seule fois.
- L'application est accessible sur http://127.0.0.1:5000
- `COOKIE_SECURE=0` est à utiliser uniquement en local, sans HTTPS.

Le fichier `.env` et la base de données ne doivent jamais être publiés.

## Tests

```bash
python -m pytest -v tests
```

## Déploiement (VM Debian / Ubuntu)

1. Copier le projet dans `/opt/securebank`, créer l'environnement virtuel et installer les dépendances avec `pip install -r requirements.txt gunicorn`.
2. Lancer `sudo ./hardening/linux_hardening.sh` en mode audit, puis avec `--apply`.
3. Installer `hardening/securebank.service` et `hardening/nginx_securebank.conf`, puis générer un certificat TLS.
4. Dérouler le plan de test `docs/01_tests_securite_kali_burp.md` depuis une VM Kali.

## Documentation

- `docs/01_tests_securite_kali_burp.md` : plan de tests de sécurité (OWASP Top 10) avec Kali Linux et Burp Suite
- `docs/02_architecture_securite.md` : architecture réseau, modèle de menaces STRIDE, gestion des clés

## Avertissement

Les tests de sécurité décrits dans ce projet doivent être réalisés uniquement sur un environnement de test dont vous êtes propriétaire ou pour lequel vous avez une autorisation écrite.

## Auteur

CHETOUH AMIRA NARIMENE

Projet personnel inspiré de mon stage en cybersécurité et développement logiciel dans le secteur bancaire . Il reproduit, dans une version de démonstration, les thèmes travaillés pendant ce stage : sécurisation d'une application bancaire (authentification, RBAC, chiffrement), tests de sécurité avec Kali Linux et Burp Suite, sécurité réseau et durcissement des postes de travail.

Aucun code ni aucune donnée de l'entreprise n'est utilisé dans ce dépôt.

Merci de consulter mon projet de gestion bancaire sécurisée !