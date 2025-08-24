# Tests de sécurité de SecureBank — Kali Linux & Burp Suite

> À exécuter **uniquement** sur votre propre instance de test (VM locale).
> Tester un système sans autorisation écrite est illégal.

Référentiel suivi : **OWASP Top 10 (2021)** et **OWASP WSTG**.

## 0. Environnement de test

| Machine | Rôle | Réseau |
|---|---|---|
| VM Ubuntu/Debian | Serveur SecureBank (nginx + gunicorn) | réseau interne (host-only) |
| VM Kali Linux | Attaquant / testeur | même réseau interne |

```bash
# Sur le serveur
flask --app run seed-demo           # crée admin / agent1 / client1 / auditor1
gunicorn -w 2 -b 127.0.0.1:8000 run:app   # derrière nginx (hardening/nginx_securebank.conf)
```

Configurer Burp : *Proxy → Options → 127.0.0.1:8080*, navigateur Kali configuré sur ce proxy,
certificat CA de Burp importé dans le navigateur. Ajouter l'URL de SecureBank au *Target Scope*.

---

## 1. Reconnaissance

```bash
nmap -sV -sC -p- <IP_SERVEUR>            # ports ouverts : seuls 22 (SSH) et 443 (HTTPS) attendus
whatweb https://<IP_SERVEUR>              # fuite de technologies (en-tête Server, X-Powered-By)
nikto -h https://<IP_SERVEUR>
sslscan <IP_SERVEUR>                      # TLS 1.2/1.3 uniquement, pas de suites faibles
gobuster dir -u https://<IP_SERVEUR> -w /usr/share/wordlists/dirb/common.txt -k
```

**Attendu** : pas de version de serveur divulguée, pas de `/admin` accessible sans session,
pas de fichiers `.env`, `.git`, `securebank.db` exposés.

## 2. Authentification (OWASP A07)

| # | Test | Outil | Résultat attendu |
|---|---|---|---|
| A1 | Énumération d'utilisateurs : comparer la réponse pour un login inexistant et un mauvais mot de passe | Burp Repeater / Comparer | Message et taille de réponse identiques |
| A2 | Brute force : 20 essais sur `client1` | Burp Intruder (Sniper) ou `hydra` | Verrouillage après 5 échecs, même avec le bon mot de passe ensuite |
| A3 | Contournement 2FA : après le mot de passe, appeler directement `/` | Burp Repeater | Redirection vers `/login` (session non authentifiée) |
| A4 | Fixation de session : noter le cookie avant/après connexion | Burp Proxy history | Cookie de session différent après connexion |
| A5 | Attributs du cookie | Burp / DevTools | `HttpOnly`, `Secure`, `SameSite=Strict` |
| A6 | Expiration : rejouer une requête après 15 min d'inactivité | Burp Repeater | Redirection vers `/login` |
| A7 | Déconnexion par GET (`/logout`) | navigateur | 405 — la déconnexion exige un POST avec jeton CSRF |

```bash
hydra -l client1 -P /usr/share/wordlists/rockyou.txt <IP> https-post-form \
 "/login:username=^USER^&password=^PASS^&csrf_token=TOKEN:incorrect" -t 1
```
(Le jeton CSRF change : Intruder avec une *macro* de session est plus adapté.)

## 3. Contrôle d'accès / RBAC (OWASP A01)

| # | Test | Méthode | Attendu |
|---|---|---|---|
| R1 | Escalade verticale : connecté `client1`, accéder à `/admin/users`, `/admin/audit`, `/accounts/new` | Burp Repeater | 403 |
| R2 | L'auditeur tente un virement (`/transfer`) | Repeater | 403 |
| R3 | L'admin tente un virement (séparation des tâches) | Repeater | 403 |
| R4 | **IDOR** : `client1` modifie `/accounts/<id>` avec l'id d'un autre client | Burp Intruder (Numbers 1–100) | 404 pour tous les comptes qui ne lui appartiennent pas |
| R5 | **IDOR sur virement** : modifier `from_account` dans le POST vers un compte d'autrui | Proxy → Intercept | Requête rejetée, solde inchangé, entrée `ÉCHEC` dans l'audit |
| R6 | Actions admin sans jeton CSRF (`/admin/users/1/toggle`) | Repeater (supprimer `csrf_token`) | 400 |

**Utile** : l'extension Burp **Autorize** rejoue automatiquement chaque requête de l'admin
avec le cookie d'un client et signale les accès non bloqués.

## 4. Injections et validation des entrées (OWASP A03)

| # | Test | Charge utile | Attendu |
|---|---|---|---|
| I1 | Injection SQL sur le login | `' OR 1=1--` | Échec (requêtes paramétrées via SQLAlchemy) |
| I2 | sqlmap | voir ci-dessous | Aucun paramètre injectable |
| I3 | XSS stockée dans « Nom complet » ou « Motif » du virement | `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>` | Texte échappé, CSP bloque tout script inline |
| I4 | Montant négatif / zéro / supérieur au solde | `-100`, `0`, `1e9` | Refusé, solde inchangé |
| I5 | Montant avec beaucoup de décimales | `0.001` | Refusé (2 décimales) |
| I6 | IBAN mal formé | `../../etc/passwd`, `DZ'--` | Refusé par l'expression régulière |

```bash
sqlmap -u "https://<IP>/login" --data "username=a&password=b&csrf_token=X" \
       --cookie "session=..." --csrf-token=csrf_token --csrf-url="https://<IP>/login" --level 3 --risk 2 -k
```

## 5. Logique métier

- **Condition de concurrence** : envoyer 20 virements simultanés depuis un compte à 100 DA
  (Burp Repeater → *Send group in parallel* / Turbo Intruder). Vérifier que le solde
  ne devient jamais négatif. *En production, utiliser PostgreSQL avec `SELECT … FOR UPDATE`
  (SQLite sérialise les écritures).*
- Virement vers son propre compte source → refusé.

## 6. Configuration et en-têtes (OWASP A05)

```bash
curl -skI https://<IP>/login
```
Vérifier : `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store`,
absence de `Server: Werkzeug/...`. Une erreur 500 ne doit afficher aucune trace Python.

## 7. Cryptographie (OWASP A02)

- Ouvrir `securebank.db` avec `sqlite3` : `SELECT iban_enc, full_name_enc FROM account JOIN user …`
  → valeurs `v1:...` illisibles.
- Mots de passe : `$argon2id$...`.
- Modifier un octet d'une valeur chiffrée en base → l'application refuse de la déchiffrer (AES-GCM authentifié).

## 8. Journalisation (OWASP A09)

- Chaque test ci-dessus doit apparaître dans `/admin/audit` (connexion échouée, tentative IDOR, accès refusé).
- Modifier une ligne de la table `audit_log` avec `sqlite3` → la page affiche **« chaîne d'audit rompue »**.

