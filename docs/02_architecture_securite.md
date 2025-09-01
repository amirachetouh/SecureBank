# Architecture et mesures de sécurité

## 1. Architecture réseau (défense en profondeur)

```
 Internet / réseau agences
          │
   ┌──────▼──────┐   pare-feu périmétrique : seul 443 ouvert
   │   Pare-feu  │
   └──────┬──────┘
          │                       DMZ
   ┌──────▼──────────────┐
   │ nginx (TLS 1.2/1.3) │  rate limiting, en-têtes, blocage fichiers sensibles
   └──────┬──────────────┘
          │ 127.0.0.1:8000 (jamais exposé)
   ┌──────▼──────────────┐       zone applicative
   │ gunicorn + Flask    │  compte système dédié, sandbox systemd
   └──────┬──────────────┘
          │                       zone données (VLAN séparé en production)
   ┌──────▼──────────────┐
   │ Base de données     │  champs sensibles chiffrés AES-256-GCM
   └─────────────────────┘

  VLAN administration : SSH (clé uniquement) depuis le réseau admin seulement
  Postes agents : durcis (hardening/windows_hardening.ps1)
```

## 2. Modèle de menaces (STRIDE) et contre-mesures

| Menace | Exemple | Contre-mesure dans SecureBank |
|---|---|---|
| **S**poofing (usurpation) | Vol / devinette de mot de passe | Argon2id, politique 12+ caractères, verrouillage 5 échecs, 2FA TOTP, messages d'erreur génériques |
| **T**ampering (altération) | Modifier un solde ou un IBAN en base | AES-GCM (authentifié + AAD), soldes en centimes entiers, transactions atomiques |
| **R**epudiation | « Ce n'est pas moi qui ai fait ce virement » | Journal d'audit chaîné par SHA-256 (toute suppression est détectée) |
| **I**nformation disclosure | Fuite de la base, XSS, IDOR | Chiffrement des IBAN / noms / secrets 2FA, IBAN masqués, échappement Jinja + CSP, contrôle de propriété (404) |
| **D**enial of service | Brute force massif | Rate limiting nginx, taille max des requêtes, fail2ban |
| **E**levation of privilege | Client qui accède aux pages admin | RBAC par permissions, moindre privilège, séparation des tâches (admin ≠ virements) |

## 3. Matrice RBAC

| Permission | admin | agent | client | auditor |
|---|:-:|:-:|:-:|:-:|
| Gérer les utilisateurs | ✔ | | | |
| Lire le journal d'audit | ✔ | | | ✔ |
| Voir tous les comptes | ✔ | ✔ | | ✔ |
| Voir ses propres comptes | | | ✔ | |
| Ouvrir un compte | | ✔ | | |
| Virement depuis n'importe quel compte | | ✔ | | |
| Virement depuis ses comptes | | | ✔ | |

## 4. Gestion des clés

- `SECUREBANK_KEY` (AES-256) et `SECRET_KEY` sont dans `.env` (droits `640`, propriétaire root, groupe securebank), jamais dans Git.
- En production : coffre de secrets (HashiCorp Vault, HSM) plutôt qu'un fichier.
- Le préfixe `v1:` des données chiffrées prévoit une rotation de clé (déchiffrer avec v1, rechiffrer en v2).
- L'IBAN est retrouvé via un *blind index* HMAC-SHA256 : recherche possible sans stocker l'IBAN en clair.

