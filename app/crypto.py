"""Chiffrement des données sensibles au repos (AES-256-GCM).

- AES-GCM est un chiffrement *authentifié* : toute modification du texte chiffré
  en base est détectée au déchiffrement (InvalidTag).
- Un nonce aléatoire de 96 bits est généré à chaque chiffrement.
- Le paramètre `context` est passé comme AAD (données associées) : un IBAN
  chiffré ne peut pas être copié dans une autre colonne sans être détecté.
- Format stocké : "v1:" + base64(nonce || ciphertext||tag)  -> le préfixe de
  version permet une rotation de clé future.
"""
import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

_PREFIX = "v1:"


def _key() -> bytes:
    raw = current_app.config.get("SECUREBANK_KEY")
    if not raw:
        raise RuntimeError("SECUREBANK_KEY manquante : générez-la avec `python gen_key.py > .env`")
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise RuntimeError("SECUREBANK_KEY doit faire 32 octets (AES-256)")
    return key


def encrypt(plaintext: str, context: str) -> str:
    if plaintext is None:
        return None
    nonce = os.urandom(12)
    ct = AESGCM(_key()).encrypt(nonce, plaintext.encode(), context.encode())
    return _PREFIX + base64.b64encode(nonce + ct).decode()


def decrypt(token: str, context: str) -> str:
    if token is None:
        return None
    if not token.startswith(_PREFIX):
        raise ValueError("Format de chiffrement inconnu")
    blob = base64.b64decode(token[len(_PREFIX):])
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(_key()).decrypt(nonce, ct, context.encode()).decode()


def blind_index(value: str) -> str:
    """HMAC-SHA256 déterministe : permet de rechercher/garantir l'unicité
    d'une valeur chiffrée (ex. IBAN) sans la stocker en clair."""
    return hmac.new(_key(), value.encode(), hashlib.sha256).hexdigest()


def mask_iban(iban: str) -> str:
    """Affiche seulement les 4 premiers et 4 derniers caractères."""
    if not iban or len(iban) < 8:
        return "****"
    return f"{iban[:4]} **** **** {iban[-4:]}"
