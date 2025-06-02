"""Configuration de SecureBank.

Les secrets ne sont JAMAIS écrits dans le code : ils viennent des variables
d'environnement (fichier .env non versionné, voir .env.example).
"""
import os
from datetime import timedelta


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")              # signature des cookies de session
    SECUREBANK_KEY = os.environ.get("SECUREBANK_KEY")      # clé AES-256 (base64) pour le chiffrement des champs
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///securebank.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Sessions / cookies ---
    SESSION_COOKIE_HTTPONLY = True          # pas d'accès JS au cookie (limite le vol par XSS)
    SESSION_COOKIE_SAMESITE = "Strict"      # limite le CSRF
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"  # cookie envoyé seulement en HTTPS
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=15)    # expiration après 15 min d'inactivité

    # --- CSRF ---
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # --- Politique de verrouillage ---
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15

    # Taille max des requêtes (anti-DoS basique)
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret-key-not-for-prod"
    SECUREBANK_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="  # 32 octets, tests uniquement
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False
