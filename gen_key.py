"""Génère les secrets à placer dans .env :  python gen_key.py > .env"""
import base64
import os
import secrets

print(f"SECRET_KEY={secrets.token_urlsafe(48)}")
print(f"SECUREBANK_KEY={base64.b64encode(os.urandom(32)).decode()}")
print("DATABASE_URL=sqlite:///securebank.db")
print("COOKIE_SECURE=1")
