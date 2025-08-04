import os

# Charge un fichier .env simple s'il existe (sans dépendance externe)
if os.path.exists(".env"):
    for line in open(".env", encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    # En production : gunicorn derrière un reverse proxy HTTPS (voir README), jamais debug=True
    app.run(host="127.0.0.1", port=5000, debug=False)
