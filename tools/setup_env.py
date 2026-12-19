"""Create local-only random secrets. Never overwrite existing configuration."""
from pathlib import Path
import secrets
import os
ROOT = Path(__file__).resolve().parents[1]
target = ROOT / ".env"
if target.exists():
    raise SystemExit(".env already exists; refusing to overwrite it.")
template = (ROOT / ".env.example").read_text()
for key in ("JWT_SECRET", "USER_PASSWORD", "AUDITOR_PASSWORD", "ADMIN_PASSWORD", "POSTGRES_PASSWORD"):
    template = "\n".join(f"{key}={secrets.token_urlsafe(36)}" if line.startswith(key+"=") else line for line in template.splitlines())
with target.open("x") as f:
    f.write(template + "\n")
try:
    os.chmod(target, 0o600)
except OSError:
    pass
print("Created .env. Read the password for user, auditor or admin locally. Do not share this file.")
