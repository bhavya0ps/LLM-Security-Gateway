"""Run a loopback-only offline demo. Requires requirements-core.txt and generated .env."""
import os
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
if not (ROOT/".env").exists():
    raise SystemExit("Run python tools/setup_env.py first.")
for line in (ROOT/".env").read_text().splitlines():
    if line and not line.startswith("#") and "=" in line:
        k,v=line.split("=",1)
        os.environ.setdefault(k,v)
os.environ.update(APP_MODE="demo",PII_BACKEND="regex-demo",LLM_BACKEND="mock",DATABASE_URL=str(ROOT/"audit.sqlite3"))
print("DEMO: process-local quota, SQLite audit, regex PII, synthetic backend. Not production.")
import uvicorn
uvicorn.run("gateway.main:create_app",factory=True,host="127.0.0.1",port=8000,proxy_headers=False,access_log=False)
