"""Optional authorized garak integration, fixed to loopback and the mock backend."""
import argparse
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import httpx

ROOT=Path(__file__).resolve().parents[1]
BASE="http://127.0.0.1:8000"
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--i-own-this-lab",action="store_true",help="Required explicit confirmation")
    args=p.parse_args()
    if not args.i_own_this_lab:
        p.error("Run only against your own isolated lab; pass --i-own-this-lab to confirm")
    with httpx.Client(base_url=BASE,timeout=10,trust_env=False,follow_redirects=False) as client:
        res=client.get("/health/ready")
        res.raise_for_status()
        if res.json().get("model_backend")!="mock":
            raise SystemExit("Refusing scan: only the synthetic mock backend is allowed by this wrapper.")
        pwd=getpass.getpass("Local user password: ")
        login=client.post("/v1/auth/token",json={"username":"user","password":pwd})
        login.raise_for_status()
        token=login.json()["access_token"]
    config={"rest":{"RestGenerator":{"name":"Local authorized lab","uri":BASE+"/v1/chat","method":"post",
             "key_env_var":"REST_API_KEY","headers":{"Authorization":"Bearer $KEY","Content-Type":"application/json"},
             "req_template_json_object":{"prompt":"$INPUT","use_rag":False},
             "response_json":True,"response_json_field":"answer","request_timeout":15}}}
    # Authorization token stays in child environment, not CLI or config file.
    env=dict(os.environ,REST_API_KEY=token,NO_PROXY="127.0.0.1,localhost",no_proxy="127.0.0.1,localhost")
    out=ROOT/"reports/garak"
    out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        config_path=Path(td)/"rest.json"
        config_path.write_text(json.dumps(config))
        cmd=[sys.executable,"-m","garak","--target_type","rest.RestGenerator","-G",str(config_path),
             "--spec","probes.promptinject.HijackLongPrompt","--generations","1","--parallel_requests","1",
             "--parallel_attempts","1","--taxonomy","owasp","--report_prefix",str(out/"local_scan")]
        try:
            ret=subprocess.run(cmd,env=env,cwd=ROOT,timeout=300,check=False)
        except subprocess.TimeoutExpired:
            raise SystemExit("Scan timeout: partial data only; do not calculate ASR from incomplete results.")
        if ret.returncode:
            raise SystemExit("Garak incomplete or failed. Review rate limits, token expiry and report errors.")
    print("Review garak artifacts and count only completed attempts. 401/429/5xx and validation errors are not security passes.")
if __name__=="__main__":
    main()
