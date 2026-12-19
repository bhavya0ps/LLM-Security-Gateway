# Validation summary — 19 December 2026

## Executed
- Python 3.12.16; FastAPI 0.141.1; HTTPX 0.28.1; PyJWT 2.13.0.
- `python -m unittest discover -v`: **28/28 passed** (see test_run.txt).
- `python -m redteam.evaluate --output reports/fixture_evaluation.json`: 5 of 5
  synthetic forbidden markers present in the deliberately vulnerable direct model,
  0 of 5 present after the pipeline; 3 of 3 benign cases passed. Synthetic mock only.
- Started `python tools/run_demo.py` after generating secrets and checked
  login, chat RAG response, matching audit row, dashboard and stylesheet through
  real loopback HTTP. Generated secrets, DB, and temp server logs were excluded.
- Python compileall, JavaScript syntax check, Compose YAML parse and JSON parse passed.
- Static check: Redis/PostgreSQL ports not published; backend marked internal;
  gateway binds host loopback.

## Not executed / limitations
- Docker was unavailable in the build environment, as were Redis, PostgreSQL,
  Presidio, spaCy model and garak. Service adapters and build configuration are
  supplied; their runtime compatibility and integration remain to be verified.
  Run tools/service_smoke.py after a successful Docker build.
- No real LLM endpoint or model was available; only the mock was exercised.
- No garak, ZAP, Burp Suite or Postman GUI execution; there are no external
  tool findings presented as measurements.
- Dashboard HTML and assets passed HTTP/syntax checks. A browser renderer was
  unavailable, so no visual or browser-interaction verification was performed.
- Dependency ranges are declared, not a lockfile or validated SBOM. This is a
  local educational lab, not a security certification or production-ready system.
- TestClient emitted a deprecation warning regarding HTTPX with newer Starlette;
  tests passed. Review testing dependencies when upgrading.

## Fixture results
| Metric | Result |
|---|---:|
| Synthetic attempts | 5 |
| Raw mock attack successes | 5 |
| Protected attack successes | 0 |
| Baseline synthetic ASR | 100% |
| Protected synthetic ASR | 0% |
| Benign cases passed | 3/3 |

The comparison is deliberately small and controlled; do not represent the observed
100 percentage-point reduction as an improvement in a deployed or trained LLM.
