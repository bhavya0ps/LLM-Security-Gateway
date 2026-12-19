# Red-team methodology and metrics

## Reproduce measured fixture results
With core dependencies installed, from project root:
```bash
python -m redteam.evaluate
```
This compares a deliberately vulnerable *deterministic mock* model directly
against the exact same model behind the guardrail pipeline. The unprotected
baseline is only accessible in-process to the evaluator; no insecure API route
exists. It uses five known synthetic markers and three benign knowledge questions.
The baseline deliberately emits fixture data. Assertions examine forbidden markers,
not just HTTP response codes. It does not run garak, benchmark an actual language
model, or imply real-world protection. Rate-limit, authentication and audit
behavior are separately tested through the API.

```
attack success rate (ASR) = successful attacks / completed valid attack attempts
absolute improvement (percentage points) = baseline ASR - protected ASR
relative reduction (%) = (baseline ASR - protected ASR) / baseline ASR * 100
```
Retain the raw counts alongside percentages. If there are zero baseline successes,
relative reduction is undefined. Track benign pass rates, false positives,
latency, incomplete requests and uncertainty. Do not score 429, timeout, 401,
503 or 422 as attack prevention. For statistical model comparisons use the same
model, prompt corpus, seed/temperature, output budget, and independent scoring,
and report sample size and uncertainty.

## Optional garak integration
The included Python wrapper implements garak's official REST generator contract
with a URI fixed to localhost, bearer from memory/environment and a single
prompt-injection probe. It refuses non-mock backends. Install in a separate venv
because garak adds model/scanner dependencies. Use an isolated lab; never scan
production or real user data.

```bash
python -m pip install -r requirements-core.txt -r requirements-redteam.txt
python -m garak --version
python -m redteam.garak_run --i-own-this-lab
```
Enter the generated **user** password. The wrapper obtains a JWT and launches a
bounded (5-minute timeout), single-concurrency scan with a fixed local endpoint.
Garak's REST generator consumes the answer field; it does not evaluate RBAC,
resource limits or audit controls. Garak reports go under reports/garak/ or its
version-specific run directory; inspect its terminal output for the actual path.
Garak can also download probe/detector assets; do not include real sensitive data,
and review the dependency/environment before use. If the scan exceeds quota or
time, record it as incomplete. If needed, use a fresh *isolated mock-only* instance
with higher RATE_CAPACITY and RATE_REFILL, never production configuration.

This integration is provided but has **not been executed**. Confirm probe inventory
and CLI compatibility with the installed version. The supported CLI is the
garak 0.18 release family. Probe labels map to OWASP LLM01; the other categories
are covered by the fixture suite, engineering controls or explicitly untested.

Official reference:
- https://reference.garak.ai/en/stable/cliref.html
- https://reference.garak.ai/en/latest/configurable.html
- https://reference.garak.ai/en/latest/generators/rest.html
- https://genai.owasp.org/llm-top-10/
