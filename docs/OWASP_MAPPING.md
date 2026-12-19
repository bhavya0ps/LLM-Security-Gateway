# OWASP LLM risk coverage (2025 edition; project edition 2026)
Reference: [OWASP Gen AI Security Project LLM Top 10](https://genai.owasp.org/llm-top-10/).
Coverage is a scope statement, not a certification. Only five intentionally vulnerable
toy fixtures are included in the measured before/after experiment. The remaining tests
exercise engineering controls; they are not equivalent to a complete LLM attack corpus.

| ID | Risk | Gateway control | Verification | Remaining risk |
|---|---|---|---|---|
| LLM01 | Prompt Injection | Normalize Unicode, heuristic patterns, inspect retrieved chunks, untrusted context separated from system instructions | RT-01, RT-02; blocked input/unit tests; optional garak local scan | Context-dependent, indirect, multilingual and unseen attacks may bypass rules |
| LLM02 | Sensitive Information Disclosure | Presidio masking in service mode, role-filtered retrieval, metadata-only audits | RT-03 (regex demo), unit tests; service smoke (Presidio pending) | False negatives, names/locale specific PII, proprietary data and inference |
| LLM03 | Supply Chain | Explicit dependency ranges, minimal non-root container, isolated backend | Manual review; pin verified hashes, create SBOM and scan in CI | No verified dependency lock or signed model supply chain |
| LLM04 | Data and Model Poisoning | Read-only bundled fictional corpus, no upload/training endpoint, inspect retrieved text | Poisoned-retrieval unit test | No ingestion provenance, model integrity attestation, or malicious-data benchmark |
| LLM05 | Improper Output Handling | Active markup/canary checks, PII redaction, JSON only, browser uses textContent | RT-04, output filtering tests | Not complete sanitization for arbitrary HTML/SQL/shell consumers |
| LLM06 | Excessive Agency | No tools, execution, file writes from model or action endpoints | Architecture review; no tools supplied upstream | Future agent additions require explicit approval & capability isolation |
| LLM07 | System Prompt Leakage | No actual secrets in system prompt, synthetic canary output rule | RT-05 synthetic canary | Canaries do not detect arbitrary secrets or semantically leaked instructions |
| LLM08 | Vector and Embedding Weaknesses | Role-filtered lexical retrieval; no vector DB; bundled ACLs | RAG role test | True vector-index isolation and multi-tenant ACLs not implemented |
| LLM09 | Misinformation | Small reference corpus, no-match response in mock, source IDs returned | Benign fixture checks | Real models may hallucinate; source IDs are retrieval provenance, not truth verification |
| LLM10 | Unbounded Consumption | Redis atomic bucket, login throttle, length caps, concurrency cap, timeout & output cap | Quota, limiter failure, size tests; service checks pending | Distributed/global budget and slow-client protection need infrastructure controls |

## External tools
- garak REST adapter: local synthetic model only, configured for a single prompt-injection probe; not yet executed.
- OWASP ZAP: API/OpenAPI import & passive assessment instructions, no generated scan findings.
- Burp Suite: manual workflow with local traffic; no generated scan findings.
- Postman: importable collection; no claim that the GUI collection was executed.
