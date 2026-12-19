# Project explanation for demonstration and viva

## Problem statement
LLM applications receive untrusted natural-language input, may retrieve private
documents, and may produce content that downstream systems should not blindly trust.
A gateway applies security checks before and after model inference, allowing teams
to enforce API access policy and build repeatable defensive evaluations.

## Objective
Design a security layer with authentication, role authorization, a distributed
rate limiter, heuristic prompt injection/jailbreak signals, PII masking and
metadata-only auditability. Evaluate a controlled baseline versus protected pipeline
and map testing/control coverage to the OWASP LLM Top 10 (2025).

## Novelty / differentiation
A single gateway integrates standard web security with LLM-specific boundaries:
privacy checks on input, retrieved references and output; retrieval authorization
outside the model; and separate synthetic attack metrics and API controls.
These are integration and evaluation contributions, not a novel ML detector.

## Demonstration sequence
1. Show Docker services and readiness endpoint.
2. Sign in as user and answer an ordinary RAG question.
3. Show an injection fixture rejected and an unsafe mock response blocked.
4. Show recognized PII replaced without raw prompt retention.
5. Sign in as auditor, correlate the request IDs to decisions and reasons.
6. Demonstrate user access to audit denied (403) using Postman.
7. Run the fixture evaluator and explain the exact denominator and limitations.
8. Explain the OWASP matrix and show how garak is connected. Run optional local
   scanner only after it is installed and authorized; present actual results only.

## What to say in a report
"Implemented a local defensive LLM/RAG gateway with FastAPI, JWT, RBAC, Redis
token-bucket rate limiting, PostgreSQL audit storage and Presidio integration.
Validated the core API using automated tests and a deterministic synthetic fixture
comparison. Supplied optional garak integration and ZAP/Burp/Postman test workflows."
Add actual Docker and external tool results only after executing them. Do not
state that a real-world model's attack success rate was reduced based on these fixtures.

## Common viva questions
- **JWT vs RBAC?** JWT authenticates identity and binds verified claims; RBAC decides
  which operation is permitted. The model never decides role access.
- **Why Redis?** Atomic shared state for request quotas across processes; database
  audit persistence is a separate requirement.
- **What is token bucket?** Requests consume tokens replenished at a configured rate.
  Burst traffic is allowed within capacity, sustained excess gives HTTP 429.
- **What is prompt injection?** Untrusted text attempting to alter the model's intended
  behavior. Rule checks flag obvious signals but cannot prove an input is safe.
- **Why check output too?** A safe-looking input may still result in unsafe output.
  Independent checks and safe rendering reduce propagation.
- **Why PII detection before inference?** Reduce disclosure to the model; after inference,
  mask recognized data in replies. Detection is probabilistic and incomplete.
- **What does garak do?** It sends probes to a model interface and evaluates detector
  outcomes. Its results are not the same as HTTP authorization tests.
- **Why mock mode?** Reproducibility and zero mandatory API keys. It is deliberately
  limited; a real-model evaluation is a different experiment.
