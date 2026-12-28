---
name: sandbox-vuln-coverage
description: Sandbox coverage loop — run every vuln skill in the gg repo against local lab targets (Juice Shop, crAPI, WebGoat, DVWA, VAmPI, local forks) to prove which attacker holes the agent can actually find and close, class by class. Use to train/verify the agent before live hunts and to audit coverage gaps.
---

# Sandbox Vuln Coverage

Goal: no attacker hole class untested. Skills are hypotheses; the
sandbox is the verdict. A class counts as covered only when the agent
finds and proves it in a lab, unaided by the answer key.

## Labs (local only)
- OWASP Juice Shop — Web2 full spectrum
- crAPI — API: BOLA, mass assignment, excessive data, rate limit
- WebGoat — auth, JWT, XXE, deserialization, SSRF
- DVWA — SQLi, XSS, upload, command injection, CSRF
- VAmPI — API auth/IDOR
- Local Foundry fork + vulnerable DeFi playgrounds — Web3 classes
Run labs in Docker/localhost only. Never point lab payloads at live
targets outside a published program scope.

## Coverage matrix (prove each in sandbox)
Access: IDOR/BOLA, BFLA, broken access control, mass assignment,
excessive data exposure. Auth: ATO paths, reset poisoning, OAuth flaws,
JWT none/alg-confusion, MFA bypass, SAML wrapping, session flaws,
OTP brute force, type juggling. Logic: business logic, race/TOCTOU,
exceptional conditions. Server: SSRF+blind, RCE, upload, SSTI,
deserialization, SQLi/NoSQLi, XXE, LFI, prototype pollution, GraphQL
abuse, WebSocket flaws, smuggling, cache poison/deception, host header,
CORS, CSRF, XSS stored-to-admin, subdomain takeover, source/log/secret
exposure, public S3, CI/CD secret exfiltration.
Web3: accounting desync, missing access control, oracle manipulation,
reentrancy, signature replay, proxy upgrade, bridge validation,
governance capture, arithmetic/rounding.

## Loop per class
1. Load the matching skill(s) from this repo (preset routes).
2. Attack the lab blind: map surface, hypothesize, exploit, prove impact.
3. Record: found/not found, time, payload, evidence, skill gaps.
4. Miss = fix the skill or add the missing pattern, re-run until found.
5. Update the matrix; a class stays red until proven twice.

## Rules
Sandbox first, live second. Lab success does not authorize live
testing; live work stays inside program scope with Jesse's go-ahead,
and Jesse submits.
