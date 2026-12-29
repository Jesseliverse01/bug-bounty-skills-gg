---
name: auth-bypass-hunting
description: Hunt authentication bypass through JWT confusion, OAuth flow flaws, SAML wrapping, and password-reset poisoning. Use on any login, token, federation, or recovery surface.
---

# Auth Bypass Hunting

Run `machine/web_critical.py auto <path> --lanes auth` first.
Deeper material lives in `cbh-hunt-jwt-crypto`,
`cbh-hunt-oauth`, and `cbh-hunt-saml`.

## Order of work

1. JWT: verification off, none algorithm, HS/RS key
   confusion, kid path or injection, jku/x5u attacker keys,
   weak HMAC secret. One accepted forged token ends the hunt.
2. OAuth: redirect URI matching, state, PKCE, code reuse,
   scope and audience confusion, account linking without
   proof of the existing account.
3. SAML: signature required and verified on the assertion
   actually consumed, wrapping, comment injection in NameID,
   audience and recipient checks.
4. Recovery: reset link host poisoning, token entropy and
   expiry, reset that survives password change, MFA step
   skipped by direct navigation.

## Proof

Two own accounts: attacker session becomes victim or admin,
token or assertion captured redacted, control token rejected.
Never touch a real user's account. Severity follows the
program table; full account takeover of any user is the top
band in most programs.
