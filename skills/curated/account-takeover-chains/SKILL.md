---
name: account-takeover-chains
description: Hunt account-takeover chains on any web or API target - IDOR and GraphQL authorization gaps, session and token flaws, recovery flows, 2FA bypass patterns, contact-point abuse - and compose single bugs into full takeover. Use with two own accounts minimum.
---

# Account Takeover Chains

A single IDOR reads one record. A chain takes the account.
Programs pay for the chain, so hunt for the links and compose
them: read the victim's contact point, reset through it,
bypass the second factor, keep the session. Every link is
tested between two own accounts, never against a stranger.

## The matrix

- Build the endpoint x role x account matrix with
  `machine/authz_matrix.py` before testing. Owner, other user,
  lower role, anonymous. Unrecorded cells stay NOT RUN in the
  denominator.
- IDOR: object ids in path, body, GraphQL node ids, batch
  endpoints, export and download links, websocket channels.
  Sequential, UUID, and hashed ids all get the same test:
  swap the id, watch for the other account's marker.
- GraphQL: field-level authorization is where resolvers
  forget. Query the sensitive field directly, through aliases,
  fragments, and nested relations. Mutations that check the
  parent object but not the child are a classic.
- Function-level gaps: admin and moderator actions reachable
  by a plain user token, role fields accepted from the client,
  tenant ids trusted from headers.

## Session and token

- Session fixation, sessions that survive password change and
  logout, token scope wider than the flow that minted it.
- JWT: algorithm confusion, weak secrets, kid injection,
  claims trusted without signature checks on some routes.
- OAuth and SSO: redirect-uri matching, state and nonce
  binding, account linking that merges on an unverified email,
  token leakage through referer and logs.
- API keys and personal tokens: creation without re-auth,
  scopes that escalate, keys that outlive account deletion.

## Recovery and second factor

- Password reset: token entropy, expiry, reuse, host-header
  poisoning of the reset link, reset that skips 2FA entirely.
- Contact-point change: email or phone swap without current
  password or 2FA, verification code sent to the new contact
  instead of the old, race between change and confirm.
- 2FA: code reuse, no rate limit, backup-code entropy,
  enrollment that does not require the existing factor,
  recovery flows that quietly drop the second factor.
- Codes are tested on own accounts only. Brute-force shapes
  are proven by rate-limit absence on a handful of attempts,
  not by running the full space against a live service.

## Composing the chain

- Hold each lead and ask what it unlocks: contact-point read
  plus reset, IDOR write plus email change, session leak plus
  2FA enrollment. `machine/chain_aggregation.py` ranks the
  pairing gaps; aggregate impact is argued from the chain
  reached, claimed severities stay verbatim.
- Prove the full chain between two own accounts, attack and
  control, two rounds. A chain proven link by link on
  different days is a story, not a proof.
- Stop at a draft. Submit is the owner's decision.
