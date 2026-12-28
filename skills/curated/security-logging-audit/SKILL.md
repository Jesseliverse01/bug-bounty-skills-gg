---
name: security-logging-audit
description: Audit application security logging and audit trails in source you legitimately hold, greybox or whitebox. Covers events that must be logged, sensitive data written to logs as a finding, CRLF log injection, transactional audit trails, and correlation IDs. OWASP A09 territory. Use during source review, greybox audits, and when a finding needs its detection story checked.
---

# Security logging audit

Logging gaps rarely pay on their own. They pay when they hide a
real attack, leak secrets to whoever reads the logs, or let an
attacker rewrite the record of what happened. Audit for those
three outcomes and the rest is bookkeeping.

This is source-side work. Pair it with `greybox-source-review`
when you hold the code, and with `detection-behavior` when the
question shifts to what a defender sees.

## Events that must leave a record

Walk the route list and mark every event a later investigation
would need. Missing entries are the finding candidates:

1. Authentication: login success and failure, logout, password
   reset requested and completed, MFA enrollment and bypass
   attempts, session creation and revocation.
2. Authorization: access denied on a protected route, role or
   permission changes, privilege grants, admin impersonation.
3. Money and state: transfers, payouts, balance changes, order
   state transitions, refund and chargeback handling.
4. Account lifecycle: registration, email or phone change,
   account deletion, data export.
5. Security controls firing: rate limit trips, WAF blocks,
   validation rejections on sensitive fields, token replay
   detection.

For each event check the record carries who acted, what they
touched, when, from where, and whether it succeeded. A log line
that says a transfer happened without the actor or the amount
helps nobody during an incident.

## Sensitive data in logs

Grep the logging calls for whole request bodies, headers, and
model objects. The usual leaks:

- Passwords and password hashes on failed login paths.
- Session tokens, API keys, and Authorization headers dumped by
  debug middleware.
- Reset and magic-link tokens, which turn log access into
  account takeover.
- Card numbers, national IDs, and health data written by error
  handlers that serialize the full payload.
- Secrets echoed by exception traces from config loaders.

Severity follows reach. A token in logs only admins can read is
a hardening note. The same token in logs shipped to a third
party aggregator, readable by support staff, or exposed through
a log viewer endpoint is a credential disclosure. Prove who can
read the log before rating it, and redact every sample you put
in the report.

## Log injection

User input reaching a log line unsanitized lets an attacker
forge entries. Test the classic shapes in fields that get logged,
usernames, user agents, referers, search terms:

- CRLF sequences that split one event into two, the second one
  fully attacker written.
- ANSI escape codes that repaint a terminal when an operator
  tails the file.
- Structured logging fields that accept nested objects, so a
  crafted JSON value overwrites the level or timestamp key.
- Format string specifiers in logging calls that pass user input
  as the format itself.

Structured logging with proper field encoding closes most of
this. Plain text concatenation of user input into log lines is
where it survives. The payable version needs a downstream
consumer that trusts the forged entry, an alert rule, a billing
job, a ban system reading the log as truth.

## Transactional audit trail

An audit trail that can disagree with the database is decoration.
Check the write pattern on sensitive mutations:

- The mutation and its audit row commit in the same transaction.
  A crash between them leaves either a change with no record or
  a record of a change that never landed. Both break forensics.
- Audit rows are append only. Application code with UPDATE or
  DELETE on the audit table lets a compromised service erase its
  own tracks. Look at the grants, not just the code.
- Before and after values are recorded for fields that matter,
  balances, roles, payout addresses. An audit row that only says
  "updated" cannot reconstruct the theft.
- The actor is the authenticated identity from the session,
  never a user supplied field. A client that can set
  `actor_id` in the request body can frame anyone.

Race the audit write where the code reads, checks, then writes
outside a transaction. The same pattern that breaks balance
checks breaks audit completeness.

## Correlation and integrity

- One correlation ID per request, generated server side, carried
  through downstream calls and background jobs. Without it,
  reconstructing a multi service incident is guesswork.
- Client supplied correlation IDs get validated or replaced.
  An attacker who controls the ID can merge their traffic into a
  victim session in the logs.
- Timestamps come from the server clock in UTC. Client supplied
  times make ordering across services meaningless.
- Log shipping that drops lines under load, with no buffering
  or backpressure signal, loses exactly the burst an attack
  produces. Check the pipeline config when you hold it.

## Rating the finding

Calibrate on consequence, the way any independent report does.
Name the program clause you rate against in `severity_basis`,
record the mitigations you checked, and keep the dupe check
separate from the severity call.

- Secrets in widely readable logs, forged entries feeding an
  automated decision, or an audit trail an attacker can erase
  after a compromise: rate on the takeover or concealment it
  enables.
- Missing events on sensitive actions with no leak and no
  forgery path: usually informational to low in bounty terms,
  stronger in a paid audit where detection coverage is the
  deliverable.
- Always ship the negative control. Show the same action with
  logging working elsewhere, so triage sees a gap in one path
  rather than a logging system that never existed.

## Report shape

One event per finding. Quote the source lines that skip the log
call or leak the field, the live request that triggered it with
your own account, and the log output or its absence. Redact
secrets to a prefix. State who can read the affected logs and
how you verified that reach.
