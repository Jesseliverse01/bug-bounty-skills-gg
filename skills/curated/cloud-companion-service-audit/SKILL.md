---
name: cloud-companion-service-audit
description: Audit the cloud companion service behind an appliance, camera, or home device fleet. Covers tenancy isolation between accounts, account and device binding, resale and transfer, the remote-access relay, backup and restore, sharing links, the device-to-cloud API, and token lifecycle. Use when scope includes the vendor cloud account, relay, or companion app backend, with no product-specific assumptions.
---

# Cloud companion service audit

The device sits on a LAN. The cloud companion is what makes it
reachable from anywhere, and that bridge is where the money bugs
live. A relay that trusts a device identifier as if it were a
password, a binding endpoint that never checks ownership, a
sharing link that outlives the share. Hunt the bridge, not the
box. The box has its own lane in `nas-appliance-hunting`.

Set up two accounts and, where the program allows, two devices
or device registrations you control. Almost every finding in
this lane is a cross-account proof: account A reaches account
B's device, backup, or share. One account cannot prove it.

## Map the trust triangle first

Three parties, three state machines that drift apart: the
device, the companion app, and the cloud. List what each one
believes and where they sync.

1. Account plane: registration, login, password reset, MFA,
   session tokens, regional account servers. Note whether one
   credential works across every service the vendor runs.
2. Device plane: registration, binding to an account, unbinding,
   transfer, factory reset, resale. Note what identifier names
   the device and whether it is treated as a secret.
3. Relay plane: how a remote app session reaches the device,
   who authenticates to whom, and what happens when two
   claimants announce the same device.
4. Data plane: cloud backup, file or photo sync, sharing
   links, event history, thumbnails and previews stored
   server-side.
5. Control plane: push commands, firmware update offers,
   remote reboot, support and internal endpoints the app
   should never call.

## Tenancy isolation

Authentication is not authorization, and this lane fails on
exactly that seam. Logged in as account A, ask for account B's
objects by identifier: device info, network profile, backup
list, share list, event history. Sequential or predictable
identifiers make enumeration cheap, so check whether account
and device IDs walk.

- Swap your own device identifier for the other account's in
  every cloud request and watch which endpoints only check
  that you are logged in.
- Check regional servers separately. A check fixed in one
  region often survives in another.
- Look for internal or support endpoints reachable without
  auth, especially verification-code, user-lookup, and
  device-info routes. A stored reset code with no expiry is
  an account takeover in two requests.
- Rate-limit the sensitive verbs yourself before rating:
  reset-code attempts, login, binding attempts. No limit on
  a short numeric code is a finding on its own.

## Account and device binding

Binding is the highest-value state transition in the system.
Test it like one.

- Bind a device you do not own. If knowing its identifiers
  is enough, the endpoint never checked ownership, and the
  real owner loses the device from their account.
- Rebind an already-bound device to a second account. Check
  whether the first owner is notified, whether consent is
  required, and whether the old binding's tokens die.
- Unbind, then replay the old app session and device token.
  Access that survives unbinding is persistence the owner
  cannot revoke.
- Factory reset, then check both sides: does the cloud still
  list the device under the old account, and does the device
  still hold the old account's credentials, network profile,
  or location history? Resale and returns turn either answer
  into a stranger holding the previous owner's data.
- Phantom device: emulate the device side in software with
  your own registration and probe which state transitions the
  cloud accepts out of order. Clouds that accept a login with
  only a predictable device ID, after binding, have decoupled
  authentication from ownership.

## The relay

A relay has two jobs: confirm the person asking is a real
user, and confirm the box on the other end is the real box.
The second job gets skipped.

- Device impersonation: announce your test device's identity
  from a second connection and see whether the relay drops
  the real device and routes the owner's app traffic to you.
  App requests carry the owner's session token. Landing them
  is token theft, and that token usually means admin on the
  device.
- Identifier secrecy: check whether the device identifier
  leaks anywhere public, such as certificate transparency
  logs, DNS names, or sharing URLs. An identifier printed in
  a certificate cannot double as a password.
- Relay SSRF into the LAN: the relay reaches the device, and
  the device sits next to everything else in the home. Test
  whether relayed requests can be aimed at other LAN hosts
  or ports, through redirect, host-header, or path tricks.
  A relay bug converts every LAN assumption into an internet
  bug.
- Session pinning: does the relay bind a remote session to
  the account and device pair it started with, or can the
  target be swapped mid-session?

## Backup, restore, and sync

- Cross-account restore: restore account B's backup
  identifier into account A, or list and download backups by
  walking identifiers.
- Backup contents: check whether backups carry credentials,
  tokens, network profiles, or location history in readable
  form, and who can read them server-side.
- Restore as privilege: a restored configuration that
  re-enables remote access, re-adds an old admin, or rolls
  back a security setting is a persistence primitive.
- Sync conflicts and deletions: delete on one side, watch
  whether the other side resurrects it, and whether shared
  folders leak to members removed before the sync.

## Sharing links

- Entropy and expiry: guessable tokens, links that never
  expire, and links that survive password change, unshare,
  and account deletion.
- Scope creep: a link minted for one file or folder that
  can be repointed at siblings, parents, or system paths by
  editing an identifier. Read-only links that accept write
  verbs belong here too.
- Preview pipeline: thumbnails and transcodes generated
  server-side from shared content, fetched with the service's
  own credentials. That fetch is an SSRF candidate.

## Token lifecycle

- App session tokens: lifetime, rotation, revocation on
  password change and on unbind, and whether one token works
  across every regional server and companion service.
- Device tokens: issued at binding, scoped to what, and
  whether a token minted for telemetry can call control
  endpoints.
- Hardcoded signing secrets in the companion app sign
  everyone's session. Check the app bundle before trusting
  any token format, and pair this lane with
  `mobile-deep-audit`.
- OAuth account linking: where the cloud links third-party
  accounts, check that the callback binds the token to the
  session that started the flow. A link an attacker starts
  and a victim completes must not land in the attacker's
  account.

## Rating and proof

Rate by reach and privilege. Cross-account device control,
relay impersonation that lands owner tokens, and binding
takeover are critical-class. Cross-account metadata reads
(network profile, location, identifiers) rate by what the
data enables. Record `severity_basis` with the program
clause, mitigations checked, and a negative control: the
same request against your own second account failing after
the fix condition, or succeeding only where ownership holds.

Proof stops at your own two accounts. Demonstrate with
devices and data you own, redact any third-party identifier
that surfaces, and never enumerate the fleet to size impact.
One cross-account pair, cleanly shown, beats a census.
Dupe check stays separate, as always.
