---
name: nas-appliance-hunting
description: Hunt network-attached storage, home server, and router-class appliances as one generic lane. Covers the management web UI and vendor API, pre-auth daemons running as root, header and environment injection into CGI-style handlers, session key strength, the package ecosystem, remote-access relays, file services, discovery protocols, and the firmware update mechanism. Use when a program scope includes an appliance OS, its web management plane, or its companion services, with no product-specific assumptions.
---

# NAS and appliance hunting

An appliance is a Linux box wearing a friendly web UI. The bugs
that pay live in the seams: a pre-auth daemon running as root, a
management API that trusts its own session cookie too much, a
package that inherits more privilege than it needs, a relay that
turns a LAN-only box into an internet target. Hunt the seams,
not the marketing surface.

Pin the exact OS build first. Appliance fixes ship as build and
update numbers, and a bare version string often looks patched
when the update that carries the fix is missing. Record model
class, OS train, build, update level, and which packages are
installed before rating anything.

## Map the surface before touching it

1. Management plane: web UI ports, the vendor API behind it,
   mobile and desktop companion endpoints, and any alternate
   management port that skips the main UI's checks.
2. Pre-auth daemons: discovery responders, setup and
   first-boot services, media indexing, thumbnail and preview
   generators, search agents. Note which user each runs as.
   Root plus unauthenticated input is the highest-value cell
   in the matrix.
3. File services: SMB, NFS, FTP, rsync, WebDAV, and the
   sharing-link feature that mints public URLs for private
   files.
4. Remote access: vendor relay or tunnel service, dynamic DNS,
   UPnP port mapping the box requests from the router, and
   direct port exposure. A relay bug converts every
   LAN-assumption in the codebase into an internet bug.
5. Package ecosystem: first-party apps, third-party packages,
   container support, and the install and update path for
   each. Packages run with broad file access by design.
6. Update mechanism: firmware download, signature checking,
   downgrade policy, and the pre-check step before install.

## Firmware and filesystem, when you hold an image

Get the image the legitimate way: vendor download for the
model class in scope, or the update file the device itself
fetches. Unpack in a disposable VM, never mount an untrusted
filesystem on the host kernel. Extraction failing once means
try the next unpacker, not that the image is encrypted.

Once the filesystem is open:

- Inventory setuid binaries, root daemons, and world-writable
  paths that a low-privilege service can reach.
- Grep for hardcoded credentials, default accounts, private
  keys shipped in the image, and debug endpoints left enabled.
- Diff the web root against the API route list. Routes the UI
  never calls are where forgotten pre-auth handlers hide.
- Check bundled component versions against known CVEs, then
  verify reachability by hand. An automated hit on a library
  the box never loads is not a finding.
- Read the update verifier. Signature checked before or after
  extraction, downgrade allowed, version compared as string
  or number, failure leaves a half-installed state.

Pair with `greybox-source-review` when source is in hand and
`whitebox-coverage-run` when the audit must prove every
routing unit was covered or skipped with a reason.

## Management API and session

The vendor API is usually one dispatcher with hundreds of
methods behind a session cookie. Test it as an API, not as a
website:

- Enumerate methods from the UI bundle and the firmware web
  root. Mark each pre-auth, user, or admin, then test the
  boundary both ways: user token on admin methods, no token
  on user methods, expired token everywhere.
- Session key strength: how the signing key is generated,
  where it is stored, whether it survives reboot, and whether
  a fresh install ships a predictable or empty key. A forgeable
  session token is a passwordless login.
- Token binding: does the session survive password change,
  MFA enrollment, IP change, and user disable. Does logout
  revoke server-side or only clear the cookie.
- MFA: enrollment, bypass through alternate login paths
  (file services, API tokens, app passwords), and recovery
  flows that skip the second factor.
- CSRF on state-changing methods, especially package install,
  user creation, and sharing-link creation. Appliance UIs are
  classic CSRF targets because admins browse from the same
  network.
- Rate limiting and account lockout on the login method, and
  whether the file services enforce the same policy or offer
  a quieter brute-force path.

## Header, environment, and CGI-style injection

Appliance web stacks often bridge HTTP into CGI or SCGI
handlers that pass request data through environment variables.
That bridge is a proven bug class:

- Headers and form fields that land in the environment
  unfiltered. A field that can set or overwrite a variable the
  handler or its children trust, such as loader paths, plugin
  directories, or config locations, is a path to code
  execution as the handler's user.
- Framing breaks: values containing separators, newlines, or
  null bytes that split one field into two variables.
- Plugin and helper invocation: the management plane spawns
  helpers with arguments built from request data. Check
  argument injection, path traversal in plugin names, and
  environment inheritance into scheduled jobs.
- Command execution sinks behind diagnostic features: ping,
  traceroute, log download, certificate import, backup
  restore. Each takes user input near a shell or an archive
  extractor. Archive extraction means zip-slip and symlink
  following into system paths.

Prove impact with a harmless marker: a file in a scratch
directory, a delayed response, a DNS callback to your own
logger. Never write into system paths, cron, or other users'
shares to make the point.

## Discovery and LAN protocols

Discovery responders parse unauthenticated LAN traffic, often
as root, often in C. Treat them as parsers under audit:

- What the response leaks before authentication: model, OS
  build, serial, MAC, installed packages. That is fingerprint
  material, and sometimes the vendor rates it by-design.
  Check the program rules before reporting info disclosure.
- Parser robustness: length fields, nested structures,
  oversized packets, state confusion between setup mode and
  normal mode. A setup or first-boot flow that stays reachable
  after setup completes is an account-takeover candidate.
- Logic bugs beat memory bugs here. Fuzzing a solid parser
  for millions of executions can find nothing while the
  state machine hands an unauthenticated caller an admin
  action.

## File services and sharing

- SMB and NFS export rules: guest access, anonymous shares,
  NFS exports that trust any host, and permission mapping
  that turns a low-privilege user into file owner.
- Sharing links: token entropy, expiry enforcement, password
  check on the download path and not only the landing page,
  and whether revoking a share kills existing links.
- Sync clients and backup targets: a compromised low user
  should not reach another user's backup set, snapshots, or
  version history. Snapshot and recycle-bin features often
  bypass the permissions of the live share.
- Rsync and FTP alternate paths: authentication that differs
  from the main login, module-level access rules, and
  path traversal out of the module root.

## Packages and privilege boundary

- Package install: signature verification, source allowlist,
  and whether a normal user can trigger install or update of
  a package that runs as root.
- Package sandboxing: which packages run as root, which as a
  dedicated user, and whether package data directories are
  writable by other packages or users.
- Container support: who can create containers, privileged
  mode, host path mounts, and socket exposure. Container
  creation by a non-admin is usually host root by another
  name.
- Scheduled tasks, user scripts, and automation features:
  who can create them, as whom they run, and whether input
  from a lower-privilege source reaches them.

## Remote-access relay

- How the device proves identity to the relay, and whether
  that credential is per-device or shared across a model line.
- Whether the relay forwards to the management plane only, or
  to any LAN service the caller names. SSRF through the relay
  into the home network is the finding to look for.
- Account binding: claiming a device to a vendor account,
  unbinding, and what a previous owner retains after resale
  or factory reset.
- TLS on the relay path: certificate validation on the
  device side, and whether a LAN attacker can redirect the
  tunnel.

## Rating and proof

Rate by reach and privilege. Pre-auth remote code execution
as root on an internet-reachable management plane is critical
territory on most programs. The same bug behind LAN-only
discovery, with the relay disabled, is a different severity.
State the exposure you proved, not the exposure you imagine.

Every report carries:

- Exact OS train, build, and update level, plus package
  versions for package bugs.
- The privilege the vulnerable component runs as, proved, not
  assumed.
- A negative control: the same request against a patched
  build, a disabled service, or with the relay off, showing
  the boundary that stops it.
- `severity_basis` naming the program clause you rated
  against, mitigations you checked, and the dupe check kept
  separate. Known-CVE matches on bundled components are
  usually duplicates or out of scope; a new bug in vendor
  code is the payable shape.

Test only devices and accounts you own or the program puts in
scope. Appliances hold family photos and business files;
proof stops at a marker, never at reading someone else's data.
