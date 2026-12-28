---
name: discourse-hunting
description: Hunt Discourse forums (Rails, Ember, Postgres, Redis, Sidekiq) as a permission system first and a web app second. Covers trust levels, groups, and private categories, the Guardian checks behind topics, posts, PMs, search, and notifications, DiscourseConnect and OAuth login, API and user API keys, plugins and theme components, uploads, onebox, and cooked markdown. Use when scope includes a Discourse instance, its SSO, or a plugin running on it.
---

# Discourse hunting

Discourse looks like a forum and behaves like a permission
engine with a forum attached. Almost every payable bug here is
a place where one surface forgot what another surface enforces:
a private category that search still indexes, a PM that a
notification email quotes to the wrong person, a plugin route
that never asks the Guardian. Hunt the disagreement between
surfaces, not the happy path.

Set up three accounts before anything else and keep them
separate: a fresh TL0, an established member, and if the
program allows it an account inside one private group. Most
Discourse findings need two of those plus an anonymous session
to prove. One account proves almost nothing here.

## Fingerprint and version

- `/site.json` and `/about.json` answer without login on most
  installs and name the site settings that matter: login
  methods, invite-only, must-approve-users, anonymous mode.
- The generator meta tag, asset bundle hashes, and the service
  worker file pin the build train. Discourse ships stable,
  beta, and tests-passed; a version number without the train
  is half a fingerprint.
- `/srv/status` and the `X-Discourse-Route` style headers on
  error pages confirm Rails routing is really Discourse and
  not a lookalike.
- Plugin presence leaks through asset names, site settings in
  `/site.json`, routes in the Ember bundle, and extra fields
  on user and topic serializers. Inventory plugins before
  rating anything; a plugin bug on a site without the plugin
  is not a finding.
- Version disclosure alone is noise on nearly every program.
  It earns its keep as triage context for a real bug, nothing
  more.

## The permission model, where the money is

Four things decide who sees what: trust level (TL0 to TL4),
group membership, category permissions (see, reply, create per
group), and topic state (private message, whisper, unlisted,
deleted, archived). Every read path is supposed to funnel
through the same Guardian checks. Test each read path against
content it should never return:

- Topic and post JSON by id, including deleted and unlisted
  topics, and post revisions and raw markdown endpoints.
- Search, including advanced filters, tag pages, and the
  search index behind autocomplete. Search leaking a private
  topic title is the classic Discourse disclosure.
- User activity pages, likes given and received, badges,
  and the user card. Activity feeds have historically shown
  actions on content the viewer cannot open.
- Notifications, email digests, and PM email quotes. The
  email path renders outside the web Guardian and has its
  own ideas about who may read what.
- RSS, sitemap, `latest.json`, category topic lists, and
  suggested topics at the bottom of a public topic.
- Chat channels, if chat is enabled. Channel membership and
  category permissions are separate systems that plugins and
  settings keep gluing together.

Write the matrix down: content type down one side, viewer
(anonymous, TL0, member, group member, moderator) across the
top, allowed or denied per cell. A cell that disagrees with
its neighbours is your candidate. Prove it with your own
private category or PM between your own accounts, never by
reading a real user's private content.

## Auth, SSO, and account lifecycle

- DiscourseConnect (the built-in SSO) trusts a signed payload
  from the parent site. Check nonce handling, signature
  verification on every parameter set, return URL validation,
  and whether `require_activation` and email verification can
  be skipped by replaying an old payload.
- OAuth and social login plugins: account linking by email
  when the provider does not verify email, linking an
  external identity to an existing admin or moderator account,
  and login CSRF on the callback.
- Invite links, email tokens, password reset, and activation
  tokens: entropy, expiry, single use, and whether a token
  for one purpose works for another.
- Staged users created by email-in or imports, anonymous
  mode accounts, and suspended or silenced users keeping API
  or session access after the sanction lands.
- Session behaviour on password change, email change, and
  admin impersonation. Impersonation is an admin feature;
  a moderator or TL4 reaching it is privilege escalation.
- API keys: admin keys act as any user via the `Api-Username`
  header by design, so a leaked admin key is total. User API
  keys carry scopes; test a read-scoped key against write
  endpoints and a key issued for one client against another.

## Plugins, themes, and settings

Plugins are Ruby code running inside the app with full access,
and theme components are JavaScript running in every visitor's
browser. Both are first-class attack surface:

- Plugin routes that skip `ensure_logged_in`, trust level, or
  Guardian checks the core equivalent enforces. Diff the
  plugin controller against the core one it mirrors.
- Plugin serializers adding fields (emails, IPs, custom user
  fields, group membership) to responses core keeps lean.
- Theme components and custom HTML in site settings: stored
  XSS by design for admins, so the bug is a non-admin path
  that writes theme or setting values, or a theme that
  renders user input without escaping.
- Data Explorer, if enabled, is admin SQL by design. The
  finding is a non-admin reaching it, a saved query shared
  wider than intended, or a parameter that escapes its bind.
- Backup and restore, importers, and the admin file uploads
  behind them: archive extraction paths, restore accepting a
  crafted dump, and who besides admin can trigger either.
- Webhooks and API-triggered jobs: SSRF through webhook URLs,
  onebox, avatar-from-URL, and upload-from-URL, including
  redirect chains into internal addresses and DNS rebinding
  past the initial check.

## Content rendering

Cooked markdown is sanitized, so raw XSS in a post body is
rare and usually a plugin or a onebox provider instead:

- Onebox embeds for arbitrary URLs, iframes, and video:
  sandbox attributes, clickjacking of the embed, and SSRF
  during the server-side fetch.
- Uploads: file type checks against the allowlist, SVG
  handling, image optimization shelling out to external
  tools, and private uploads in PMs or private categories
  served from predictable URLs without a permission check.
- Mentions, quotes, and linkbacks pulling private content
  into public topics through expansion.
- Custom emoji, avatars, and profile fields rendered in
  places that escape differently, admin pages included.
  Stored XSS that fires for a moderator or admin outranks
  the same bug firing for a normal member.

## IDOR and privilege, concretely

Walk every id-bearing route with the wrong account: topics,
posts, PMs, drafts, bookmarks, notifications, badges, group
membership requests, review queue items, flags, chat messages
and threads, calendar events from plugins, and user custom
fields. Then walk the write side: editing or deleting another
user's post, moving a topic into a private category you cannot
see, granting yourself a badge or group membership, raising
your trust level through a race on the promotion job, and
approving your own flagged post in the review queue.

Rate limits and spam controls are usually noise. They matter
when bypassing one unlocks the real bug, for example posting
without the TL0 link limits to land a phishing link, and even
then the report is the chain, not the limit.

## Payable versus noise

Payable shape: private content readable across a permission
boundary, account takeover through SSO, OAuth linking, or
token flaws, stored XSS reaching staff, SSRF reaching
internal services, plugin routes skipping authorization, and
privilege escalation to moderator or admin.

Noise shape: version or plugin disclosure alone, missing
security headers, self-XSS in your own profile preview,
username enumeration where the forum shows members publicly
anyway, and rate-limit complaints with no chain behind them.

Every report carries the Discourse train and version, the
plugin list that matters, the permission matrix cell that
broke, and a negative control: the same request from an
account that should be denied, showing the boundary holding
on the neighbouring surface. Severity in the program's own
language, dupe check separate. Known-CVE matches against an
outdated install are usually the operator's patching problem
and close as duplicates; a fresh boundary break in current
code is the finding worth filing.
