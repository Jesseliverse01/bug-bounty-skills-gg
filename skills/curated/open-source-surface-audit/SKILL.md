---
name: open-source-surface-audit
description: Hunt in the public repositories of large organizations - dependency and supply-chain surface, spec-vs-code reuse, exposed automation, release integrity. Use when open source is in scope or a target ships public code.
---

# Open Source Surface Audit

Public code is the one surface you can read completely before
touching anything live. Large organizations ship parsers,
protocol implementations, SDKs, and automation in the open,
and the bug in the repo is often the bug in the product. Read
first, run locally, report with a pinned revision.

## Pick the repo by blast radius

- Code that parses stranger bytes, verifies signatures,
  handles keys, or runs in other people's pipelines outranks
  examples, docs tooling, and archived experiments.
- Check what actually ships: release artifacts, vendored
  copies, generated code, and the version the product pins.
  A bug fixed on main but shipped in the pinned release is
  still a bug where it counts.
- Recent churn is surface: new features, refactored parsers,
  fresh protocol versions, and hurried migrations.

## Dupe discipline

- Ingest issues and pull requests into the dupe corpus with
  `machine/github_dupe_corpus.py` before hunting. A known
  issue is ineligible in most programs and wasted work in
  all of them. Empty corpus means incomplete, never clean.
- Read the security advisories and the fix commits. A fix for
  one variant usually leaves siblings; the diff tells you
  where the family lives.

## Dependency and supply chain

- Transitive dependencies with native code, install scripts,
  and build-time code execution. Lockfile versus manifest
  drift, unpinned actions and images in CI, release workflows
  that accept untrusted input.
- Typosquat and dependency-confusion shapes in internal
  package names that leak through public configs.
- Artifact integrity: signatures, provenance, reproducible
  builds, and whether the published package matches the repo
  at the tagged revision.

## Automation exposure

- CI workflows triggered by forks, comments, or labels that
  check out untrusted code with secrets in scope.
- Bots and apps with write access, webhook handlers without
  signature verification, and preview deployments that share
  production credentials.
- Test fixtures and example configs carrying live-shaped
  credentials. Report the shape, never paste the value.

## Reuse the differential lanes

- Spec against code where a spec exists, implementation
  against implementation where two exist, test vectors
  against both. `machine/crypto_proof.py` grades the crypto
  shapes; the fuzz lane grades parser and compiler campaigns
  under budget.
- Local reproduction on a pinned revision, attack and
  control, two rounds. The report names the commit, the
  input, and the observed divergence, so a maintainer can
  rerun it in minutes.

## Hard lines

Public code is not permission to attack the production
service behind it. Scope supplied per hunt decides what is
live-testable; everything else stays local. Submit is the
owner's decision.
