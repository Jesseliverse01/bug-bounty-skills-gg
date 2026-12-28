---
name: shuffledns
description: ProjectDiscovery shuffledns — massdns wrapper for active subdomain bruteforce and resolution with wildcard filtering. Use in bug-bounty recon to find hidden staging/dev/admin/api subdomains and to validate passive subdomain lists before httpx probing. Docs-only summary; tool not installed.
---

# shuffledns (ProjectDiscovery)

Upstream: https://github.com/projectdiscovery/shuffledns (GPL-3.0)
Docs-only summary saved 2026-12-27 at Jesse's request. The tool itself is
NOT installed; install only when Jesse says so.

## What it does

A Go wrapper around massdns that enumerates valid subdomains two ways:
active bruteforce with a wordlist, and resolving a given subdomain list.
Its distinguishing feature is wildcard handling: it tracks how many
subdomains point to one IP and checks for wildcards at each host level, so
wildcard DNS does not flood results with garbage.

It is a recon tool, not a vulnerability scanner. It finds where bugs may
hide; it does not find bugs.

## Bug-bounty value

- Finds hidden subdomains passive sources miss: dev, staging, uat,
  api-dev, admin-old, internal, test2. These are often weaker than
  production and less duplicated.
- Validates subfinder output: resolve mode returns only unique, valid
  subdomains, so dead hosts are dropped before probing.
- Wildcard filtering keeps bruteforce results clean on wildcard domains.

Pipeline position: subfinder (passive) -> shuffledns (bruteforce +
validate) -> httpx (alive?) -> katana / nuclei / manual hunting.

## Usage

Resolve a passive list:

```bash
subfinder -d target.com | shuffledns -d target.com -r resolvers.txt -mode resolve
shuffledns -d target.com -list subdomains.txt -r resolvers.txt -mode resolve
```

Bruteforce with a wordlist:

```bash
shuffledns -d target.com -w wordlist.txt -r resolvers.txt -mode bruteforce
```

Useful flags: `-t` concurrent resolves (default 10000), `-sw` strict
wildcard check on all found subdomains, `-o` output file, `-j` ndjson
output, `-silent` subdomains only, `-tr` trusted resolvers file,
`-retries` (default 5).

## Requirements and caveats

- Requires massdns installed separately (auto-detected in /usr/bin or
  /usr/local/bin; on Windows pass `-m` path), a resolvers file (the
  dnsanity project generates lists), and a wordlist for bruteforce
  (e.g. commonspeak2).
- Install (when authorized): `go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest`
- Active recon: noisy against target DNS. Run only against in-scope
  bug-bounty targets that allow it, and mind the rate (`-t`).
- Wildcard filtering works with `-d` domain input only. Resolve and
  bruteforce cannot run in the same invocation.
