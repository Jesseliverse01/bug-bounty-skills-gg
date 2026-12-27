---
name: subdomain-permutation-recon
description: Subdomain permutation recon for bug bounty: generate mutated subdomain candidates from known hosts with altdns, dnsgen, or gotator, validate them with shuffledns/massdns wildcard filtering, and probe survivors with httpx. Use after passive enumeration to find hidden staging/dev/internal assets other hunters miss. Docs-only; tools not installed.
---

# Subdomain Permutation Recon

Saved 2026-12-27 at Jesse's request from a hunter tip: enumeration finds
surface, permutations find gold. Docs-only summary; none of these tools are
installed. Install only when Jesse says so, and run only against in-scope
bug-bounty targets.

## Idea

Passive enumeration (subfinder, crt.sh, Wayback) finds recorded subdomains.
Permutation guesses unrecorded ones from naming patterns in the known list:
from `api.`, `dev.`, `payment.` guess `api-dev.`, `dev-api.`, `api2.`,
`staging.api.`, `payment-staging.`. Some guesses exist, usually staging,
dev, or internal hosts weaker than production and less duplicated.

## Tools and roles

Generators (guess names, do not resolve):
- **dnsgen** (AlephNullSK/dnsgen, MIT): modern default. Word insertion,
  affixing, number manipulation (`api2` -> `api1`/`api3`), cloud and region
  patterns (`api-aws`, `us-east.api`), microservice patterns
  (`auth-service`), internal tooling (`jenkins.internal`). Extracts words
  from existing domains; custom wordlists supported; `-f` fast mode.
- **gotator** (Josue87/gotator, GPL-3.0, Go): most controllable.
  `-depth 1-3` mutation depth, `-numbers N` shift embedded numbers,
  `-mindup` cut duplicates and near-impossible guesses, `-adv` split labels
  on `-` and reuse parts, `-md` also permute parent domains, `-prefixes`
  built-in prefix list. Checks root domain/ccSLD to stay in scope.
  Warning: depth 3 can generate >10 GB; always cap output.
- **altdns** (infosec-au/altdns, Apache-2.0): the classic. Known subs +
  word list -> massive altered list; optional built-in resolver with `-r`.
  Works best with 200+ known subdomains. Older and slower than the above;
  keep as reference or second opinion.

Resolver (proves which guesses live):
- **shuffledns** (projectdiscovery/shuffledns, GPL-3.0): massdns wrapper.
  Resolve mode returns only unique valid subdomains and filters wildcard
  DNS so results are not garbage. Needs massdns binary, a resolvers file,
  and `-d` domain input for wildcard filtering. See the separate
  `shuffledns` skill for details.

One generator is enough. Running all three explodes output with duplicates.

## Pipeline

```bash
subfinder -d target.com -all -o subs.txt
dnsgen subs.txt -w words-target.txt -o permutations.txt
# or: gotator -sub subs.txt -perm words-target.txt -depth 2 -numbers 3 -mindup -adv | anew permutations.txt
shuffledns -d target.com -list permutations.txt -r resolvers.txt -mode resolve -o alive.txt
httpx -l alive.txt -title -tech-detect -status-code
```

Then katana/nuclei/manual hunting on the live, interesting hosts:
staging, dev, uat, internal, admin, api variants first.

## Target-specific words (the edge)

Generic lists (`dev, staging, test`) are what every hunter runs, so results
duplicate. Build the word list from the target itself:
- Labels already in the known subdomain list, split on `-` and `.`
- Product, feature, and service names from JS bundles and site copy
- Repo and package names from the target's GitHub org
- Historical hostnames and paths from Wayback/gau
- Region codes, environment names, team abbreviations, version tags

Example: a target with "vault" and "bridge" features makes `vault-dev`,
`bridge-staging`, `vault2` far likelier than generic guesses.

## Guardrails

- In-scope targets only; permutation plus mass resolution is active,
  noisy DNS traffic. Mind resolver rate and program rules.
- Dedupe with `anew` or `sort -u`; cap gotator depth/numbers and output size.
- Wildcard domains need shuffledns filtering, otherwise every guess
  "resolves" and the list is worthless.
- A resolving subdomain is not a finding. Value comes from what runs on
  the hidden host; verify scope before testing it.
