---
name: katana
description: ProjectDiscovery katana web crawler for bug bounty — crawl live hosts to harvest URLs, JS files, forms, and API endpoints, with headless and JS parsing modes. Use after httpx alive-check, before JS mining and endpoint hunting. Tool installs with the hunt machine.
---

# Katana

Crawler that turns live hosts into attack surface: URLs, parameters,
JS bundles, forms, and API routes.

## Pipeline position
subfinder/permutation -> shuffledns -> httpx (alive) -> **katana** ->
johnwick/jsmax (JS mining) -> hunt skills -> nuclei/ffuf on found routes.

## Commands
```bash
katana -list alive.txt -depth 3 -js-crawl -known-files all -output urls.txt
katana -u https://target.com -headless -depth 2 -output urls.txt
katana -list alive.txt -fields url -silent | grep -E '\.js(\?|$)' > js.txt
grep -E 'api|admin|internal|debug|graphql|upload|export' urls.txt
```

## Guardrails
In-scope hosts only, depth capped, rate limited. A crawled URL is
surface, not a finding. Feed JS to johnwick, endpoints to IDOR/auth/
business-logic hunting with attacker+victim sessions.
