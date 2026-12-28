#!/bin/bash
# Usage: recon.sh <domain> [outdir]  -- in-scope targets only
# Env: SCOPE_FILE   scope file (exact/wildcard/CIDR, !exclusion wins);
#                   outside scope is refused before anything runs.
#      SCOPE_REQUIRED=1  refuse to run when SCOPE_FILE is empty.
#      SESSION_FILE Playwright storageState JSON; cookies are passed
#                   to crawl/scan stages and never printed.
#      RATE_LIMIT   max requests/second for tools that support it
#                   (default 20).
#      INTERACTSH_DOMAIN  blind callback domain from interactsh-client;
#                   when set, dalfox gets it as blind XSS callback.
#      DNS_HEALTH   set to 0 to skip the DNS egress health check
#                   (machine/dns_health.py). On degraded/down the
#                   check warns loudly and exports
#                   VULNEXGG_DOH_FALLBACK=1 so Python machine tools
#                   resolve via DoH; external tools still use the
#                   system resolver, so a dead one still hurts them.
# Best-effort pipeline: a stage that finds nothing, or a tool that
# fails, must never kill the stages after it.
set -u

DOMAIN_RAW=${1:-}
if [ -z "$DOMAIN_RAW" ]; then
  echo "usage: recon.sh <domain> [outdir]" >&2
  exit 2
fi

# Accept a bare domain or a pasted URL, normalize to the host.
DOMAIN=$(printf '%s' "$DOMAIN_RAW" | tr '[:upper:]' '[:lower:]' \
  | sed -E 's#^https?://##; s#/.*$##; s#:[0-9]+$##; s#\.$##')
if ! printf '%s' "$DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
  echo "invalid domain: $DOMAIN_RAW" >&2
  exit 2
fi

# Scope guard: refuse before creating output or touching the network.
# scopeguard.py is fail-closed: 0 in scope, 3 out/invalid, 2 config error.
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
if [ -n "${SCOPE_FILE:-}" ]; then
  if [ ! -f "$SCOPE_FILE" ]; then
    echo "scope file not found: $SCOPE_FILE" >&2
    exit 2
  fi
  if [ ! -f "$SCRIPT_DIR/scopeguard.py" ]; then
    echo "scopeguard.py missing next to recon.sh, refusing" >&2
    exit 2
  fi
  # Check DOMAIN_RAW, not the normalized DOMAIN, so URL tricks
  # (userinfo, redirect params) are seen before sed strips them.
  python3 "$SCRIPT_DIR/scopeguard.py" check "$DOMAIN_RAW" --scope "$SCOPE_FILE"
  rc=$?
  if [ "$rc" -eq 3 ]; then
    echo "refused: $DOMAIN is outside scope file $SCOPE_FILE" >&2
    exit 3
  fi
  if [ "$rc" -ne 0 ]; then
    echo "scope check failed (rc=$rc), refusing" >&2
    exit 2
  fi
  echo "scope check ok: $DOMAIN"
elif [ -n "${SCOPE_REQUIRED:-}" ]; then
  echo "SCOPE_REQUIRED set but SCOPE_FILE empty, refusing" >&2
  exit 2
fi

RATE_LIMIT=${RATE_LIMIT:-20}
case "$RATE_LIMIT" in ''|*[!0-9]*) RATE_LIMIT=20 ;; esac
[ "$RATE_LIMIT" -lt 1 ] && RATE_LIMIT=1
DALFOX_DELAY=$((1000 / RATE_LIMIT))

OUT=${2:-$HOME/workspace/hunt-machine/runs/$DOMAIN-$(date +%Y%m%d-%H%M)}
BIN=${HUNT_BIN:-$HOME/workspace/hunt-machine/bin}
RES=${HUNT_RESOLVERS:-$HOME/workspace/hunt-machine/resolvers.txt}
WORDLIST=${HUNT_WORDLIST:-$HOME/workspace/hunt-machine/wordlists/dirs.txt}
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
export PATH="$BIN:$PATH"

# DNS egress health: broken DNS makes recon return empty, which
# looks like a clean target. Check first, warn loud, never abort
# (best-effort pipeline), but flag DoH fallback for machine tools.
if [ "${DNS_HEALTH:-1}" != "0" ]; then
  if command -v python3 >/dev/null 2>&1 && [ -f "$SCRIPT_DIR/dns_health.py" ]; then
    python3 "$SCRIPT_DIR/dns_health.py" check
    dns_rc=$?
    if [ "$dns_rc" -eq 2 ]; then
      echo "!!! DNS EGRESS DOWN: results below are NOT trustworthy !!!" >&2
      export VULNEXGG_DOH_FALLBACK=1
    elif [ "$dns_rc" -eq 1 ]; then
      echo "!!! DNS DEGRADED: DoH fallback on for machine tools !!!" >&2
      export VULNEXGG_DOH_FALLBACK=1
    elif [ "$dns_rc" -ne 0 ]; then
      echo "dns health check errored (rc=$dns_rc), continuing" >&2
    fi
  else
    echo "dns health check skipped (python3 or dns_health.py missing)" >&2
  fi
fi

# Auth cookies from Playwright storageState. Value stays in a shell
# variable, is only handed to tools, and is never echoed.
COOKIE=""
if [ -n "${SESSION_FILE:-}" ]; then
  if [ -f "$SESSION_FILE" ]; then
    COOKIE=$(SESSION_FILE="$SESSION_FILE" DOMAIN="$DOMAIN" python3 - <<'PY' 2>/dev/null
import json, os
try:
    data = json.load(open(os.environ["SESSION_FILE"]))
    dom = os.environ["DOMAIN"]
    pairs = []
    for c in data.get("cookies", []):
        cd = (c.get("domain") or "").lstrip(".").lower()
        if cd and (dom == cd or dom.endswith("." + cd)):
            pairs.append(f"{c.get('name','')}={c.get('value','')}")
    print("; ".join(pairs))
except Exception:
    pass
PY
)
    if [ -n "$COOKIE" ]; then
      echo "auth session loaded (cookies for $DOMAIN, values not printed)"
    else
      echo "auth session file given but no cookies matched $DOMAIN"
    fi
  else
    echo "session file not found, continuing unauthenticated"
  fi
fi

mkdir -p "$OUT" || exit 1
cd "$OUT" || exit 1
touch subs-passive.txt subs-permuted.txt subs-all.txt subs-live.txt \
      alive.txt alive-urls.txt urls-katana.txt urls-gau.txt urls.txt \
      js.txt interesting.txt nuclei.txt xss-targets.txt xss.txt \
      js-endpoints.txt js-secrets.txt ffuf.txt params.txt \
      sqli-targets.txt sqli.txt blind.txt

have() { [ -x "$BIN/$1" ]; }
run_capped() { # seconds, then command
  local secs=$1; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  else
    "$@"
  fi
}

echo "[1/11] subfinder passive"
if have subfinder; then
  "$BIN/subfinder" -d "$DOMAIN" -silent -o subs-passive.txt || echo "subfinder failed, continuing"
else
  echo "subfinder not installed, skipping"
fi
touch subs-passive.txt

echo "[2/11] permutation (dnsgen)"
if [ -s subs-passive.txt ] && have dnsgen; then
  "$BIN/dnsgen" - < subs-passive.txt 2>/dev/null | head -200000 > subs-permuted.txt || true
else
  echo "no passive subs or no dnsgen, skipping"
fi
touch subs-permuted.txt
cat subs-passive.txt subs-permuted.txt | sort -u > subs-all.txt

echo "[3/11] shuffledns resolve + wildcard filter"
if [ -s subs-all.txt ] && have shuffledns && [ -s "$RES" ]; then
  if have massdns; then
    "$BIN/shuffledns" -d "$DOMAIN" -mode resolve -list subs-all.txt -r "$RES" \
      -m "$BIN/massdns" -silent -o subs-live.txt || echo "shuffledns failed, continuing"
  else
    "$BIN/shuffledns" -d "$DOMAIN" -mode resolve -list subs-all.txt -r "$RES" \
      -silent -o subs-live.txt || echo "shuffledns failed, continuing"
  fi
else
  echo "nothing to resolve, or shuffledns/resolvers missing, skipping"
fi
touch subs-live.txt

echo "[4/11] httpx alive"
if [ -s subs-live.txt ] && have httpx; then
  "$BIN/httpx" -list subs-live.txt -silent -status-code -title \
    -tech-detect -rl "$RATE_LIMIT" -o alive.txt || echo "httpx failed, continuing"
else
  echo "no live subs or no httpx, skipping"
fi
touch alive.txt
awk '{print $1}' alive.txt | grep -E '^https?://' > alive-urls.txt || true
touch alive-urls.txt

echo "[5/11] katana crawl + gau history"
if [ -s alive-urls.txt ] && have katana; then
  if [ -n "$COOKIE" ]; then
    run_capped 600 "$BIN/katana" -list alive-urls.txt -depth 3 -js-crawl \
      -H "Cookie: $COOKIE" -silent -o urls-katana.txt || echo "katana failed, continuing"
  else
    run_capped 600 "$BIN/katana" -list alive-urls.txt -depth 3 -js-crawl \
      -silent -o urls-katana.txt || echo "katana failed, continuing"
  fi
else
  echo "no alive urls or no katana, skipping crawl"
fi
touch urls-katana.txt
if have gau; then
  printf '%s\n' "$DOMAIN" | run_capped 180 "$BIN/gau" --subs 2>/dev/null > urls-gau.txt || true
else
  echo "gau not installed, skipping history"
fi
touch urls-gau.txt
cat urls-katana.txt urls-gau.txt | sort -u > urls.txt
grep -E '\.js(\?|$)' urls.txt > js.txt || true
grep -iE 'api|admin|internal|debug|graphql|upload|export|backup|\.log' urls.txt > interesting.txt || true
touch js.txt interesting.txt

echo "[6/11] JS mining (endpoints + secrets)"
JSMINE=""
[ -f "$SCRIPT_DIR/jsmine.py" ] && JSMINE="$SCRIPT_DIR/jsmine.py"
[ -z "$JSMINE" ] && [ -f "$HOME/workspace/hunt-machine/jsmine.py" ] && JSMINE="$HOME/workspace/hunt-machine/jsmine.py"
if [ -s js.txt ] && [ -n "$JSMINE" ]; then
  run_capped 300 python3 "$JSMINE" js.txt . || echo "jsmine failed, continuing"
else
  echo "no JS files or no jsmine.py, skipping"
fi
touch js-endpoints.txt js-secrets.txt
# Mined endpoints join the URL pool for later stages.
if [ -s js-endpoints.txt ]; then
  cat urls.txt js-endpoints.txt | sort -u > urls-all.txt && mv urls-all.txt urls.txt
fi

echo "[7/11] ffuf directory discovery (top alive hosts)"
if [ -s alive-urls.txt ] && have ffuf && [ -s "$WORDLIST" ]; then
  head -5 alive-urls.txt | while IFS= read -r host; do
    echo "ffuf $host"
    if [ -n "$COOKIE" ]; then
      run_capped 300 "$BIN/ffuf" -u "$host/FUZZ" -w "$WORDLIST" -rate "$RATE_LIMIT" \
        -t 20 -mc 200,201,204,301,302,307,401,403 -H "Cookie: $COOKIE" -s \
        >> ffuf.txt 2>/dev/null || true
    else
      run_capped 300 "$BIN/ffuf" -u "$host/FUZZ" -w "$WORDLIST" -rate "$RATE_LIMIT" \
        -t 20 -mc 200,201,204,301,302,307,401,403 -s \
        >> ffuf.txt 2>/dev/null || true
    fi
  done
else
  echo "no alive urls, ffuf, or wordlist, skipping"
fi
touch ffuf.txt

echo "[8/11] arjun parameter discovery"
grep -v '?' urls.txt | head -20 > arjun-targets.txt || true
touch arjun-targets.txt params.txt
if [ -s arjun-targets.txt ] && have arjun; then
  run_capped 600 "$BIN/arjun" -i arjun-targets.txt -oT params.txt \
    --rate-limit "$RATE_LIMIT" -q >/dev/null 2>&1 || echo "arjun failed, continuing"
else
  echo "no parameterless urls or no arjun, skipping"
fi
touch params.txt

echo "[9/11] nuclei exposures (log/config/secret templates)"
if [ ! -s alive-urls.txt ]; then
  echo "no alive urls, nuclei skipped"
elif ! have nuclei; then
  echo "nuclei not installed, skipping"
elif [ ! -d "$HOME/nuclei-templates" ]; then
  echo "nuclei templates missing, run: $BIN/nuclei -update-templates"
else
  if [ -n "$COOKIE" ]; then
    run_capped 900 "$BIN/nuclei" -list alive-urls.txt -tags exposure,config,token,logs \
      -rl "$RATE_LIMIT" -H "Cookie: $COOKIE" -silent -o nuclei.txt || echo "nuclei failed, continuing"
  else
    run_capped 900 "$BIN/nuclei" -list alive-urls.txt -tags exposure,config,token,logs \
      -rl "$RATE_LIMIT" -silent -o nuclei.txt || echo "nuclei failed, continuing"
  fi
fi
touch nuclei.txt

echo "[10/11] dalfox XSS scan (parameterized urls only)"
grep '?' urls.txt | head -500 > xss-targets.txt || true
touch xss-targets.txt
if [ ! -s xss-targets.txt ]; then
  echo "no parameterized urls, dalfox skipped"
elif ! have dalfox; then
  echo "dalfox not installed, skipping"
else
  DALFOX_ARGS=(pipe --silence-force --no-color -w 20 --delay "$DALFOX_DELAY" -o xss.txt)
  [ -n "$COOKIE" ] && DALFOX_ARGS+=(-C "$COOKIE")
  [ -n "${INTERACTSH_DOMAIN:-}" ] && DALFOX_ARGS+=(-b "https://$INTERACTSH_DOMAIN")
  run_capped 600 "$BIN/dalfox" "${DALFOX_ARGS[@]}" < xss-targets.txt || echo "dalfox failed or timed out, continuing"
fi
touch xss.txt
if have interactsh-client; then
  {
    echo "Blind callback: run interactsh-client in a separate terminal,"
    echo "then re-run with INTERACTSH_DOMAIN=<your-domain> for blind XSS."
    echo "For blind SSRF, use https://<your-domain>/ as the callback URL"
    echo "in manual SSRF probes and watch the interactsh-client output."
    [ -n "${INTERACTSH_DOMAIN:-}" ] && echo "This run used blind domain: $INTERACTSH_DOMAIN"
  } > blind.txt
fi
touch blind.txt

echo "[11/11] sqlmap SQLi scan (parameterized urls, capped)"
grep '?' urls.txt | head -10 > sqli-targets.txt || true
touch sqli-targets.txt
if [ ! -s sqli-targets.txt ]; then
  echo "no parameterized urls, sqlmap skipped"
elif ! have sqlmap; then
  echo "sqlmap not installed, skipping"
else
  mkdir -p sqlmap-out
  if [ -n "$COOKIE" ]; then
    run_capped 900 "$BIN/sqlmap" -m sqli-targets.txt --batch --level 1 --risk 1 \
      --threads 2 --delay 0.2 --cookie "$COOKIE" --output-dir sqlmap-out \
      > sqli.txt 2>&1 || echo "sqlmap failed or timed out, continuing"
  else
    run_capped 900 "$BIN/sqlmap" -m sqli-targets.txt --batch --level 1 --risk 1 \
      --threads 2 --delay 0.2 --output-dir sqlmap-out \
      > sqli.txt 2>&1 || echo "sqlmap failed or timed out, continuing"
  fi
fi
touch sqli.txt

echo "DONE $OUT"
wc -l subs-live.txt alive.txt urls.txt js.txt js-endpoints.txt js-secrets.txt \
      ffuf.txt params.txt interesting.txt nuclei.txt xss.txt sqli.txt
