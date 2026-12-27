# Origin and WAF lab

Local proof for `machine/origin_waf.py`: WAF fingerprinting from
headers, status, and body, plus origin candidates ranked from
response leaks and pointers the operator supplies.

```bash
python3 labs/origin-waf/run.py
```

Two loopback servers. The front door wears Cloudflare headers and
leaks its backend in `X-Origin-Host` and an HTML comment. Its
`/akamai` path answers 403 with Akamai headers and a reference
number. The origin server answers directly with an `X-Origin-True`
marker and no CDN headers. `dns-history.json` and `cert-sans.txt`
are the operator-supplied pointers. The run checks the Cloudflare
and Akamai verdicts with their evidence, that `origin.lab.internal`
ranks first with header, DNS-history, and cert-SAN sources agreeing,
and that the scope-gated verification fetch to the origin shows the
marker with no WAF fingerprint. A bare nginx response stays
"unknown" rather than a guessed vendor.

The tool itself resolves nothing and scans nothing. DNS history and
SANs come from your records. The only requests are the target URL
and verification URLs you name, each behind the same scope gate:
loopback by default, anything else needs a scope file.
