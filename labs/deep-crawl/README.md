# Deep crawl lab

Local proof for `machine/deep_crawl.py`: authenticated SPA crawl with
storage snapshot, websocket capture, and GraphQL probes.

```bash
python3 labs/deep-crawl/run.py
```

One loopback server plays the whole app. The shell page links hash
routes and a cookie-gated private page, the JS bundle names history
routes, API endpoints, a GraphQL path, a plain websocket, and a
graphql-transport-ws endpoint. The run crawls with a cookie header
plus a Playwright-style storageState file whose `auth_token` the tool
sends as a bearer token. It checks the private page came back 200,
the routes and endpoints were harvested, storage keys are reported
with length and hash prefix while the values stay out of the report,
websocket welcome and event frames were captured, and the GraphQL
`{__typename}` query, schema-lite probe, and subscription all
returned data. The scope gate refusal is checked too.

When Playwright is installed the tool also drives the start page and
reads storage and websocket URLs live. When it is not, the HTTP crawl
and the built-in websocket client do the work, and the report names
the engine that ran. Credentials come from environment variables or
the storage file, never from the command line.
