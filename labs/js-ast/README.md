# JS AST lab

Local proof for `machine/jsast.py`, which recovers endpoints that
plain string mining misses in obfuscated bundles.

```bash
python3 labs/js-ast/run.py
python3 machine/jsast.py labs/js-ast/obfuscated.js
```

`obfuscated.js` is a small obfuscator-style fixture: a string array, a
decoder function with an index offset, a decoder alias, endpoints
glued with `+`, and a template literal built from a bound constant
plus decoder calls. None of the five expected endpoints appears in
full in the file, and the run checks that first. `bundle.js.map` sits
next to it, named by the `sourceMappingURL` comment, with an endpoint
that only exists in `sourcesContent`. The run checks the recovered
endpoints, the decoder offset, the axios POST call site, and the
VLQ-decoded mapping segment count.

When node and the acorn package are available the tool adds a real
AST walk. When they are not, the built-in parser runs alone and the
report names the engine that ran. Nothing is fetched and nothing in
the bundle is executed.
