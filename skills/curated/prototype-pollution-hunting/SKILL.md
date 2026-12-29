---
name: prototype-pollution-hunting
description: Hunt prototype pollution in JavaScript merge paths and the gadgets that turn it into impact. Use when request JSON reaches a deep merge, extend, or defaults operation.
---

# Prototype Pollution Hunting

Run `machine/web_critical.py auto <path> --lanes prototype`
first.

## Order of work

1. Find merge sinks fed by request data: deep merge, extend,
   defaults, query-string parsers that build nested objects.
2. Test the three key shapes: `__proto__`,
   `constructor.prototype`, and bracket-notation variants the
   parser may normalise differently from the merger.
3. Pollution alone is potential. Impact needs a gadget: a
   property the application later reads from a plain object
   and trusts, in auth checks, template options, child
   process options, or config defaults.
4. Client-side pollution chains to DOM XSS through gadget
   properties; server-side chains to auth bypass or RCE.
   Name the gadget in the report.

## Proof

Polluted property observed on a fresh object, then the
gadget effect with two own accounts or a lab instance, plus
the same payload stripped by a fixed control. Clean up the
polluted property where the runtime allows it.
