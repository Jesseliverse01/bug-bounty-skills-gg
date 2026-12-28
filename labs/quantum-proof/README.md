# Quantum proof lab

Executes the proof stage end to end. A vulnerable spec
(either-leg hybrid, no exact length, no nonce, chain, context,
or amount binding, registration without proof of possession)
must come back proven with differential over-acceptance against
the reference verifier. The safe reference spec must stay
potential. Without a local forge the lab reports NOT RUN and
both stay potential.

Run: `python3 labs/quantum-proof/run_lab.py`
