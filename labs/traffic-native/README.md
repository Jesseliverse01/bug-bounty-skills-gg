# Traffic-native lab

Local fixture for `machine/traffic_native.py`: multi-account
exchanges build the live session graph (credentials stored as
fingerprints only), the auth matrix names missing cells and a
potential low-role candidate, a rules-as-data canary confirms
only when the attack fires, the baseline stays silent, and the
responses differ, and an Ed25519 node pairs by pinned
fingerprint, executes an allowlisted signed task, and signs
the result back.

```bash
python3 labs/traffic-native/run_lab.py
```

Transport to a real remote node is not built; envelopes are
verified locally and non-allowlisted tools are refused with a
NOT RUN reason.
