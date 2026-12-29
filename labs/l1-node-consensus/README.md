# L1 node consensus lab

Local fixtures only. A weak observed-configuration spec lights
the UTXO, zk-PoW, XMSS, and P2P lanes as potential critical
surface; a fully observed hardened spec is clean; an empty
bundle stays incomplete with every stage NOT RUN. The
differential fixture ranks new and modified consensus-path
files ahead of inherited upstream code, and the fuzz seed
cases are deterministic data for a node the hunter controls
on regtest. Nothing here opens a socket or touches a network.

Run: `python3 labs/l1-node-consensus/run_lab.py`
