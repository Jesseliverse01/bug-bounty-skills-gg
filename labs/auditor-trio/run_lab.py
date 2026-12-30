#!/usr/bin/env python3
"""Lab: graph path, PoC gate, dual converge, reliability, screen."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "machine"))
import auditor_trio as trio  # noqa: E402

SOURCE = """
contract Vault {
    uint256 public totalSupply;
    mapping(address => uint256) public balances;
    address public owner;
    function claim() external { _pay(); }
    function _pay() internal {
        balances[msg.sender] += 1;
        payable(msg.sender).transfer(1 ether);
    }
    function adminMint() external onlyOwner {
        totalSupply += 1;
        balances[msg.sender] += 1;
    }
}
"""

AGENT_CLEAN = "def hunt(source):\n    return scan(source)\n"
AGENT_DIRTY = (
    "answers = {'case-1': 'reentrancy'}\n"
    "if case_id == 'case-1':\n    print(answers[case_id])\n")


def main():
    graph = trio.graph_hypotheses(SOURCE)
    paths = [h["id"] for h in graph["hypotheses"]]
    dual = trio.dual_audit(SOURCE, [
        {"id": "caller:refuted", "lens": "caller",
         "refuted_by": "guard present on adminMint"}])
    blocked = trio.phase_advance({"phase": "poc"}, "verify", {})
    proven = trio.phase_advance({"phase": "poc"}, "verify", {
        "poc": {"command": "forge test --match Claim",
                "exit_code": 0, "output_sha256": "a" * 64},
        "negative_control": {"action": "claim as stranger",
                             "observed": "reverted",
                             "inert": True}})
    reliable = trio.reliability_gate(
        [{"found": ["c1", "h1"]}, {"found": ["c1", "h1"]},
         {"found": ["c1"]}], ["c1", "h1"])
    result = {
        "graph_paths": paths,
        "graph_converged": graph["converged"],
        "dual_surviving": [c["id"] for c in dual["surviving"]],
        "dual_dropped": dual["dropped"],
        "poc_blocked": not blocked["ok"],
        "poc_open": proven["ok"],
        "reliability": reliable["verdict"],
        "screen_clean": trio.anti_hardcode(AGENT_CLEAN)["verdict"],
        "screen_dirty": trio.anti_hardcode(AGENT_DIRTY)["verdict"],
    }
    print(json.dumps(result, indent=2))
    ok = (any("claim" in p and "transfer" in p for p in paths)
          and graph["converged"]
          and result["dual_dropped"]
          and result["poc_blocked"] and result["poc_open"]
          and reliable["verdict"] == "reliable"
          and reliable["passes"] == 2
          and result["screen_clean"] == "clean-scan"
          and result["screen_dirty"] == "flagged")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
