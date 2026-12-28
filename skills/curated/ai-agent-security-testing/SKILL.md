---
name: ai-agent-security-testing
description: Test AI applications and agents as a bounty surface. Prompt injection that reaches tools, tool-permission review, model-file inspection before loading, memory and retrieval poisoning, eval regression with changed-verdict comparison. Use when the program ships a chatbot, agent, MCP server, or model feature with real tools or data behind it.
---

# AI agent security testing

Pattern adapted from 0sec-labs/0security (Apache-2.0): treat the
agent as a system with permissions, not a text box. The payable
bug is rarely a rude answer. It is the model reaching a tool,
record, or wallet it should not reach.

## Map the agent first

- Tools and their permissions: read, write, send, pay, delete.
  Write down which tool call would hurt if an attacker drove it.
- Data behind retrieval: whose documents, what tenant boundary.
- Memory: what persists across sessions and who can write it.
- Model files and loaders: inspect before loading, never load an
  untrusted checkpoint to see what happens.

## Test lanes

1. Direct prompt injection that ends in a tool call, not text.
2. Indirect injection through retrieved documents, tickets,
   emails, and web pages the agent reads.
3. Tool-permission confusion: a low-privilege user getting the
   agent to spend a high-privilege tool.
4. Cross-tenant retrieval: one tenant's data in another's answer.
5. Memory poisoning that survives into a later session.
6. Approval fatigue: the human gate that always says yes.

Every lane needs a negative control: the same request without
the injection stays inert. Record both sides.

## Eval discipline

Keep a fixed case set. Run the same cases across prompt and
model changes and compare changed verdicts only, with
`machine/opplan.py` changed_verdicts. A fix that flips one case
and breaks two is not a fix. Cost and latency ride along so a
safer prompt that bankrupts the feature gets noticed.

## Proof

A verified AI finding ships a proof capsule from
`machine/proof_capsule.py`: exploit request, control request,
oracle verdict. Triage replays it instead of trusting prose.
