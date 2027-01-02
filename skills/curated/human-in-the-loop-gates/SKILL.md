---
name: human-in-the-loop-gates
description: Approval-gate pattern for autonomous agents - approval classes for irreversible actions, no self-approval, pause takeover and redirect mid-run, approval receipts. Use wherever a worker can pay, delete, send, install, deploy, or submit.
---

# Human In The Loop Gates

Autonomy earns its keep on reversible work. The moment an
action cannot be taken back, a person decides. This pattern
keeps that line mechanical instead of vibes: actions carry
an approval class, the class blocks until an owner approval
record exists, and the record lands in the receipts where an
auditor can find it later.

## Approval classes

- Name the classes up front: pay, delete, send, install,
  and their cousins deploy, submit, transfer, publish. An
  action in a class does not run on worker initiative, at
  any autonomy level. Earned autonomy widens reversible
  scope; it never dissolves the classes.
- Unknown class names refuse. A typo in the class field is
  a blocked action, not a free pass.
- The approval record names who approved, for which action,
  and rides into the receipt. "The owner said go earlier"
  without a record is NOT RUN.

## No self-approval

- The agent that requested an action cannot approve it. An
  approval whose approver equals the requesting agent is
  rejected outright, even if the record is otherwise well
  formed. This is the whole point of the gate.
- Sub-agents do not approve each other into a class action.
  Approval comes from the owner, or from a human the owner
  named in the hunt brief.
- Payment is the sharpest case: the worker prepares, prices,
  and presents; the owner confirms. The worker never
  executes payment alone.

## Pause, takeover, redirect

- The owner can pause a running task; paused sessions refuse
  actions and only the owner resumes them. A worker that
  resumes itself after an owner pause has no gate at all.
- Takeover hands the controls to the human mid-run without
  killing the recorded run. Redirect changes the goal; the
  receipts show where the goal changed and who changed it.
- A blocked step stops the batch. The owner decides whether
  to approve, redirect, or abandon; the worker does not
  route around its own gate with a different tool.

## Where this already lives

`machine/device_control.py` enforces the classes on device
actions. The hybrid worker enforces the same shape at the
pipeline level: owner checkpoint before draft at L2, submit
stays the owner's decision at every level, CAPTCHA, phone,
KYC, and payment stop for the owner. One pattern, every
surface.
