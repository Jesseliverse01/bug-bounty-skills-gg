---
name: electron-desktop-audit
description: Audit Electron desktop apps for bounty-grade flaws. Fuses and ASAR integrity, nodeIntegration and contextIsolation, preload bridge surface, custom protocol handlers, deep links, auto-update trust, and renderer to main IPC abuse. Use when the target ships a desktop client.
---

# Electron desktop audit

A desktop client is a browser with a filesystem attached. The bugs
that pay cross that line.

## Surface first

Record the Electron version, the fuse state, and whether the ASAR
archive is integrity checked. Old Electron means known renderer
escapes may already apply. A disabled ASAR integrity fuse means
local file tampering becomes code execution for the next launch.

## Renderer to main

List every preload bridge method and every IPC channel the main
process handles. For each one ask what the renderer controls: file
paths, URLs, shell arguments, update channels. Path traversal in an
IPC handler that writes files is usually the shortest route to
arbitrary write. A bridge that exposes a generic invoke or a raw
Node module is a finding on its own when remote content can load.

Check the window settings: nodeIntegration on, contextIsolation
off, webSecurity off, or allowRunningInsecureContent each widen a
plain XSS into local code execution. Prove the chain in a lab copy
of the app, with your own profile.

## Entry points

Custom protocol handlers and deep links take attacker input from a
web page click. Trace the URL into the handler and look for path
joins, command arguments, and openExternal calls with unvalidated
schemes. Auto-update is the other trust root: check signature
verification, downgrade protection, and whether the update feed URL
can be pointed elsewhere by config or environment.

## Proof

Use your own install and profile. Show the renderer payload, the IPC
call it reaches, and the local effect, then the negative control with the bridge method removed or the fuse enabled.
