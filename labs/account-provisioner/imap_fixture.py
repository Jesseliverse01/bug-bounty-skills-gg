#!/usr/bin/env python3
"""Minimal local IMAP4rev1 server fixture for the provisioner tests.

Just enough protocol for imaplib: CAPABILITY, LOGIN, SELECT, SEARCH TO,
FETCH RFC822, LOGOUT. It binds 127.0.0.1 on an ephemeral port and holds
messages in memory. This is a test fixture, never a real mailbox, and it
must not be pointed at one.
"""
import re
import socketserver
import threading


class ImapFixture:
    def __init__(self, username="hunter@example.com", password="lab-imap-password"):
        self.username = username
        self.password = password
        self.messages = []  # list of (recipient, raw_bytes)
        self.lock = threading.Lock()
        self.logins = 0

    def add_message(self, recipient, subject, body):
        raw = (
            f"From: noreply@lab.example\r\nTo: {recipient}\r\n"
            f"Subject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n"
            f"\r\n{body}\r\n"
        ).encode("utf-8")
        with self.lock:
            self.messages.append((recipient.lower(), raw))

    def serve(self):
        fixture = self

        class Handler(socketserver.StreamRequestHandler):
            def send_line(self, line):
                self.wfile.write(line.encode("utf-8") + b"\r\n")

            def handle(self):
                self.send_line("* OK lab IMAP fixture ready")
                authed = False
                while True:
                    raw = self.rfile.readline()
                    if not raw:
                        return
                    line = raw.decode("utf-8", "replace").strip()
                    match = re.match(r"(\S+)\s+(\S+)(?:\s+(.*))?$", line)
                    if not match:
                        continue
                    tag, command, rest = match.group(1), match.group(2).upper(), match.group(3) or ""
                    if command == "CAPABILITY":
                        self.send_line("* CAPABILITY IMAP4rev1")
                        self.send_line(f"{tag} OK capability done")
                    elif command == "LOGIN":
                        parts = re.findall(r'"([^"]*)"|(\S+)', rest)
                        values = [a or b for a, b in parts]
                        if values[:2] == [fixture.username, fixture.password]:
                            authed = True
                            fixture.logins += 1
                            self.send_line(f"{tag} OK login done")
                        else:
                            self.send_line(f"{tag} NO bad credentials")
                    elif command in ("SELECT", "EXAMINE"):
                        if not authed:
                            self.send_line(f"{tag} NO login first")
                            continue
                        with fixture.lock:
                            count = len(fixture.messages)
                        self.send_line(f"* {count} EXISTS")
                        self.send_line("* 0 RECENT")
                        self.send_line("* OK [UIDVALIDITY 1] lab")
                        mode = "READ-ONLY" if command == "EXAMINE" else "READ-WRITE"
                        self.send_line(f"{tag} OK [{mode}] select done")
                    elif command == "SEARCH":
                        wanted = re.search(r'TO\s+"([^"]+)"', rest, re.I)
                        with fixture.lock:
                            ids = [
                                str(index + 1)
                                for index, (recipient, _) in enumerate(fixture.messages)
                                if not wanted or recipient == wanted.group(1).lower()
                            ]
                        self.send_line("* SEARCH" + (" " + " ".join(ids) if ids else ""))
                        self.send_line(f"{tag} OK search done")
                    elif command == "FETCH":
                        fetch = re.match(r"(\d+)\s+\(([^)]*)\)", rest)
                        if not fetch:
                            self.send_line(f"{tag} BAD fetch syntax")
                            continue
                        index = int(fetch.group(1)) - 1
                        with fixture.lock:
                            raw_message = fixture.messages[index][1]
                        self.wfile.write(
                            f"* {index + 1} FETCH (RFC822 {{{len(raw_message)}}}\r\n".encode("utf-8")
                            + raw_message + b")\r\n")
                        self.send_line(f"{tag} OK fetch done")
                    elif command == "LOGOUT":
                        self.send_line("* BYE lab fixture closing")
                        self.send_line(f"{tag} OK logout done")
                        return
                    elif command in ("NOOP", "CLOSE", "CHECK"):
                        self.send_line(f"{tag} OK done")
                    elif command == "LIST":
                        self.send_line('* LIST (\\HasNoChildren) "/" INBOX')
                        self.send_line(f"{tag} OK list done")
                    else:
                        self.send_line(f"{tag} BAD unsupported command")

        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        return server
