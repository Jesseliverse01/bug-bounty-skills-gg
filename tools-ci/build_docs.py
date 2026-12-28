#!/usr/bin/env python3
"""Build the static docs site into docs/ (GitHub Pages ready).

No framework, no dependencies. One page per skill group (lane),
an index with search over every skill name and description, and a
search-index.json for agents. Skill bodies stay in the repo; docs
link back to the SKILL.md on GitHub instead of copying 587 files.

  build_docs.py            # write docs/
  build_docs.py --check    # build to temp, verify links, no writes
"""
import html
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GITHUB = "https://github.com/Jesseliverse01/vulnexgg/blob/main"

LANES = {
    "curated": "Curated core: preset, orchestrator, gates, lanes "
               "built for this repo.",
    "claude-bughunter": "Web2 hunting classes, auth, RCE, SSRF, "
                        "IDOR, and the rest of the classic surface.",
    "trailofbits": "Trail of Bits security research and audit "
                   "workflows.",
    "auditors": "Big-auditor synthesis: formal, ZK, Move, L2, "
                "account abstraction, restaking.",
    "anthropic-picks": "Anthropic cybersecurity picks: identity, "
                       "cloud, agent, and supply-chain lanes.",
    "agentic-bug-hunter": "Agentic hunting toolkit skills.",
    "unboundcompute": "Credential reachability, non-human identity, "
                      "and tenant-boundary auditing.",
    "zazy-picks": "Mobile, Active Directory, wireless, and "
                  "privilege-escalation picks.",
    "pashov": "Pashov Audit Group skills.",
    "cyfrin": "Cyfrin solskill.",
    "quillshield": "QuillShield audit skills.",
    "web3": "Web3 fork harness and protocol hunting.",
    "artex": "ARTEX-derived recon and API security ideas, "
             "rewritten.",
    "bitsec": "Bitsec corpus access for dupe checks.",
    "osmedeus-expert": "Osmedeus recon workflow.",
    "securitytesting": "SecurityTesting checklist.",
    "tools-skills": "Tool usage skills for the hunt machine.",
}

CSS = ("body{font-family:system-ui,sans-serif;max-width:56rem;"
       "margin:2rem auto;padding:0 1rem;line-height:1.55}"
       "a{color:#0b5cad}li{margin:.35rem 0}"
       "input{width:100%;padding:.6rem;font-size:1rem}"
       ".desc{color:#555}")


def parse_skill(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    name, desc = path.parent.name, ""
    match = re.match(r"---\n(.*?)\n---", text, re.S)
    if match:
        for line in match.group(1).splitlines():
            if line.startswith("name:"):
                name = line[5:].strip().strip("\"'")
            elif line.startswith("description:"):
                desc = line[12:].strip().strip("\"'")
    return {"name": name, "description": desc,
            "group": path.relative_to(ROOT / "skills").parts[0],
            "path": str(path.relative_to(ROOT))}


def collect():
    return [parse_skill(p) for p in
            sorted((ROOT / "skills").glob("**/SKILL.md"))]


def page(title, body):
    return ("<!DOCTYPE html>\n<html lang=\"en\"><head>"
            "<meta charset=\"utf-8\">"
            f"<title>{html.escape(title)} - vulnexgg</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>\n")


def build(out):
    skills = collect()
    out.mkdir(parents=True, exist_ok=True)
    groups = {}
    for skill in skills:
        groups.setdefault(skill["group"], []).append(skill)
    lane_links = []
    for group in sorted(groups):
        items = "".join(
            f"<li><a href=\"{GITHUB}/{s['path']}\">"
            f"{html.escape(s['name'])}</a> "
            f"<span class=\"desc\">{html.escape(s['description'])}"
            "</span></li>"
            for s in sorted(groups[group], key=lambda x: x["name"]))
        body = (f"<h1>{html.escape(group)}</h1>"
                f"<p>{html.escape(LANES.get(group, ''))}</p>"
                f"<p>{len(groups[group])} skills. "
                "<a href=\"index.html\">All lanes</a></p>"
                f"<ul>{items}</ul>")
        (out / f"{group}.html").write_text(
            page(group, body), encoding="utf-8")
        lane_links.append(
            f"<li><a href=\"{group}.html\">{html.escape(group)}</a>"
            f" ({len(groups[group])}) "
            f"<span class=\"desc\">"
            f"{html.escape(LANES.get(group, ''))}</span></li>")
    index_body = (
        "<h1>vulnexgg</h1>"
        "<p>An agent that hunts like an auditor. "
        f"{len(skills)} skills, one hunt machine, gates before "
        "reports.</p>"
        "<input id=\"q\" type=\"search\" "
        "placeholder=\"Search skills by name or description\">"
        "<ul id=\"results\"></ul>"
        "<h2>Lanes</h2><ul>" + "".join(lane_links) + "</ul>"
        "<script>const q=document.getElementById('q'),"
        "r=document.getElementById('results');let idx=[];"
        "fetch('search-index.json').then(x=>x.json())"
        ".then(d=>idx=d);"
        "q.addEventListener('input',()=>{const v=q.value"
        ".toLowerCase();r.innerHTML=v?idx.filter(s=>"
        "(s.name+' '+s.description+' '+s.group).toLowerCase()"
        ".includes(v)).slice(0,50).map(s=>'<li><a href=\"'"
        "+s.url+'\">'+s.name+'</a> <span class=desc>'"
        "+s.description+'</span></li>').join(''):''});</script>")
    (out / "index.html").write_text(page("Docs", index_body),
                                    encoding="utf-8")
    index = [{**s, "url": f"{GITHUB}/{s['path']}"} for s in skills]
    (out / "search-index.json").write_text(
        json.dumps(index, indent=1) + "\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    return skills, groups


def check(out):
    skills, groups = build(out)
    problems = []
    for group in groups:
        if not (out / f"{group}.html").is_file():
            problems.append(f"missing lane page {group}")
    index = json.loads((out / "search-index.json").read_text())
    if len(index) != len(skills):
        problems.append("search index count mismatch")
    for entry in index:
        if not (ROOT / entry["path"]).is_file():
            problems.append(f"dead skill path {entry['path']}")
    home = (out / "index.html").read_text(encoding="utf-8")
    for group in groups:
        if f'href="{group}.html"' not in home:
            problems.append(f"index does not link {group}")
    return skills, problems


if __name__ == "__main__":
    if "--check" in sys.argv:
        with tempfile.TemporaryDirectory() as tmp:
            skills, problems = check(Path(tmp))
        print(f"docs check: {len(skills)} skills, "
              f"{len(problems)} problem(s)")
        for problem in problems:
            print(" ", problem)
        sys.exit(1 if problems else 0)
    skills, groups = build(ROOT / "docs")
    print(f"docs built: {len(skills)} skills, "
          f"{len(groups)} lanes -> docs/")
