#!/usr/bin/env python3
"""Periodic foreign benchmark: DeFiHackLabs recall + Bitsec recall.

Reruns the two foreign-data checks, records a dated result under
eval/foreign-benchmark/, compares against the previous recorded
run, and mints a self-learning Aha Card when a metric drops. The
card is a proposal for human review; nothing auto-applies.

  foreign_benchmark.py run [--offline-web3]
  foreign_benchmark.py self-test

Web3 half shells out to machine/foreign_eval.py web3, which fetches
the pinned DeFiHackLabs cases. Bitsec half calls
dupe_predict.bitsec_lofo_eval over the local corpus cache; fetch it
first with machine/fetch_bitsec_corpus.py. Exit 0 ran, 1 metric
dropped (card minted), 2 could not run.
"""
import datetime
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT / "eval" / "foreign-benchmark"
sys.path.insert(0, str(HERE))


def run_web3():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "web3.json"
        proc = subprocess.run(
            [sys.executable, str(HERE / "foreign_eval.py"), "web3",
             "--cases",
             str(ROOT / "eval" / "foreign-web3" / "cases.json"),
             "--json", str(out)],
            capture_output=True, text=True, timeout=600)
        if proc.returncode != 0 or not out.is_file():
            raise RuntimeError("foreign_eval web3 failed: "
                               + (proc.stderr or proc.stdout)[-500:])
        data = json.loads(out.read_text(encoding="utf-8"))
    summary = data.get("summary", data)
    return {"primary_recall": summary["primary_recall"],
            "label_precision": summary["label_precision"],
            "cases": summary["cases"]}


def run_bitsec():
    import dupe_predict
    result = dupe_predict.bitsec_lofo_eval()
    return {"recall_at_5": result["recall_at_5"],
            "queries": result.get("queries"),
            "pool_size": result.get("pool")}


def previous_result(out_dir=OUT):
    files = sorted(out_dir.glob("20*.json"))
    if not files:
        return None
    return json.loads(files[-1].read_text(encoding="utf-8"))


def compare(current, previous):
    drops = []
    if not previous:
        return drops
    pairs = [("web3.primary_recall", current["web3"]["primary_recall"],
              previous["web3"]["primary_recall"]),
             ("web3.label_precision",
              current["web3"]["label_precision"],
              previous["web3"]["label_precision"]),
             ("bitsec.recall_at_5", current["bitsec"]["recall_at_5"],
              previous["bitsec"]["recall_at_5"])]
    for name, now, before in pairs:
        if now < before - 1e-9:
            drops.append({"metric": name, "before": before,
                          "now": now})
    return drops


def mint_card(drops, date, out_dir=OUT):
    card = {
        "id": f"foreign-benchmark-drop-{date}",
        "kind": "aha-card-proposal",
        "source": "foreign_benchmark.py",
        "status": "proposed",
        "lesson": "Foreign benchmark metric dropped; find which "
                  "cases or neighbours regressed before the next "
                  "backport.",
        "drops": drops,
        "dedupe_key": "foreign-benchmark|" + "|".join(
            d["metric"] for d in drops),
    }
    path = out_dir / f"aha-card-{date}.json"
    path.write_text(json.dumps(card, indent=2) + "\n",
                    encoding="utf-8")
    return path


def render_md(result):
    w, b = result["web3"], result["bitsec"]
    lines = [f"# Foreign benchmark {result['date']}", "",
             f"- DeFiHackLabs primary recall: {w['primary_recall']} "
             f"over {w['cases']} cases",
             f"- DeFiHackLabs label precision: {w['label_precision']}",
             f"- Bitsec leave-one-firm-out recall@5: "
             f"{b['recall_at_5']} over {b['queries']} queries", ""]
    if result["drops"]:
        lines.append("Drops against the previous run:")
        lines += [f"- {d['metric']}: {d['before']} -> {d['now']}"
                  for d in result["drops"]]
        lines.append("")
        lines.append("An Aha Card proposal was minted next to this "
                     "file for human review.")
    else:
        lines.append("No drop against the previous recorded run.")
    return "\n".join(lines) + "\n"


def cmd_run():
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        from zoneinfo import ZoneInfo
        date = datetime.datetime.now(
            ZoneInfo("Asia/Jakarta")).date().isoformat()
    except Exception:
        date = datetime.date.today().isoformat()
    try:
        current = {"date": date, "web3": run_web3(),
                   "bitsec": run_bitsec()}
    except Exception as exc:
        print(f"benchmark could not run: {exc}", file=sys.stderr)
        return 2
    previous = previous_result()
    if previous and previous.get("date") == date:
        previous = None
    current["drops"] = compare(current, previous)
    (OUT / f"{date}.json").write_text(
        json.dumps(current, indent=2) + "\n", encoding="utf-8")
    (OUT / f"{date}.md").write_text(render_md(current),
                                    encoding="utf-8")
    print(render_md(current))
    if current["drops"]:
        path = mint_card(current["drops"], date)
        print(f"Aha Card proposal: {path}")
        return 1
    return 0


def cmd_self_test():
    cur = {"web3": {"primary_recall": 0.9, "label_precision": 0.8},
           "bitsec": {"recall_at_5": 0.5}}
    prev = {"web3": {"primary_recall": 0.9375,
                     "label_precision": 0.8},
            "bitsec": {"recall_at_5": 0.59}}
    drops = compare(cur, prev)
    ok = len(drops) == 2 and compare(cur, None) == []
    print(f"self-test: {'PASS' if ok else 'FAIL'} drops={drops}")
    return 0 if ok else 1


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "run"
    sys.exit(cmd_run() if arg == "run" else cmd_self_test())
