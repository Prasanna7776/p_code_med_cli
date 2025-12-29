#!/usr/bin/env python

import json
import sys
from pathlib import Path
import matplotlib.pyplot as plt

def load_evidence(evidence_dir: Path):
    if not evidence_dir.exists():
        print(f"[!] Evidence directory does not exist: {evidence_dir}")
        return []
    records = []
    for p in sorted(evidence_dir.glob("run-*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            data["_file"] = str(p)
            records.append(data)
        except Exception as e:
            print(f"[!] Failed to read {p}: {e}")
    return records

def summarize_to_console(records):
    print(f"Found {len(records)} evidence file(s).\n")
    for r in records:
        run_id = r.get("run_id")
        ts = r.get("timestamp_utc")
        bundle = r.get("bundle", {})
        tamper = r.get("tamper_lab", {})
        cases = tamper.get("cases", [])
        successes = sum(1 for c in cases if c.get("status") == "success")
        failures = sum(1 for c in cases if c.get("status") == "failure")
        print(f"Run {run_id} @ {ts}")
        print(f"  Bundle: {bundle.get('sha256')} ({bundle.get('bytes')} bytes)")
        print(f"  Tamper lab: {successes} success, {failures} failure")
        opa = r.get("opa_eval", {})
        print(f"  OPA query: {opa.get('query')}")
        print(f"  OPA allow_input result: {opa.get('results', {}).get('allow_input')}")
        print(f"  OPA deny_input  result: {opa.get('results', {}).get('deny_input')}")
        print()

def plot_per_run_tamper(records, fig_dir: Path):
    if not records:
        print("[!] No data to plot per-run tamper lab.")
        return
    run_labels = []
    success_counts = []
    failure_counts = []
    for r in records:
        run_id = r.get("run_id")
        tamper = r.get("tamper_lab", {})
        cases = tamper.get("cases", [])
        successes = sum(1 for c in cases if c.get("status") == "success")
        failures = sum(1 for c in cases if c.get("status") == "failure")
        run_labels.append(str(run_id))
        success_counts.append(successes)
        failure_counts.append(failures)
    x = range(len(run_labels))
    fig, ax = plt.subplots()
    ax.bar(x, success_counts, label="success")
    ax.bar(x, failure_counts, bottom=success_counts, label="failure")
    ax.set_xticks(list(x))
    ax.set_xticklabels(run_labels, rotation=45, ha="right")
    ax.set_xlabel("Run ID")
    ax.set_ylabel("Number of cases")
    ax.set_title("Tamper lab verification results per run")
    ax.legend()
    fig.tight_layout()
    out_path = fig_dir / "per_run_tamper.png"
    fig.savefig(out_path)
    plt.close(fig)
    print("Saved:", out_path)

def plot_global_tamper(records, fig_dir: Path):
    total_success = 0
    total_failure = 0
    for r in records:
        tamper = r.get("tamper_lab", {})
        cases = tamper.get("cases", [])
        total_success += sum(1 for c in cases if c.get("status") == "success")
        total_failure += sum(1 for c in cases if c.get("status") == "failure")
    if total_success == 0 and total_failure == 0:
        print("[!] No tamper-lab data at all.")
        return
    labels = ["success", "failure"]
    counts = [total_success, total_failure]
    fig, ax = plt.subplots()
    ax.bar(labels, counts)
    ax.set_ylabel("Number of cases")
    ax.set_title("Global tamper lab verification results (all runs)")
    fig.tight_layout()
    out_path = fig_dir / "global_tamper.png"
    fig.savefig(out_path)
    plt.close(fig)
    print("Saved:", out_path)

def plot_opa_decisions(records, fig_dir: Path):
    allow_true = 0
    allow_false = 0
    deny_true = 0
    deny_false = 0
    for r in records:
        opa = r.get("opa_eval", {})
        res = opa.get("results", {})
        allow = str(res.get("allow_input", "")).strip().lower()
        deny = str(res.get("deny_input", "")).strip().lower()
        if allow == "true":
            allow_true += 1
        elif allow == "false":
            allow_false += 1
        if deny == "true":
            deny_true += 1
        elif deny == "false":
            deny_false += 1
    fig, ax = plt.subplots()
    labels = [
        "allow_input=true",
        "allow_input=false",
        "deny_input=true",
        "deny_input=false",
    ]
    counts = [allow_true, allow_false, deny_true, deny_false]
    ax.bar(labels, counts)
    ax.set_ylabel("Count across runs")
    ax.set_title("OPA decision outcomes across runs")
    plt.xticks(rotation=30, ha="right")
    fig.tight_layout()
    out_path = fig_dir / "opa_decisions.png"
    fig.savefig(out_path)
    plt.close(fig)
    print("Saved:", out_path)

def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    evidence_dir = Path(argv[0]) if len(argv) >= 1 else Path("evidence")
    fig_dir = Path(argv[1]) if len(argv) >= 2 else Path("fig")
    fig_dir.mkdir(exist_ok=True, parents=True)
    records = load_evidence(evidence_dir)
    if not records:
        print("[!] No evidence records found.")
        return
    summarize_to_console(records)
    plot_per_run_tamper(records, fig_dir)
    plot_global_tamper(records, fig_dir)
    plot_opa_decisions(records, fig_dir)

if __name__ == "__main__":
    main()