#!/usr/bin/env python
import argparse
import csv
import json
import os
import random
import subprocess
import tarfile
import tempfile
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


def check_tool_exists(name: str):
    from shutil import which
    if which(name) is None:
        raise SystemExit(f"[FATAL] Required tool not found in PATH: {name}")


def extract_bundle(bundle_path: Path) -> tempfile.TemporaryDirectory:
    if not bundle_path.exists():
        raise SystemExit(f"[FATAL] Bundle not found: {bundle_path}")
    tmpdir = tempfile.TemporaryDirectory()
    with tarfile.open(bundle_path, "r:gz") as tar:
        tar.extractall(tmpdir.name)
    return tmpdir


def opa_eval_allow(bundle_dir: Path, inp: dict) -> bool:
    fd, tmp_path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(inp, f)
        cmd = [
            "opa",
            "eval",
            "--format=json",
            "-i",
            tmp_path,
            "-d",
            str(bundle_dir),
            "data.med.allow",
        ]
        proc = subprocess.run(cmd, text=True, capture_output=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"opa eval failed (exit {proc.returncode})\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        data = json.loads(proc.stdout)
        value = data["result"][0]["expressions"][0]["value"]
        return bool(value)
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def generate_samples(num_samples: int, bundle_dir: Path):
    purposes = ["treatment", "research", "billing", "marketing", "emergency"]
    rows = []
    for i in range(num_samples):
        pii = random.choice([True, False])
        purpose = random.choice(purposes)
        consent = random.choice([True, False])
        inp = {"pii": pii, "purpose": purpose, "consent": consent}
        try:
            allow = opa_eval_allow(bundle_dir, inp)
        except Exception as e:
            print(f"[!] opa eval failed for sample {i}: {e}")
            allow = None
        rows.append(
            {
                "sample_id": i,
                "pii": pii,
                "purpose": purpose,
                "consent": consent,
                "allow": allow,
            }
        )
    return rows


def write_csv(rows, out_path: Path):
    out_path.parent.mkdir(exist_ok=True, parents=True)
    if not rows:
        print("[!] No rows to write to CSV.")
        return
    fieldnames = ["sample_id", "pii", "purpose", "consent", "allow"]
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[+] Wrote {len(rows)} rows to {out_path}")


def load_dataframe(csv_path: Path) -> pd.DataFrame:
    if not csv_path.exists():
        raise SystemExit(f"[FATAL] CSV file not found: {csv_path}")
    df = pd.read_csv(csv_path)
    return df


def plot_overall_decisions(df: pd.DataFrame, fig_dir: Path):
    if df.empty:
        print("[!] DataFrame is empty, skipping overall decisions plot.")
        return
    counts = df["allow"].value_counts(dropna=False).sort_index()
    if counts.empty:
        print("[!] No 'allow' values at all, skipping overall decisions plot.")
        return
    labels = ["False", "True", "None"]
    values_order = [False, True, None]
    y = [counts.get(v, 0) for v in values_order]
    fig, ax = plt.subplots()
    ax.bar(labels, y)
    ax.set_ylabel("Number of decisions")
    ax.set_title("Overall policy decisions (allow vs deny)")
    fig.tight_layout()
    out = fig_dir / "decisions_overall.png"
    fig.savefig(out)
    plt.close(fig)
    print("[+] Saved", out)


def map_allow_to_str(df: pd.DataFrame) -> pd.DataFrame:
    def _map(v):
        if v is True or v == "True":
            return "True"
        if v is False or v == "False":
            return "False"
        return "Other"
    df = df.copy()
    df["allow_str"] = df["allow"].map(_map)
    return df


def plot_decisions_by_purpose(df: pd.DataFrame, fig_dir: Path):
    df_valid = df[df["allow"].notna()].copy()
    if df_valid.empty:
        print("[!] No valid decisions, skipping decisions_by_purpose plot.")
        return
    df_valid = map_allow_to_str(df_valid)
    counts = (
        df_valid.groupby(["purpose", "allow_str"])["sample_id"]
        .count()
        .unstack(fill_value=0)
        .sort_index()
    )
    if counts.empty:
        print("[!] No grouped data for purpose/allow, skipping decisions_by_purpose plot.")
        return
    for col in ["True", "False"]:
        if col not in counts.columns:
            counts[col] = 0
    counts = counts[["True", "False"]]
    fig, ax = plt.subplots()
    x = range(len(counts.index))
    allow_counts = counts["True"].tolist()
    deny_counts = counts["False"].tolist()
    ax.bar(x, allow_counts, label="allow=True")
    ax.bar(x, deny_counts, bottom=allow_counts, label="allow=False")
    ax.set_xticks(list(x))
    ax.set_xticklabels(counts.index, rotation=30, ha="right")
    ax.set_ylabel("Number of decisions")
    ax.set_title("Decisions by purpose (stacked allow/deny)")
    ax.legend()
    fig.tight_layout()
    out = fig_dir / "decisions_by_purpose.png"
    fig.savefig(out)
    plt.close(fig)
    print("[+] Saved", out)


def plot_decisions_by_consent(df: pd.DataFrame, fig_dir: Path):
    df_valid = df[df["allow"].notna()].copy()
    if df_valid.empty:
        print("[!] No valid decisions, skipping decisions_by_consent plot.")
        return
    df_valid = map_allow_to_str(df_valid)
    counts = (
        df_valid.groupby(["consent", "allow_str"])["sample_id"]
        .count()
        .unstack(fill_value=0)
        .sort_index()
    )
    if counts.empty:
        print("[!] No grouped data for consent/allow, skipping decisions_by_consent plot.")
        return
    for col in ["True", "False"]:
        if col not in counts.columns:
            counts[col] = 0
    counts = counts[["True", "False"]]
    fig, ax = plt.subplots()
    x = range(len(counts.index))
    allow_counts = counts["True"].tolist()
    deny_counts = counts["False"].tolist()
    ax.bar(x, allow_counts, label="allow=True")
    ax.bar(x, deny_counts, bottom=allow_counts, label="allow=False")
    ax.set_xticks(list(x))
    ax.set_xticklabels([str(v) for v in counts.index])
    ax.set_xlabel("consent")
    ax.set_ylabel("Number of decisions")
    ax.set_title("Decisions by consent flag")
    ax.legend()
    fig.tight_layout()
    out = fig_dir / "decisions_by_consent.png"
    fig.savefig(out)
    plt.close(fig)
    print("[+] Saved", out)


def plot_decisions_by_pii(df: pd.DataFrame, fig_dir: Path):
    df_valid = df[df["allow"].notna()].copy()
    if df_valid.empty:
        print("[!] No valid decisions, skipping decisions_by_pii plot.")
        return
    df_valid = map_allow_to_str(df_valid)
    counts = (
        df_valid.groupby(["pii", "allow_str"])["sample_id"]
        .count()
        .unstack(fill_value=0)
        .sort_index()
    )
    if counts.empty:
        print("[!] No grouped data for pii/allow, skipping decisions_by_pii plot.")
        return
    for col in ["True", "False"]:
        if col not in counts.columns:
            counts[col] = 0
    counts = counts[["True", "False"]]
    fig, ax = plt.subplots()
    x = range(len(counts.index))
    allow_counts = counts["True"].tolist()
    deny_counts = counts["False"].tolist()
    ax.bar(x, allow_counts, label="allow=True")
    ax.bar(x, deny_counts, bottom=allow_counts, label="allow=False")
    ax.set_xticks(list(x))
    ax.set_xticklabels([str(v) for v in counts.index])
    ax.set_xlabel("pii")
    ax.set_ylabel("Number of decisions")
    ax.set_title("Decisions by PII flag")
    ax.legend()
    fig.tight_layout()
    out = fig_dir / "decisions_by_pii.png"
    fig.savefig(out)
    plt.close(fig)
    print("[+] Saved", out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--bundle",
        default="dist/bundle.tar.gz",
        help="Path to OPA bundle tar.gz (default: dist/bundle.tar.gz)",
    )
    parser.add_argument(
        "--num-samples",
        type=int,
        default=500,
        help="Number of random samples to generate (default: 500)",
    )
    parser.add_argument(
        "--csv",
        default="data/policy_decisions.csv",
        help="Output CSV path (default: data/policy_decisions.csv)",
    )
    parser.add_argument(
        "--fig-dir",
        default="fig",
        help="Output directory for figures (default: fig)",
    )
    args = parser.parse_args()

    if os.name == "nt":
        tools_dir = r"C:\Tools"
        current_path = os.environ.get("PATH", "")
        parts = [p.strip().lower() for p in current_path.split(";") if p.strip()]
        if tools_dir.lower() not in parts:
            os.environ["PATH"] = current_path + ";" + tools_dir

    check_tool_exists("opa")

    bundle_path = Path(args.bundle)
    csv_path = Path(args.csv)
    fig_dir = Path(args.fig_dir)
    fig_dir.mkdir(exist_ok=True, parents=True)

    print(f"[+] Using bundle: {bundle_path}")
    print(f"[+] Generating {args.num_samples} samples...")
    tmpdir = extract_bundle(bundle_path)
    bundle_dir = Path(tmpdir.name)
    try:
        rows = generate_samples(args.num_samples, bundle_dir)
    finally:
        tmpdir.cleanup()

    write_csv(rows, csv_path)

    print("[+] Loading data into pandas...")
    df = load_dataframe(csv_path)

    print("[+] Creating figures...")
    plot_overall_decisions(df, fig_dir)
    plot_decisions_by_purpose(df, fig_dir)
    plot_decisions_by_consent(df, fig_dir)
    plot_decisions_by_pii(df, fig_dir)

    print("\nAll done.")
    print(f"- CSV data: {csv_path}")
    print(f"- Figures written to directory: {fig_dir}")


if __name__ == "__main__":
    main()
