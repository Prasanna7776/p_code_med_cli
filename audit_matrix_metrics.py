#!/usr/bin/env python3

import argparse
import json
from pathlib import Path
from collections import Counter

import pandas as pd


def _norm_bool_str(v):
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return None


def extract_fields(rec: dict, file_path: Path) -> dict:
    run_id = rec.get("run_id") or rec.get("timestamp_utc") or rec.get("timestamp") or file_path.stem
    ts = rec.get("timestamp_utc") or rec.get("timestamp")

    bundle = rec.get("bundle", {}) or {}
    bundle_sha = bundle.get("sha256")
    bundle_bytes = bundle.get("bytes")

    signing = rec.get("signing", {}) or {}
    keys = rec.get("keys", {}) or {}

    signature_path = signing.get("signature_path") or rec.get("signature_path")
    public_key_path = signing.get("public_key_path") or keys.get("public_key_path")
    private_key_path = signing.get("private_key_path") or keys.get("private_key_path")

    verification = rec.get("verification", {}) or {}
    verify_status = verification.get("status")  
    verify_ok = (str(verify_status).strip().lower() == "ok") if verify_status is not None else None

    # tamper lab
    tamper = rec.get("tamper_lab", {}) or {}
    cases = tamper.get("cases", []) or []
    success_ct = sum(1 for c in cases if c.get("status") == "success")
    failure_ct = sum(1 for c in cases if c.get("status") == "failure")
    tamper_present = len(cases) > 0
    tamper_expected = (success_ct == 1 and failure_ct == 2) if tamper_present else None

    # OPA eval results
    opa = rec.get("opa_eval", {}) or {}
    results = opa.get("results", {}) or {}
    allow_val = results.get("allow_input") or results.get("allow")
    deny_val = results.get("deny_input") or results.get("deny")

    allow_bool = _norm_bool_str(allow_val)
    deny_bool = _norm_bool_str(deny_val)

    opa_present = (allow_bool is not None) or (deny_bool is not None)
    opa_sanity_pass = (allow_bool is True and deny_bool is False) if (allow_bool is not None and deny_bool is not None) else None

    return {
        "run": run_id,
        "timestamp": ts,
        "bundle_sha256": bundle_sha,
        "bundle_bytes": bundle_bytes,
        "signature_path": signature_path,
        "public_key_path": public_key_path,
        "private_key_path": private_key_path,
        "verify_status": verify_status,
        "verify_ok": verify_ok,
        "tamper_present": tamper_present,
        "tamper_successes": success_ct,
        "tamper_failures": failure_ct,
        "tamper_expected": tamper_expected,
        "opa_present": opa_present,
        "opa_allow": allow_bool,
        "opa_deny": deny_bool,
        "opa_sanity_pass": opa_sanity_pass,
        "has_timestamp": ts is not None,
        "has_bundle_digest": bundle_sha is not None,
        "has_signature_path": signature_path is not None,
        "has_public_key_path": public_key_path is not None,
        "has_verify_result": verify_ok is not None,
        "has_tamper_lab": tamper_present,
        "has_opa_results": opa_present,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence-dir", default="evidence", help="Directory with run-*.json")
    ap.add_argument("--out", default="matrix_out", help="Output directory")
    args = ap.parse_args()

    evidence_dir = Path(args.evidence_dir)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    files = sorted(evidence_dir.glob("run-*.json"))
    if not files:
        raise SystemExit(f"[FATAL] No evidence files found in: {evidence_dir}")

    rows = []
    for fp in files:
        try:
            rec = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"[!] Skipping unreadable evidence file {fp}: {e}")
            continue
        rows.append(extract_fields(rec, fp))

    df = pd.DataFrame(rows)

    control_cols = [
        "has_timestamp",
        "has_bundle_digest",
        "has_signature_path",
        "has_public_key_path",
        "has_verify_result",
        "has_tamper_lab",
        "has_opa_results",
    ]
    matrix = df[["run"] + control_cols].copy()
    matrix["evidence_completeness_score"] = matrix[control_cols].mean(axis=1)

    matrix_path = out_dir / "audit_evidence_matrix.csv"
    matrix.to_csv(matrix_path, index=False)

    # Roll-up metrics
    summary = {
        "runs_total": int(len(df)),
        "unique_bundle_digests": int(df["bundle_sha256"].nunique(dropna=True)),
        "bundle_digest_counts": Counter([d for d in df["bundle_sha256"].dropna().tolist()]),
        "verify_ok_rate": float(df["verify_ok"].dropna().mean()) if df["verify_ok"].notna().any() else None,
        "tamper_expected_rate": float(df["tamper_expected"].dropna().mean()) if df["tamper_expected"].notna().any() else None,
        "opa_sanity_pass_rate": float(df["opa_sanity_pass"].dropna().mean()) if df["opa_sanity_pass"].notna().any() else None,
        "avg_evidence_completeness": float(matrix["evidence_completeness_score"].mean()),
    }

    summary_path = out_dir / "audit_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")

    print("[+] Wrote matrix:", matrix_path)
    print("[+] Wrote summary:", summary_path)
    print("[+] Avg evidence completeness:", f"{summary['avg_evidence_completeness']:.2f}")
    if summary["verify_ok_rate"] is not None:
        print("[+] Verify OK rate:", f"{summary['verify_ok_rate']:.2f}")
    if summary["tamper_expected_rate"] is not None:
        print("[+] Tamper expected rate:", f"{summary['tamper_expected_rate']:.2f}")
    if summary["opa_sanity_pass_rate"] is not None:
        print("[+] OPA pass rate:", f"{summary['opa_sanity_pass_rate']:.2f}")


if __name__ == "__main__":
    main()
