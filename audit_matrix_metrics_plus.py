#!/usr/bin/env python3

import argparse
import hashlib
import json
from pathlib import Path
from collections import Counter

import pandas as pd



def to_bool_or_na(x):
    if x is None:
        return pd.NA
    s = str(x).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return pd.NA


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def safe_path(p: str | None) -> Path | None:
    if not p:
        return None
    try:
        return Path(p)
    except Exception:
        return None


def classify_run(controls: dict) -> str:
    
    # PASS: critical controls present and OK
    # WARN: no critical failure, but missing/weak evidence
    # FAIL: verification failed/missing, digest missing, or OPA fails
    # critical fail conditions
    if controls.get("has_bundle_digest") is False:
        return "FAIL"
    if controls.get("has_verify_result") is False:
        return "FAIL"
    if controls.get("verify_ok") is False:
        return "FAIL"

    # if OPA results exist, sanity should pass
    if controls.get("has_opa_results") and controls.get("opa_sanity_pass") is False:
        return "FAIL"

    # warn conditions
    warn_flags = [
        controls.get("has_timestamp") is False,
        controls.get("has_signature_path") is False,
        controls.get("has_public_key_path") is False,
        controls.get("has_tamper_lab") is False,
        controls.get("tamper_expected") is False if controls.get("tamper_expected") is not None else False,
        controls.get("logs_private_key_path") is True,  # hygiene warning
        controls.get("bundle_file_digest_matches") is False if controls.get("bundle_file_digest_matches") is not None else False,
        controls.get("signature_file_exists") is False if controls.get("signature_file_exists") is not None else False,
    ]
    return "WARN" if any(warn_flags) else "PASS"


def extract_fields(rec: dict, file_path: Path, check_files: bool) -> dict:
    run_id = rec.get("run_id") or file_path.stem.replace("run-", "")
    ts = rec.get("timestamp_utc") or rec.get("timestamp")

    bundle = rec.get("bundle", {}) or {}
    bundle_sha = bundle.get("sha256")
    bundle_bytes = bundle.get("bytes")
    bundle_path_str = bundle.get("path")

    signing = rec.get("signing", {}) or {}
    keys = rec.get("keys", {}) or {}

    signature_path_str = signing.get("signature_path") or rec.get("signature_path")
    public_key_path_str = signing.get("public_key_path") or keys.get("public_key_path")
    private_key_path_str = signing.get("private_key_path") or keys.get("private_key_path")

    verification = rec.get("verification", {}) or {}
    verify_status = verification.get("status")
    verify_ok = (str(verify_status).strip().lower() == "ok") if verify_status is not None else None

    tamper = rec.get("tamper_lab", {}) or {}
    cases = tamper.get("cases", []) or []
    success_ct = sum(1 for c in cases if c.get("status") == "success")
    failure_ct = sum(1 for c in cases if c.get("status") == "failure")
    tamper_present = len(cases) > 0
    tamper_expected = (success_ct == 1 and failure_ct == 2) if tamper_present else None

    opa = rec.get("opa_eval", {}) or {}
    results = opa.get("results", {}) or {}
    allow_val = results.get("allow_input") or results.get("allow")
    deny_val = results.get("deny_input") or results.get("deny")
    allow_bool = to_bool_or_na(allow_val)
    deny_bool = to_bool_or_na(deny_val)
    opa_present = (allow_bool is not pd.NA) or (deny_bool is not pd.NA)
    opa_sanity_pass = (allow_bool is True and deny_bool is False) if (allow_bool is not pd.NA and deny_bool is not pd.NA) else None

    # base control matrix booleans
    controls = {
        "has_timestamp": ts is not None,
        "has_bundle_digest": bundle_sha is not None,
        "has_signature_path": signature_path_str is not None,
        "has_public_key_path": public_key_path_str is not None,
        "has_verify_result": verify_ok is not None,
        "verify_ok": verify_ok,
        "has_tamper_lab": tamper_present,
        "tamper_expected": tamper_expected,
        "has_opa_results": opa_present,
        "opa_sanity_pass": opa_sanity_pass,
        "logs_private_key_path": private_key_path_str is not None,
    }

    #  file checks
    bundle_file_exists = None
    bundle_file_digest_matches = None
    signature_file_exists = None
    signature_file_bytes = None
    bundle_file_bytes = None

    if check_files:
        bp = safe_path(bundle_path_str)
        sp = safe_path(signature_path_str)

        if bp is not None:
            bundle_file_exists = bp.exists()
            if bundle_file_exists:
                bundle_file_bytes = bp.stat().st_size
                if bundle_sha:
                    try:
                        bundle_file_digest_matches = (sha256_file(bp) == bundle_sha)
                    except Exception:
                        bundle_file_digest_matches = False

        if sp is not None:
            signature_file_exists = sp.exists()
            if signature_file_exists:
                try:
                    signature_file_bytes = sp.stat().st_size
                except Exception:
                    signature_file_bytes = None

    controls.update({
        "bundle_file_exists": bundle_file_exists,
        "bundle_file_digest_matches": bundle_file_digest_matches,
        "bundle_file_bytes_now": bundle_file_bytes,
        "signature_file_exists": signature_file_exists,
        "signature_file_bytes": signature_file_bytes,
    })

    status = classify_run(controls)

    # findings
    reasons = []
    def add(cond, msg):
        if cond:
            reasons.append(msg)

    add(controls["has_bundle_digest"] is False, "Missing bundle digest in evidence")
    add(controls["has_verify_result"] is False, "Missing verify result in evidence")
    add(controls.get("verify_ok") is False, "Signature verification failed")
    add(controls["has_timestamp"] is False, "Missing timestamp")
    add(controls["has_signature_path"] is False, "Missing signature_path")
    add(controls["has_public_key_path"] is False, "Missing public_key_path")
    add(controls["has_tamper_lab"] is False, "Missing tamper-lab cases (no tamper evidence)")
    add(controls.get("tamper_expected") is False, "Tamper-lab results not as expected (wanted 1 success / 2 failure)")
    add(controls["has_opa_results"] is False, "Missing OPA results")
    add(controls.get("opa_sanity_pass") is False, "OPA sanity gate failed (expected allow_input=true and deny_input=false)")
    add(controls["logs_private_key_path"] is True, "Hygiene: evidence includes private_key_path (avoid logging this in final pipeline)")
    add(controls.get("bundle_file_exists") is False, "File check: bundle file does not exist at recorded path")
    add(controls.get("bundle_file_digest_matches") is False, "File check: recorded bundle digest does not match local bundle file")
    add(controls.get("signature_file_exists") is False, "File check: signature file does not exist at recorded path")

    coverage_cols = [
        "has_timestamp",
        "has_bundle_digest",
        "has_signature_path",
        "has_public_key_path",
        "has_verify_result",
        "has_tamper_lab",
        "has_opa_results",
    ]
    completeness = sum(1 for c in coverage_cols if controls.get(c) is True) / len(coverage_cols)

    return {
        "run": str(run_id),
        "timestamp": ts,
        "status": status,
        "evidence_completeness_score": completeness,
        "bundle_sha256": bundle_sha,
        "bundle_bytes_recorded": bundle_bytes,
        "bundle_path": bundle_path_str,
        "signature_path": signature_path_str,
        "public_key_path": public_key_path_str,
        "private_key_path": private_key_path_str,
        "verify_status": verify_status,
        "tamper_successes": success_ct,
        "tamper_failures": failure_ct,
        "opa_allow": None if allow_bool is pd.NA else bool(allow_bool),
        "opa_deny": None if deny_bool is pd.NA else bool(deny_bool),
        **controls,
        "findings": reasons,
        "findings_count": len(reasons),
    }



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence-dir", default="evidence")
    ap.add_argument("--out", default="matrix_out")
    ap.add_argument("--check-files", action="store_true", help="Validate local file digests/paths from evidence")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero if any FAIL exists")
    args = ap.parse_args()

    evidence_dir = Path(args.evidence_dir)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    files = sorted(evidence_dir.glob("run-*.json"))
    if not files:
        raise SystemExit(f"[FATAL] No evidence files found in: {evidence_dir}")

    rows = []
    findings = {}
    for fp in files:
        try:
            rec = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as e:
            findings[str(fp)] = [f"Unreadable JSON: {e}"]
            continue
        row = extract_fields(rec, fp, check_files=args.check_files)
        rows.append(row)
        findings[row["run"]] = row["findings"]

    df = pd.DataFrame(rows)

    # matrix
    control_cols = [
        "status",
        "evidence_completeness_score",
        "has_timestamp",
        "has_bundle_digest",
        "has_signature_path",
        "has_public_key_path",
        "has_verify_result",
        "verify_ok",
        "has_tamper_lab",
        "tamper_expected",
        "has_opa_results",
        "opa_sanity_pass",
        "logs_private_key_path",
    ]
    if args.check_files:
        control_cols += [
            "bundle_file_exists",
            "bundle_file_digest_matches",
            "signature_file_exists",
        ]

    matrix = df[["run"] + control_cols].copy()
    matrix_path = out_dir / "audit_evidence_matrix.csv"
    matrix.to_csv(matrix_path, index=False)

    # roll-up metrics
    status_counts = Counter(df["status"].tolist())
    summary = {
        "runs_total": int(len(df)),
        "status_counts": dict(status_counts),
        "pass_rate": float(status_counts.get("PASS", 0) / max(1, len(df))),
        "warn_rate": float(status_counts.get("WARN", 0) / max(1, len(df))),
        "fail_rate": float(status_counts.get("FAIL", 0) / max(1, len(df))),
        "unique_bundle_digests": int(df["bundle_sha256"].nunique(dropna=True)),
        "bundle_digest_counts": Counter([d for d in df["bundle_sha256"].dropna().tolist()]),
        "avg_evidence_completeness": float(df["evidence_completeness_score"].mean()),
        "tamper_expected_rate": float(df["tamper_expected"].dropna().mean()) if df["tamper_expected"].notna().any() else None,
        "opa_sanity_pass_rate": float(df["opa_sanity_pass"].dropna().mean()) if df["opa_sanity_pass"].notna().any() else None,
        "verify_ok_rate": float(df["verify_ok"].dropna().mean()) if df["verify_ok"].notna().any() else None,
        "private_key_path_logged_rate": float(df["logs_private_key_path"].mean()) if "logs_private_key_path" in df else None,
    }

    if args.check_files:
        summary["bundle_file_digest_match_rate"] = (
            float(df["bundle_file_digest_matches"].dropna().mean())
            if df["bundle_file_digest_matches"].notna().any()
            else None
        )
        summary["signature_file_exists_rate"] = (
            float(df["signature_file_exists"].dropna().mean())
            if df["signature_file_exists"].notna().any()
            else None
        )

    summary_path = out_dir / "audit_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")

    findings_path = out_dir / "audit_findings.json"
    findings_path.write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")

    md_lines = []
    md_lines.append("# Audit Evidence Report\n")
    md_lines.append(f"- Runs analysed: **{summary['runs_total']}**\n")
    md_lines.append(f"- Status: PASS={status_counts.get('PASS',0)}, WARN={status_counts.get('WARN',0)}, FAIL={status_counts.get('FAIL',0)}\n")
    md_lines.append(f"- Avg evidence completeness: **{summary['avg_evidence_completeness']:.2f}**\n")
    if summary["unique_bundle_digests"] is not None:
        md_lines.append(f"- Unique bundle digests: **{summary['unique_bundle_digests']}**\n")
    if summary["verify_ok_rate"] is not None:
        md_lines.append(f"- Verify OK rate: **{summary['verify_ok_rate']:.2f}**\n")
    if summary["tamper_expected_rate"] is not None:
        md_lines.append(f"- Tamper expected rate: **{summary['tamper_expected_rate']:.2f}**\n")
    if summary["opa_sanity_pass_rate"] is not None:
        md_lines.append(f"- OPA sanity pass rate: **{summary['opa_sanity_pass_rate']:.2f}**\n")
    if summary["private_key_path_logged_rate"] is not None:
        md_lines.append(f"- Hygiene: private_key_path logged rate: **{summary['private_key_path_logged_rate']:.2f}** (aim for 0.00)\n")

    md_lines.append("\n## Per-run findings\n")
    for _, r in df.sort_values(["status", "run"]).iterrows():
        md_lines.append(f"### Run {r['run']} — {r['status']}\n")
        md_lines.append(f"- timestamp: `{r.get('timestamp')}`\n")
        md_lines.append(f"- bundle: `{r.get('bundle_sha256')}`\n")
        if r.get("findings_count", 0) == 0:
            md_lines.append("- findings: none\n")
        else:
            for f in r.get("findings", []):
                md_lines.append(f"- finding: {f}\n")
        md_lines.append("\n")

    report_path = out_dir / "audit_report.md"
    report_path.write_text("".join(md_lines), encoding="utf-8")

    print("[+] Wrote matrix:", matrix_path)
    print("[+] Wrote summary:", summary_path)
    print("[+] Wrote findings:", findings_path)
    print("[+] Wrote report:", report_path)

    if args.strict and status_counts.get("FAIL", 0) > 0:
        raise SystemExit("[FATAL] FAIL runs exist (strict mode).")


if __name__ == "__main__":
    main()
