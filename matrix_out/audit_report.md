# Audit Evidence Report
- Runs analysed: **2**
- Status: PASS=0, WARN=1, FAIL=1
- Avg evidence completeness: **0.79**
- Unique bundle digests: **1**
- Verify OK rate: **1.00**
- Tamper expected rate: **1.00**
- OPA sanity pass rate: **1.00**
- Hygiene: private_key_path logged rate: **1.00** (aim for 0.00)

## Per-run findings
### Run 1765791169 — FAIL
- timestamp: `2025-12-15T09:32:49Z`
- bundle: `sha256:19109b7d0176f95356981dcff685a3f98d7acdc9bea16108ad408e9e03e62eb6`
- finding: Missing verify result in evidence
- finding: Missing signature_path
- finding: Hygiene: evidence includes private_key_path (avoid logging this in final pipeline)

### Run 1765791165 — WARN
- timestamp: `2025-12-15T09:32:45Z`
- bundle: `sha256:19109b7d0176f95356981dcff685a3f98d7acdc9bea16108ad408e9e03e62eb6`
- finding: Missing tamper-lab cases (no tamper evidence)
- finding: Hygiene: evidence includes private_key_path (avoid logging this in final pipeline)

