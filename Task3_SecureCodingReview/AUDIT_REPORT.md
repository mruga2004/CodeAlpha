# Secure Coding Review Report - Task 3

## Summary
Audited `vulnerable_app.py` using Bandit and manual code review, fixed findings in `secure_app.py`, and re-scanned.

## Findings & Fixes
- **B602 / CWE-78 (High):** `subprocess.check_output(..., shell=True)` -> Replaced with input validation (`HOST_RE`) and `subprocess.run(..., shell=False)`.
- **B608 / CWE-89 (Medium):** SQL string formatting -> Replaced with parameterized SQLite query (`?`).
- **B105 / CWE-798 (Low):** Hardcoded secret key -> Replaced with `APP_SECRET_KEY` env var / `os.urandom(32).hex()`.
- **B404 / B603 / B607 (Low):** `subprocess` usage -> Kept with strict allowlist validation and bounded timeout.
- **Path Traversal / CWE-22 (Manual Finding):** Added filename regex check plus `os.path.realpath` and `os.path.commonpath` containment check.

## Scan Comparison
- Before (`vulnerable_app.py`): 1 High, 1 Medium, 2 Low.
- After (`secure_app.py`): 0 High, 0 Medium, 3 Low.
