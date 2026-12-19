# Release Checklist

- [x] Phase 1–4 workflows complete and verified
- [x] All 3-audit BLOCKER, CRITICAL, HIGH, and MEDIUM code findings remediated (`brain/AUDIT_REMEDIATION_LEDGER.md`)
- [x] `LICENSE`, `.env.example`, and `.github/workflows/ci.yml` present
- [x] `python -B -m unittest discover -s tests -v` (Chrome-enabled) passing
- [ ] Live Linux VPS staging gates (`P5-02`, `P5-06`, `P5-07`) verified on authorized Debian/Ubuntu server
