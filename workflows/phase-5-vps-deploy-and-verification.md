# Phase 5: VPS Deployment, Telemetry Fixtures & Final Verification

Track acceptance and closure in the [P5 ledger](../brain/PROGRESS_LEDGER.md#p5--deployment-and-release-verification) under [Rule 04](../rules/04-progress-ledger.md).

1. Create `deploy/cyberguard.service`, `deploy/install.sh`, `bin/cyberguard-cli`, `sample_logs/`, `requirements.txt`, and `run.py`.
2. Verify defensive detection with real-format log fixtures. Confirm live ingestion by observing normal traffic in the authorized test environment.
3. Run the complete `unittest` and `TestClient` suites and record observed results in `docs/VERIFICATION.md`. Verify the project-wide checks before closing P5, then confirm release readiness.
