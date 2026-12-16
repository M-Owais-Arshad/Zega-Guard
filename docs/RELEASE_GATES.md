# Release Gates

At the end of each phase, verify that phase's ledger items and any affected earlier behavior. Close the phase only after the three checks in [Rule 04](../rules/04-progress-ledger.md) pass and the evidence is recorded in the [progress ledger](../brain/PROGRESS_LEDGER.md).

All project-wide checks below apply to the final release.

1. `py_compile` passes on all backend modules.
2. `python -m unittest discover -s tests -v` passes 100%.
3. A\* admissibility (`h(n) <= h*(n)`) verified on all nodes.
4. Zero-Trust 403 block, 60s Dead-Man's Switch rollback, and Telegram silent-ignore verified.
5. FastAPI `TestClient` E2E flow passes with 0 errors.
6. Verify the installer, service, CLI, staging coexistence and recovery, and measured idle targets against Phase 5 acceptance criteria.

After the project-wide checks pass and Phase 5 closes, confirm all five ledger phases are complete and their evidence is current before declaring the release complete.
