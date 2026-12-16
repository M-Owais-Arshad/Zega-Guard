# Release Checklist

- [ ] Phases 1–5 complete in the [ledger](PROGRESS_LEDGER.md), with all closure checks recorded
- [ ] `python -m unittest discover -s tests -v` 100% pass
- [ ] `deploy/install.sh`, `deploy/cyberguard.service`, and `bin/cyberguard-cli` verified
- [ ] Real-format log fixtures verified through ingestion and defensive detection
