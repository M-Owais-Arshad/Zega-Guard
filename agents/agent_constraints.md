# Agent Constraints (Anti-Hallucination & Scope Guardrails)

1. Strictly obey `AGENTS.md` and all rules in `rules/`, including `rules/04-progress-ledger.md`.
2. Never edit files outside your assigned `OWNED FILES` in `agents/agent_roles.md`.
3. Never introduce npm, React build pipelines, or external CDN dependencies — the UI is a build-free ZetaVPN Stealth Carbon SPA.
4. Always run the test suite (`python -m unittest discover -s tests -v`) after edits and report exact observed counts.
5. Record task outcomes and evidence for the phase coordinator. The coordinator maintains the shared ledger and phase summary, including reopening work and recording the three closure checks.
