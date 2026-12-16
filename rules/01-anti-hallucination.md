# Rule 01: Anti-Hallucination & Verification Discipline

1. Never reference a module, endpoint, table, or column that is not defined in `brain/db_schema.sql` or `docs/API_SPEC.md`.
2. Never claim tests or builds pass without running them after the final edit and observing 100% pass output.
3. Never use `eval()`, `exec()`, `shell=True`, or unparameterized SQL string interpolation.
4. Always escape dynamic strings rendered inside HTML/SVG (`escapeHtml()` on frontend, `html.escape()` on backend).
