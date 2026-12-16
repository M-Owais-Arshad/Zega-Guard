# CyberGuard Enterprise — Controlled Agent Roles

| Agent | Prompt File | Owned Modules |
| :--- | :--- | :--- |
| Master Orchestrator | `agents/master_execution_prompt.txt` | Phase sequencing, `brain/PROGRESS_LEDGER.md`, `brain/tasks.json`, release gates, integration verification |
| AI Search Agent | `agents/ai_search_agent.txt` | `backend/ai_search.py` (Problem Formulation, BFS, DFS, UCS, A\*, Optimal Cut) |
| Backend Agent | `agents/backend_agent.txt` | `backend/database.py`, `backend/auth.py`, `backend/log_parser.py`, `backend/main.py` |
| Security Agent | `agents/security_agent.txt` | `backend/zero_trust.py`, `backend/firewall.py`, `backend/telegram_bot.py`, `backend/remediation.py` |
| UI Agent | `agents/ui_agent.txt` | `frontend/index.html`, `frontend/assets/css/cyberguard.css`, `frontend/assets/js/api.js`, `frontend/assets/js/app.js` |
| Testing Agent | `agents/testing_agent.txt` | `tests/`, `sample_logs/`, `docs/VERIFICATION.md` |
