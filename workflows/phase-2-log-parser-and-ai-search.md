# Phase 2: Real Log Parser & 4-Algorithm AI Search Engine

Track acceptance and closure in the [P2 ledger](../brain/PROGRESS_LEDGER.md#p2--log-triage-topology-and-defensive-ai-analysis) under [Rule 04](../rules/04-progress-ledger.md).

1. Implement `backend/log_parser.py` (SSH, Nginx/Apache, CSV, JSON parsing + 5s seek-offset background tailer).
2. Implement `backend/ai_search.py` (`SearchProblem`, BFS, DFS, UCS, A\* with admissible heuristic, BFS blast radius, Optimal Containment Cut, SVG renderer).
3. Wire `/api/logs/ingest`, `/api/incidents`, `/api/topology/*`, `/api/ai/*` and verify admissibility + parser tests.
