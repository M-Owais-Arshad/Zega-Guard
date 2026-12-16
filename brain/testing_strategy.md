# Testing Strategy

1. **AI Search & Admissibility:** Prove `h(n) <= h*(n)` across all nodes; verify BFS min hops, UCS/A\* min cost, DFS connectivity, and Optimal Containment Cut.
2. **Real Log Parser:** Test SSH brute-force bursts, Nginx SQLi/XSS/traversal, CSV/JSON ingestion.
3. **Zero-Trust & Telegram Bot:** Test IP allowlist 403 blocking, 60s Dead-Man's Switch rollback, and **silent-ignore (`None` returned, 0 API calls)** for non-admin Telegram `chat_id`s.
4. **API Integration:** FastAPI `TestClient` end-to-end tests across all routes.
