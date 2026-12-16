# State Management

- **Server-Side:** SQLite WAL (`data/cyberguard.db`) is the single source of truth for topology, incidents, access config, telegram config, and audit logs.
- **Client-Side (SPA):** Lightweight in-memory state in `frontend/assets/js/app.js` + bearer session token in `sessionStorage`.
