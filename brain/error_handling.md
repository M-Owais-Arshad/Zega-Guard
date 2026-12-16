# Error Handling

- All FastAPI endpoints return clean JSON `{"detail": "..."}` with standard HTTP status codes (`400`, `401`, `403`, `404`, `429`).
- Log parser skips malformed lines safely while counting skipped lines.
- Telegram poller catches network timeouts/errors with exponential backoff (`2s` -> `30s`) without crashing the main server.
