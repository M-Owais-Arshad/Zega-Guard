# Decisions Log

| Decision | Choice | Reason |
| :--- | :--- | :--- |
| Stack | FastAPI + SQLite WAL + Build-Free SPA | Matches ZetaVPN; `<45MB` RAM idle; zero npm/CDN |
| Theme | ZetaVPN Stealth Carbon | Consistent dark enterprise aesthetic; GPU-friendly |
| Port | `2098` | Avoids conflict with ZetaVPN (`2096`) and web (`80/443`) |
| Lockout Recovery | 60s Dead-Man's Switch + Outbound TG Bot + CLI | Works even when 100% inbound TCP ports are dropped |
| TG Bot Auth | Dashboard-set Token, Chat ID, User & Password + Silent Ignore | Zero exposure to strangers; zero SSH editing needed |
