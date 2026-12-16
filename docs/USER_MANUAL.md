# User Manual

## Run locally

```text
python -m venv .venv
```

Activate that environment, then run:

```text
python -m pip install -r requirements.txt
python run.py --bootstrap-admin admin
python run.py
```

Open `http://127.0.0.1:2098/` and sign in with the password entered at setup. For a server installation, follow the [deployment guide](DEPLOYMENT.md).

For the verification suite, install `httpx` in the development environment and run `python -m unittest discover -s tests -v`. To include the browser journey, install Playwright, set `CYBERGUARD_BROWSER_TEST=1`, and provide Chromium through Playwright or set `CYBERGUARD_BROWSER_EXECUTABLE` to an installed Chromium-compatible browser. The browser test uses port 2098 and a temporary database.

## Investigate events

Import one file at a time from `sample_logs/` in **Live Log Triage**. Use severity and status filters to find an incident. Select **Review** to read its log line, update its status, and optionally save remediation guidance. **Playbooks & Audit** provides audit history and report downloads.

In **Network Topology**, edit the default example hosts and directed links. Use **AI Route Lab** to compare BFS, DFS, UCS, and A* or model isolated hosts and links. Containment comparisons leave the saved topology as it was.

## Operate access recovery

In **Zero-Trust & Telegram**, save a primary IP and optionally a backup IP. Enabling lockdown starts a 60-second confirmation window. Confirm from one of the allowed IPs before it expires, or roll back the pending change. The policy returns to the prior configuration if the window expires.

For Telegram recovery, configure a Bot API token, a private administrator Chat ID, and a recovery username and password. Save settings, use **Test connection**, and enable the bot. Send `/login <username> <password>` in its private chat. An authenticated admin can use `/status`, `/incidents`, `/allow <IP>`, `/unlock`, and `/logout`. Keep provider-console access available for CLI recovery.

An IP change made via Telegram or the console takes effect immediately and starts the same confirmation window. Open the dashboard from an allowed address to keep the change.
