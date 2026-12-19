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

For the verification suite, install `httpx` in the development environment and run `python -m unittest discover -s tests -v`. To include the browser journey, install Playwright, set `CYBERGUARD_BROWSER_TEST=1`, and provide Chromium through Playwright or set `CYBERGUARD_BROWSER_EXECUTABLE` to an installed Chromium-compatible browser. The browser test uses a temporary loopback port and database so it can run alongside the local dashboard.

## Investigate events

Import a production file in **Live Log Triage** under **Operations**, or switch to **Training samples** to practice on bundled logs. Training records stay out of the operational overview and incident reports. Search by event, source IP, target host, or log file. **Preview recommendations** supplies analyst review prompts without updating incidents. Select **Review** to inspect the raw evidence, record an investigation note, and explicitly save a status or remediation guidance. **Playbooks & Audit** provides audit history and report downloads.

In **Network Topology**, select a card or choose an asset from **Find asset**. Drag the map background to pan. Use zoom and **Fit map** to change the view. The inspector shows configured connections, TCP or UDP ports, and recent operational events matching the asset's exact IP or recorded target. Use **Edit inventory** to add or edit hosts and directed links in a dialog. **Close editor** and Escape return you to the map. Open an active asset in **AI Route Lab** and choose a goal. Use the lab to compare BFS, DFS, UCS, and A* or model isolated hosts and links. Containment comparisons leave the saved topology as it was.

## Operate access recovery

In **Zero-Trust & Telegram**, save a primary IP and optionally a backup IP. Enabling lockdown starts a 60-second confirmation window. Confirm from one of the allowed IPs before it expires, or roll back the pending change. The policy returns to the prior configuration if the window expires.

For Telegram recovery, configure a Bot API token, a private administrator Chat ID, and a recovery username and password. Save settings, use **Test connection**, and enable the bot. Send `/login <username> <password>` in its private chat. An authenticated admin can use `/status`, `/incidents`, `/allow <IP>`, `/unlock`, and `/logout`. Keep provider-console access available for CLI recovery.

An IP change made via Telegram or the console takes effect immediately and starts the same confirmation window. Open the dashboard from an allowed address to keep the change.
