import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.request import urlopen

from backend.auth import Auth
from backend.database import Database, ROOT
from test_core import ADMIN

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright and os.getenv("CYBERGUARD_BROWSER_TEST") == "1",
                     "enable the real-browser check with CYBERGUARD_BROWSER_TEST=1 and Playwright")
class BrowserTest(unittest.TestCase):
    def test_dashboard_desktop_and_mobile(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 2098))
        with tempfile.TemporaryDirectory() as folder:
            db = Database(Path(folder) / "browser.db")
            db.initialize()
            Auth(db).bootstrap(*ADMIN)
            live_log = Path(folder) / "live-nginx.log"
            live_log.touch()
            env = {**os.environ, "CYBERGUARD_DB": str(db.path), "CYBERGUARD_ENFORCE": "0",
                   "CYBERGUARD_LOG_PATHS": str(live_log), "CYBERGUARD_TRUSTED_PROXIES": ""}
            with subprocess.Popen([sys.executable, "run.py"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as process:
                try:
                    self._ready(process)
                    self._journey(live_log)
                finally:
                    process.terminate()
                    process.wait(timeout=12)

    def _ready(self, process):
        for _ in range(100):
            if process.poll() is not None:
                self.fail("CyberGuard local launcher exited")
            try:
                with urlopen("http://127.0.0.1:2098/api/system/health", timeout=0.3) as result:
                    if result.status == 200:
                        return
            except OSError:
                time.sleep(0.1)
        self.fail("CyberGuard local launcher did not become ready")

    def _journey(self, live_log):
        with sync_playwright() as playwright:
            chrome = os.getenv("CYBERGUARD_BROWSER_EXECUTABLE")
            browser = playwright.chromium.launch(executable_path=chrome, headless=True)
            context = browser.new_context(viewport={"width": 1366, "height": 900}, accept_downloads=True)
            page = context.new_page()
            errors = []
            sources = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda request: sources.append(request.url))
            page.goto("http://127.0.0.1:2098/")
            page.get_by_label("Username", exact=True).fill(ADMIN[0])
            page.get_by_label("Password", exact=True).fill(ADMIN[1])
            page.get_by_role("button", name="Sign in").click()
            expect(page.get_by_role("heading", name="Security overview")).to_be_visible()

            def nav(name):
                page.get_by_role("navigation", name="Dashboard").get_by_role("button", name=name).click()

            nav("Live Log Triage")
            expect(page.locator("#incidents").get_by_text("No records to display.")).to_be_visible()
            line = (ROOT / "sample_logs" / "nginx_access.log").read_bytes().splitlines()[0]
            with live_log.open("ab") as stream:
                stream.write(line + b"\n")
            expect(page.get_by_role("cell", name="198.51.100.12")).to_be_visible(timeout=18000)
            page.locator("#upload input").set_input_files(str(ROOT / "sample_logs" / "auth.log"))
            page.get_by_role("button", name="Import logs").click()
            expect(page.get_by_text("Imported 5.")).to_be_visible()
            page.get_by_role("button", name="Review").first.click()
            page.locator("#incident-response select[name=status]").select_option("Investigating")
            page.get_by_role("button", name="Save response").click()
            expect(page.get_by_text("Incident response saved.")).to_be_visible()
            page.get_by_role("button", name="Close", exact=True).click()

            nav("Network Topology")
            expect(page.get_by_alt_text("Current network topology")).to_be_visible()
            expect(page.get_by_role("cell", name="Backup Vault", exact=True).first).to_be_visible()

            nav("AI Route Lab")
            expect(page.locator("#search-form select[name=start_host]")).to_have_value("Edge Gateway")
            page.get_by_role("button", name="Compare algorithms").click()
            expect(page.get_by_role("cell", name="A*", exact=True)).to_be_visible()
            page.get_by_role("button", name="Compare containment").click()
            expect(page.get_by_role("heading", name="Containment options")).to_be_visible()

            nav("Zero-Trust & Telegram")
            page.get_by_label("Primary IP").fill("198.51.100.8")
            page.get_by_label("Enable lockdown").check()
            page.get_by_role("button", name="Save access policy").click()
            expect(page.get_by_text("Confirm from an allowed IP")).to_be_visible()
            page.get_by_role("button", name="Roll back").click()
            expect(page.get_by_text("Access policy restored.")).to_be_visible()
            page.locator("#telegram-form input[name=token]").fill("123456:sample-token_value-for-tests")
            page.get_by_label("Private admin Chat ID").fill("12345")
            page.get_by_label("Recovery username").fill("analyst")
            page.get_by_label("Recovery password").fill("sample-recovery-password")
            page.get_by_role("button", name="Save bot settings").click()
            expect(page.locator("#telegram-form input[name=token]")).to_have_attribute("placeholder", "***ests")
            expect(page.locator("#telegram-form input[name=token]")).to_have_value("")

            nav("Playbooks & Audit")
            expect(page.get_by_role("cell", name="telegram.update")).to_be_visible()
            with page.expect_download() as download:
                page.get_by_role("button", name="Download JSON").click()
            self.assertEqual(download.value.suggested_filename, "cyberguard-report.json")

            page.set_viewport_size({"width": 375, "height": 812})
            nav("Overview")
            expect(page.get_by_role("heading", name="Security overview")).to_be_visible()
            self.assertLessEqual(page.locator("body").evaluate("node => node.scrollWidth"), 375)
            skip = page.get_by_role("link", name="Skip to content")
            skip.focus()
            expect(skip).to_be_focused()
            skip.press("Enter")
            expect(page.locator("#content")).to_be_focused()
            page.get_by_role("button", name="Sign out").click()
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
            self.assertEqual(errors, [])
            self.assertTrue(all(url.startswith(("http://127.0.0.1:2098/", "data:")) for url in sources))
            browser.close()
