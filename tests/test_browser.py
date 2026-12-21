import os
import re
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


@unittest.skipUnless(sync_playwright and os.getenv("ZEGA_GUARD_BROWSER_TEST") == "1",
                     "enable the real-browser check with ZEGA_GUARD_BROWSER_TEST=1 and Playwright")
class BrowserTest(unittest.TestCase):
    def test_dashboard_desktop_and_mobile(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        base_url = f"http://127.0.0.1:{port}"
        with tempfile.TemporaryDirectory() as folder:
            db = Database(Path(folder) / "browser.db")
            db.initialize()
            Auth(db).bootstrap(*ADMIN)
            live_log = Path(folder) / "live-nginx.log"
            live_log.touch()
            env = {**os.environ, "ZEGA_GUARD_DB": str(db.path), "ZEGA_GUARD_ENFORCE": "0",
                   "ZEGA_GUARD_LOG_PATHS": str(live_log), "ZEGA_GUARD_TRUSTED_PROXIES": ""}
            with subprocess.Popen([sys.executable, "run.py", "--host", "127.0.0.1", "--port", str(port)],
                                  cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
                try:
                    self._ready(process, base_url)
                    self._journey(live_log, base_url)
                finally:
                    process.terminate()
                    process.wait(timeout=12)

    def _ready(self, process, base_url):
        for _ in range(100):
            if process.poll() is not None:
                self.fail("Zega Guard local launcher exited")
            try:
                with urlopen(f"{base_url}/api/system/health", timeout=0.3) as result:
                    if result.status == 200:
                        return
            except OSError:
                time.sleep(0.1)
        self.fail("Zega Guard local launcher did not become ready")

    def _journey(self, live_log, base_url):
        with sync_playwright() as playwright:
            chrome = os.getenv("ZEGA_GUARD_BROWSER_EXECUTABLE")
            browser = playwright.chromium.launch(executable_path=chrome, headless=True)
            context = browser.new_context(viewport={"width": 1366, "height": 900}, accept_downloads=True)
            page = context.new_page()
            page.set_default_timeout(10000)
            errors = []
            sources = []
            not_found = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda request: sources.append(request.url))
            page.on("response", lambda response: not_found.append(response.url) if response.status == 404 else None)
            page.goto(base_url)
            self.assertEqual(page.evaluate("document.activeElement.tagName"), "BODY")
            self.assertEqual(page.locator(".login-card").evaluate("node => getComputedStyle(node).animationName"),
                             "panel-arrival")
            page.get_by_label("Username", exact=True).fill(ADMIN[0])
            page.get_by_label("Password", exact=True).fill(ADMIN[1])
            page.get_by_role("button", name="Sign in").click()
            expect(page.get_by_role("heading", name="Security overview")).to_be_visible()
            page.locator("#refresh-overview").click()
            expect(page.locator("#message")).not_to_contain_text("AbortSignal")

            def nav(name):
                if not page.locator("#sidebar").is_visible():
                    page.get_by_role("button", name="Toggle navigation").click()
                page.get_by_role("navigation", name="Dashboard").get_by_role("button", name=name).click()

            chart = page.locator("#activity-chart")
            expect(chart).to_contain_text("No events in the last 24 hours")
            expect(chart.locator(".chart-bucket")).to_have_count(0)
            page.get_by_role("button", name="7d", exact=True).click()
            expect(chart).to_contain_text("No events in the last 7 days")
            page.keyboard.press("Control+k")
            command = page.get_by_role("dialog", name="Jump to a view")
            expect(command).to_be_visible()
            command.get_by_role("searchbox").fill("triage")
            command.get_by_role("searchbox").press("Enter")
            expect(command).not_to_be_visible()
            expect(page.get_by_role("heading", name="Live log triage")).to_be_visible()
            expect(page.locator("#log-source-form")).to_be_visible()
            expect(page.locator("#incidents").get_by_text("No records to display.")).to_be_visible()
            line = (ROOT / "sample_logs" / "nginx_access.log").read_bytes().splitlines()[0]
            with live_log.open("ab") as stream:
                stream.write(line + b"\n")
            expect(page.get_by_role("cell", name="198.51.100.12")).to_be_visible(timeout=18000)
            page.locator("#upload input").set_input_files(str(ROOT / "sample_logs" / "auth.log"))
            page.get_by_role("button", name="Import logs").click()
            expect(page.locator("#message").get_by_text("Imported 5.")).to_be_visible()
            expect(page.locator("#toast-stack .toast").last).to_contain_text("Imported 5.")
            page.locator("#incidents").get_by_role("button", name="Review", exact=True).first.click()
            expect(page.locator("#incident-dialog")).to_be_visible(timeout=5000)
            page.locator("#incident-response select[name=status]").select_option("Investigating")
            page.get_by_label("Investigation note").fill("Reviewed SSH log timestamps.")
            page.get_by_role("button", name="Save response").click()
            expect(page.get_by_text("Incident response saved.")).to_be_visible()
            page.get_by_text("Response history", exact=True).click()
            expect(page.get_by_role("cell", name="Reviewed SSH log timestamps.")).to_be_visible()
            page.get_by_role("button", name="Close", exact=True).click()

            samples = page.get_by_role("button", name="Training samples")
            samples.click()
            expect(samples).to_have_attribute("aria-pressed", "true")
            page.get_by_role("button", name="Load SSH").click()
            expect(page.locator("#filters input[name=scope]")).to_have_value("sample")
            expect(page.locator("#incidents").get_by_text("Training sample", exact=True).first).to_be_visible()
            expect(page.locator("#incidents tbody tr")).to_have_count(5)
            page.get_by_role("button", name="Clear filters").click()
            expect(samples).to_have_attribute("aria-pressed", "true")
            page.get_by_role("button", name="Preview recommendations").click()
            expect(page.get_by_role("heading", name="Review recommendations")).to_be_visible()
            expect(page.locator("#message").get_by_text("Incident statuses are unchanged.")).to_be_visible()
            page.get_by_role("button", name="Operations", exact=True).click()
            page.locator("#upload input").set_input_files({
                "name": "xss.json", "mimeType": "application/json",
                "buffer": b'{"source_ip":"192.0.2.5","target_host":"Web Server","event_type":"<img src=x onerror=window.__xss=1>"}'
            })
            page.get_by_role("button", name="Import logs").click()
            expect(page.locator("#message").get_by_text("Imported 1.")).to_be_visible()
            self.assertIsNone(page.evaluate("window.__xss"))
            page.locator("#upload input").set_input_files({
                "name": "mapped.json", "mimeType": "application/json",
                "buffer": b'{"source_ip":"192.0.2.1","target_host":"Web Server","event_type":"Mapped event"}'
            })
            page.get_by_role("button", name="Import logs").click()
            expect(page.locator("#message").get_by_text("Imported 1.")).to_be_visible()
            page.get_by_label("Search evidence").fill("Mapped event")
            page.get_by_role("button", name="Apply filters").click()
            page.locator("#incidents").get_by_role("row", name="Mapped event", exact=False).get_by_role(
                "button", name="Review", exact=True).click()
            page.get_by_role("button", name="Open matched asset in Route Lab").click()
            expect(page.locator("#search-form select[name=start_host]")).to_have_value("Web Server")
            expect(page.get_by_text("Recorded asset: Web Server", exact=False)).to_be_visible()
            page.locator("#search-form select[name=start_host]").select_option("Edge Gateway")

            nav("Network Topology")
            viewport = page.get_by_role("region", name="Interactive network topology")
            expect(viewport).to_be_visible()
            self.assertEqual(page.locator("#topology .page-head").evaluate(
                "node => getComputedStyle(node).animationName"), "panel-arrival")
            selected = viewport.get_by_role("button", name="Web Server,", exact=False)
            selected.focus()
            selected.press("Enter")
            inspector = page.get_by_role("complementary", name="Asset inspector")
            expect(inspector.get_by_role("heading", name="Web Server")).to_be_visible()
            expect(inspector.get_by_text("TCP/5432")).to_be_visible()
            expect(inspector.get_by_text("Mapped event", exact=True)).to_be_visible()
            zoom = page.locator("#map-zoom")
            expect(zoom).to_have_text(re.compile(r"^\d+%$"))
            before = zoom.text_content()
            page.get_by_role("button", name="Zoom in").click()
            expect(zoom).not_to_have_text(before)
            page.get_by_role("button", name="Fit map").click()
            expect(zoom).to_have_text(before)
            coords = viewport.bounding_box()
            layer = page.locator("#map-nodes")
            position = layer.evaluate("node => node.style.transform")
            page.mouse.move(coords["x"] + 12, coords["y"] + 12)
            page.mouse.down()
            page.mouse.move(coords["x"] + 58, coords["y"] + 36, steps=4)
            page.mouse.up()
            page.wait_for_function("(previous) => document.getElementById('map-nodes').style.transform !== previous",
                                   arg=position)
            page.locator("#map-asset-select").select_option("Primary Database")
            expect(inspector.get_by_role("heading", name="Primary Database")).to_be_visible()
            inventory_trigger = page.get_by_role("button", name="Edit inventory")
            scroll_position = page.evaluate("scrollY")
            inventory_trigger.click()
            inventory = page.get_by_role("dialog", name="Edit inventory")
            expect(inventory).to_be_visible()
            expect(page.locator("#topology-editor #topology-message")).to_be_attached()
            expect(page.locator("#discover-local")).to_be_visible()
            expect(inventory.get_by_role("cell", name="Backup Vault", exact=True).first).to_be_visible()
            expect(inventory.get_by_role("heading", name="Edit inventory")).to_be_focused()
            self.assertEqual(page.evaluate("getComputedStyle(document.activeElement).outlineStyle"), "none")
            for form, rows in (("#host-form", "#hosts"), ("#link-form", "#links")):
                self.assertGreaterEqual(page.locator(rows).bounding_box()["y"]
                                        - page.locator(form).bounding_box()["y"]
                                        - page.locator(form).bounding_box()["height"], 12)
            page.keyboard.press("Tab")
            self.assertTrue(page.evaluate("document.activeElement.matches(':focus-visible')"))
            page.keyboard.press("Control+k")
            expect(command).not_to_be_visible()
            page.keyboard.press("Escape")
            expect(inventory).not_to_be_visible()
            expect(inventory_trigger).to_be_focused()
            self.assertEqual(page.evaluate("scrollY"), scroll_position)

            inspector.get_by_role("button", name="Open Route Lab").click()
            expect(page.locator("#search-form select[name=start_host]")).to_have_value("Primary Database")
            page.locator("#search-form select[name=start_host]").select_option("Edge Gateway")
            nav("AI Route Lab")
            expect(page.locator("#search-form select[name=start_host]")).to_have_value("Edge Gateway")
            page.locator("#search-form select[name=goal_host]").select_option("Primary Database")
            page.get_by_role("button", name="Run search").click()
            route = page.locator(".route-result")
            expect(route).to_contain_text("BFS route")
            expect(route.locator(".route-flow li")).to_have_count(3)
            expect(route.locator(".route-metrics dt")).to_have_count(4)
            expect(page.get_by_role("group", name="Select route to inspect")).not_to_be_visible()
            route_step = route.locator(".route-flow li").first
            self.assertEqual(route_step.evaluate("node => getComputedStyle(node).animationName"), "route-step")
            page.emulate_media(reduced_motion="reduce")
            self.assertEqual(route_step.evaluate("node => getComputedStyle(node).animationName"), "none")
            self.assertEqual(page.locator("#ai .page-head").evaluate(
                "node => getComputedStyle(node).animationName"), "state-fade")
            expect(route_step).to_be_visible()
            page.emulate_media(reduced_motion="no-preference")
            page.locator("#search-form select[name=goal_host]").select_option("Web Server")
            page.get_by_role("button", name="Compare algorithms").click()
            expect(page.get_by_role("cell", name="A*", exact=True)).to_be_visible()
            expect(route.locator(".route-flow li")).to_have_text(["Edge Gateway", "Web Server"])
            trace = page.locator("summary", has_text="Search order")
            model = page.locator("summary", has_text="Search model and formulas")
            trace.focus()
            trace.press("Enter")
            expect(trace).to_be_focused()
            checks = page.get_by_role("list", name="Hosts in the order checked").get_by_role("listitem")
            expect(checks).to_have_text(["Edge Gateway", "Admin Gateway", "Web Server"])
            choices = page.get_by_role("group", name="Select route to inspect")
            choices.get_by_role("button", name="DFS", exact=True).click()
            expect(trace).to_have_text("Search order · DFS")
            expect(checks).to_have_count(5)
            choices.get_by_role("button", name="A*", exact=True).click()
            expect(page.locator(".route-result")).to_contain_text("A*")
            expect(checks).to_have_text(["Edge Gateway", "Web Server"])
            model.click()
            expect(page.get_by_text("5 active hosts · 5 directed links")).to_be_visible()
            expect(page.get_by_role("heading", name="Effort per hop")).to_be_visible()
            expect(page.get_by_role("heading", name="A* estimate")).to_be_visible()
            page.set_viewport_size({"width": 375, "height": 812})
            self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 375)
            page.set_viewport_size({"width": 1366, "height": 900})
            page.get_by_role("button", name="Compare containment").click()
            expect(page.get_by_role("heading", name="Containment options")).to_be_visible()
            expect(page.locator("#search-history-box")).to_be_visible()

            nav("Zero-Trust & Telegram")
            expect(page.locator("#use-my-ip")).to_be_visible()
            page.locator('.port-presets button[data-port="22"]').click()
            expect(page.locator('#access-form input[name=protected_ports]')).to_have_value("22, 2098")
            page.get_by_label("Primary IP").fill("198.51.100.8")
            page.get_by_label("Enable lockdown").check()
            page.get_by_role("button", name="Save access policy").click()
            expect(page.get_by_text("Confirm from an allowed IP")).to_be_visible()
            time_left = page.locator("#countdown-fill").evaluate(
                "node => Number(node.style.getPropertyValue('--time-left'))")
            self.assertGreater(time_left, 0)
            self.assertLessEqual(time_left, 1)
            page.get_by_role("button", name="Roll back").click()
            expect(page.locator("#message").get_by_text("Access policy restored.")).to_be_visible()
            page.locator("#telegram-form input[name=token]").fill("123456:sample-token_value-for-tests")
            page.get_by_label("Private admin Chat ID").fill("12345")
            page.get_by_label("Recovery username").fill("analyst")
            page.get_by_label("Recovery password").fill("sample-recovery-password")
            page.get_by_role("button", name="Save bot settings").click()
            expect(page.locator("#telegram-form input[name=token]")).to_have_attribute("placeholder", "***ests")
            expect(page.locator("#telegram-form input[name=token]")).to_have_value("")

            nav("Playbooks & Audit")
            expect(page.locator("#saved-playbooks")).to_be_visible()
            page.locator("#refresh-audit").click()
            expect(page.locator("#message")).not_to_contain_text("AbortSignal")
            expect(page.get_by_role("cell", name="telegram.update")).to_be_visible()
            page.get_by_label("Filter this page").fill("telegram")
            expect(page.locator("#audit-events tbody tr")).to_have_count(1)
            with page.expect_download() as download:
                page.get_by_role("button", name="Download JSON").click()
            self.assertEqual(download.value.suggested_filename, "zega-guard-report.json")
            expect(page.locator("#message").get_by_text("Report download started.")).to_be_visible()

            page.set_viewport_size({"width": 375, "height": 812})
            for mobile_view in ("Live Log Triage", "Zero-Trust & Telegram", "Playbooks & Audit"):
                nav(mobile_view)
                expect(page.locator("#topbar-lockdown")).to_be_visible()
                self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 375)
            nav("Network Topology")
            page.locator("#map-asset-select").select_option("Backup Vault")
            expect(inspector.get_by_role("heading", name="Backup Vault")).to_be_visible()
            expect(zoom).to_have_text("85%")
            self.assertLessEqual(page.locator("#topology").evaluate("node => node.scrollWidth"),
                                 page.locator("#topology").evaluate("node => node.clientWidth"))
            inventory_trigger.click()
            expect(inventory).to_be_visible()
            self.assertLessEqual(inventory.bounding_box()["width"], 375)
            inventory.get_by_role("button", name="Close editor").click()
            expect(inventory).not_to_be_visible()
            nav("Overview")
            expect(page.get_by_role("heading", name="Security overview")).to_be_visible()
            self.assertLessEqual(page.locator("body").evaluate("node => node.scrollWidth"), 375)
            skip = page.get_by_role("link", name="Skip to content")
            skip.focus()
            expect(skip).to_be_focused()
            skip.press("Enter")
            expect(page.locator("#content")).to_be_focused()
            review = page.locator("#recent").get_by_role("button", name="Review").first
            review.scroll_into_view_if_needed()
            expect(review).to_be_in_viewport()
            expect(page.get_by_text("1 of 1 sources readable")).to_be_visible()
            page.get_by_text("Collection sources", exact=True).click()
            expect(page.get_by_role("cell", name="live-nginx.log", exact=False)).to_be_visible()
            page.get_by_text("Collection sources", exact=True).click()
            expect(chart.locator(".chart-bucket")).to_have_count(7)
            day_label = page.evaluate("new Intl.DateTimeFormat(undefined,{weekday:'short'}).format(new Date())")
            expect(chart.locator(".chart-bucket[aria-pressed=true]")).to_contain_text(day_label)
            page.get_by_role("button", name="24h", exact=True).click()
            expect(chart.locator(".chart-bucket")).to_have_count(12)
            expect(chart.locator(".chart-bucket[aria-pressed=true]")).to_have_count(1)
            page.get_by_role("button", name="Review latest").click()
            expect(page.get_by_role("dialog", name="Mapped event")).to_be_visible()
            page.get_by_role("button", name="Close", exact=True).click()
            page.get_by_role("button", name="Toggle navigation").click()
            page.get_by_role("button", name="Change password").click()
            expect(page.get_by_role("dialog", name="Change password")).to_be_visible()
            page.get_by_role("button", name="Cancel").click()
            expect(page.get_by_role("dialog", name="Change password")).not_to_be_visible()
            page.get_by_role("button", name="Sign out").click()
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
            self.assertEqual(errors, [])
            self.assertEqual(not_found, [])
            self.assertIsNone(page.evaluate("window.__xss"))
            self.assertTrue(all(url.startswith((f"{base_url}/", "data:")) for url in sources))
            browser.close()
