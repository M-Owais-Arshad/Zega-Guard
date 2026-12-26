import tempfile
import threading
import unittest
from pathlib import Path

from backend.ai_search import SearchProblem, containment, render_svg
from backend.database import Database, ROOT
from backend.log_parser import Detector, Tailer

from test_core import AppCase


def host(name, cvss=5):
    return {"name": name, "cvss_score": cvss, "is_isolated": 0, "x": 100, "y": 100}


def link(number, start, goal, friction=1):
    return {"id": number, "source_host": start, "target_host": goal, "friction": friction, "is_blocked": 0}


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.nodes = [host("A"), host("B", 2), host("C", 10), host("D", 10), host("E", 9), host("Unused")]
        self.links = [link(1, "A", "B"), link(2, "B", "E"), link(3, "A", "C", 0), link(4, "C", "D", 0),
                      link(5, "D", "E", 0), link(6, "E", "A"), link(7, "A", "Unused")]
        self.graph = SearchProblem(self.nodes, self.links)

    def test_bfs_dfs_and_weighted_routes(self):
        self.assertEqual(self.graph.search("A", "E", "bfs")["path"], ["A", "B", "E"])
        self.assertTrue(self.graph.search("A", "E", "dfs")["found"])
        self.assertEqual(self.graph.search("A", "E", "ucs")["path"], ["A", "C", "D", "E"])
        self.assertEqual(self.graph.search("A", "E", "astar")["total_cost"], 4)
        self.assertEqual(self.graph.distances("A")["E"], 2)
        self.assertFalse(self.graph.search("Unused", "E", "astar")["found"])
        self.assertEqual(self.graph.search("E", "E", "astar")["total_cost"], 0)

    def test_all_reachable_pairs_prove_lower_bound_and_optimal_cost(self):
        for goal in self.graph.hosts:
            distances = self.graph.distances(goal, reverse=True)
            for origin in self.graph.hosts:
                with self.subTest(origin=origin, goal=goal):
                    ucs = self.graph.search(origin, goal, "ucs")
                    astar = self.graph.search(origin, goal, "astar")
                    self.assertEqual(ucs["total_cost"], astar["total_cost"])
                    if ucs["found"]:
                        self.assertLessEqual(distances[origin] * self.graph.minimum_cost, ucs["total_cost"])

    def test_containment_preserves_topology_and_escapes_svg(self):
        result = containment(self.nodes, self.links, "A", "E")
        self.assertEqual(result["baseline_cost"], 4)
        self.assertTrue(any(item["target"] == "C" and item["cost_increase"] > 0 for item in result["options"]))
        self.assertEqual(self.graph.search("A", "E", "astar")["total_cost"], 4)
        drawing = render_svg([host("<&unsafe>")], [])
        self.assertIn("&lt;&amp;unsafe&gt;", drawing)
        self.assertNotIn("<&unsafe>", drawing)


class LogTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.db = Database(self.folder / "logs.db")
        self.db.initialize()

    def test_real_format_fixtures_and_deduplication(self):
        detector = Detector()
        for name, kind, count in (("auth.log", "log", 5), ("nginx_access.log", "log", 2), ("firewall.csv", "csv", 2)):
            content = (ROOT / "sample_logs" / name).read_text(encoding="utf-8")
            self.assertEqual(detector.ingest(self.db, name, content, kind)["inserted"], count)
            self.assertEqual(detector.ingest(self.db, name, content, kind)["duplicates"], count)
        with self.db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents WHERE severity='High Risk'").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents WHERE severity='Suspicious'").fetchone()[0], 2)

    def test_malformed_json_rows_and_threshold_boundaries(self):
        detector = Detector()
        report = detector.ingest(self.db, "sample.json", '[{"source_ip":"bad"},null,{"source_ip":"2001:db8::12"}]', "json")
        self.assertEqual(report, {"inserted": 1, "skipped": 2, "duplicates": 0})
        self.assertRaises(ValueError, detector.ingest, self.db, "bad.json", "{", "json")
        web = {"source_ip": "192.0.2.22", "status": 404, "timestamp": "2026-12-17T12:00:00+00:00"}
        self.assertTrue(all(detector.classify(web)[3] == "Normal" for _ in range(14)))
        self.assertEqual(detector.classify(web)[3], "Suspicious")
        self.assertEqual(detector.classify({**web, "timestamp": "2026-12-17T12:02:01+00:00"})[3], "Normal")
        self.assertEqual(detector.classify({"source_ip": "192.0.2.22", "event_type": "Firewall Denial"})[3], "Suspicious")

    def test_tailer_partial_lines_rotation_truncation_and_unavailable_file(self):
        path = self.folder / "tail.log"
        path.write_bytes(b"old log\n")
        tailer = Tailer(self.db, (path, self.folder / "missing.log"), threading.Event())
        tailer.poll()
        fixture = (ROOT / "sample_logs" / "nginx_access.log").read_bytes().splitlines()
        with path.open("ab") as stream:
            stream.write(fixture[0][:12])
        tailer.poll()
        with path.open("ab") as stream:
            stream.write(fixture[0][12:] + b"\n")
        tailer.poll()
        with self.db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
        path.rename(path.with_suffix(".log.1"))
        path.write_bytes(fixture[1] + b"\n")
        tailer.poll()
        path.write_bytes(b"")
        tailer.poll()
        path.write_bytes(fixture[0].replace(b"/health", b"/ready") + b"\n")
        tailer.poll()
        with self.db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 3)

    def test_late_log_file_and_http_service_error(self):
        path = self.folder / "new.log"
        tailer = Tailer(self.db, (path,), threading.Event())
        tailer.poll()
        line = (ROOT / "sample_logs" / "nginx_access.log").read_text(encoding="utf-8").splitlines()[0]
        path.write_text(line.replace('" 200 ', '" 502 ') + "\n", encoding="utf-8")
        tailer.poll()
        with self.db.connect() as conn:
            event = conn.execute("SELECT event_type,source_kind FROM incidents").fetchone()
        self.assertEqual(tuple(event), ("HTTP Service Error", "live"))


class SocApiTest(AppCase):
    def test_sample_isolation_review_notes_and_read_only_triage(self):
        headers = self.sign_in()
        sample = self.client.post("/api/logs/sample/auth.log", headers=headers)
        self.assertEqual(sample.json()["inserted"], 5)
        self.assertEqual(self.client.get("/api/overview", headers=headers).json()["incidents"], {})
        self.assertEqual(self.client.get("/api/incidents?scope=operations", headers=headers).json(), [])
        metadata = {"source_ip": "192.0.2.10", "target_host": "Web Server", "event_type": "Test incident"}
        import json
        for index, target in enumerate(("Web Server", "Unregistered")):
            result = self.client.post("/api/logs/ingest", headers=headers, json={
                "filename": f"event-{index}.json", "content": json.dumps({**metadata, "target_host": target})
            })
            self.assertEqual(result.json()["inserted"], 1)
        queried = self.client.get("/api/incidents?scope=operations&q=web%20server", headers=headers).json()
        self.assertEqual(len(queried), 1)
        preview = self.client.post("/api/ai/auto-triage", headers=headers).json()
        self.assertTrue(preview["read_only"])
        self.assertEqual({trace["matched_host"] for trace in preview["traces"]}, {"Web Server", None})
        identifier = queried[0]["id"]
        self.assertEqual(self.client.get(f"/api/incidents/{identifier}", headers=headers).json()["status"], "New")
        written = self.client.post(f"/api/incidents/{identifier}/respond", headers=headers,
                                   json={"status": "Investigating", "note": "Checked source logs"})
        self.assertEqual(written.status_code, 200)
        detail = self.client.get(f"/api/incidents/{identifier}", headers=headers).json()
        self.assertEqual(detail["history"][0]["note"], "Checked source logs")
        self.assertEqual(detail["matched_host"], "Web Server")
        report = self.client.get("/api/reports/export", headers=headers).json()
        self.assertEqual(len(report["incidents"]), 2)

    def test_ingest_filter_response_exports_and_audit(self):
        headers = self.sign_in()
        raw = '{"source_ip":"192.0.2.22","event_type":"Test <operator>","target_host":"Safety sample"}'
        response = self.client.post("/api/logs/ingest", headers=headers,
                                    json={"filename": "sample.json", "content": raw})
        self.assertEqual(response.json()["inserted"], 1, response.text)
        incident = self.client.get("/api/incidents", headers=headers, params={"severity": "Normal"}).json()[0]
        response = self.client.post(f"/api/incidents/{incident['id']}/respond", headers=headers,
                                    json={"status": "Resolved", "advisory": "ufw"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("192.0.2.22", response.json()["guidance"])
        report = self.client.get("/api/reports/export?format=html", headers=headers)
        self.assertIn("&lt;operator&gt;", report.text)
        self.assertNotIn("<operator>", report.text)
        self.assertNotIn("raw_line", self.client.get("/api/reports/export", headers=headers).json()["incidents"][0])
        self.assertIn("incident.respond", {row["event_action"] for row in self.client.get("/api/audit", headers=headers).json()})
        self.assertEqual(self.client.get("/api/reports/export").status_code, 401)

    def test_topology_rename_links_search_comparison_and_reset(self):
        headers = self.sign_in()
        root = "/api/topology"
        host_input = {"name": "Test Host", "ip": "192.0.2.99", "role": "Test"}
        node = self.client.post(f"{root}/hosts", headers=headers, json=host_input).json()
        payload = {"source_host": "Edge Gateway", "target_host": node["name"]}
        new_link = self.client.post(f"{root}/links", headers=headers, json=payload).json()
        self.assertEqual(self.client.put(f"{root}/links/{new_link['id']}", headers=headers,
                                         json={**payload, "friction": 2}).json()["friction"], 2)
        self.assertEqual(self.client.put(f"{root}/hosts/{node['id']}", headers=headers,
                                         json={**host_input, "name": "Survey Host"}).status_code, 200)
        routes = {"start_host": "Edge Gateway", "goal_host": "Survey Host"}
        result = self.client.post("/api/ai/compare", headers=headers, json=routes).json()
        self.assertEqual(len(result["results"]), 4)
        self.assertTrue(all(item["found"] for item in result["results"]))
        self.assertTrue(self.client.post("/api/ai/containment", headers=headers, json=routes).json()["options"][0]["disconnected"])
        self.assertEqual(self.client.delete(f"{root}/hosts/{node['id']}", headers=headers).status_code, 200)
        self.assertFalse(any(item["target_host"] == "Survey Host" for item in self.client.get(f"{root}/links", headers=headers).json()))
        self.assertEqual(self.client.post(f"{root}/reset", headers=headers).status_code, 200)

    def test_audit_regressions_ssh_spoof_double_encoding_and_leap_day(self):
        from backend.log_parser import Detector, _timestamp, parse_line

        spoof = "Dec 17 12:00:01 vps sshd[999]: Invalid user root from 198.51.100.1 from 203.0.113.99 port 54321"
        parsed = parse_line(spoof)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["source_ip"], "203.0.113.99")

        det = Detector()
        double_enc = '198.51.100.44 - - [17/Dec/2026:12:00:00 +0000] "GET /%252e%252e%252fetc/passwd HTTP/1.1" 404 123 "-" "curl/8.0"'
        _, _, event, severity = det.classify(parse_line(double_enc))
        self.assertEqual(event, "Suspicious HTTP Request")
        self.assertEqual(severity, "High Risk")

        leap = _timestamp("Feb 29 12:00:00")
        self.assertEqual((leap.month, leap.day), (2, 29))

    def test_ai_history_activity_and_containment_labels(self):
        headers = self.sign_in()
        cmp_res = self.client.post("/api/ai/compare", headers=headers,
                                   json={"start_host": "Edge Gateway", "goal_host": "Primary Database"})
        self.assertEqual(cmp_res.status_code, 200)
        hist = self.client.get("/api/ai/history", headers=headers)
        self.assertEqual(hist.status_code, 200)
        self.assertGreaterEqual(len(hist.json()), 4)

        cont = self.client.post("/api/ai/containment", headers=headers,
                                json={"start_host": "Edge Gateway", "goal_host": "Primary Database"})
        self.assertEqual(cont.status_code, 200)
        link_opts = [o for o in cont.json()["options"] if o["type"] == "link"]
        self.assertTrue(link_opts and all("->" in o["label"] for o in link_opts))

        act = self.client.get("/api/overview/activity?hours=168", headers=headers)
        self.assertEqual(act.status_code, 200)
        self.assertIsInstance(act.json(), list)

    def test_discover_local_server_upserts_host(self):
        headers = self.sign_in()
        first = self.client.post("/api/topology/discover-local", headers=headers)
        self.assertEqual(first.status_code, 200)
        body = first.json()
        self.assertTrue(body["created"])
        self.assertEqual(body["removed_samples"], 5)
        self.assertTrue(body["host"]["name"])
        self.assertTrue(body["host"]["ip"])
        hosts = self.client.get("/api/topology/hosts", headers=headers).json()["hosts"]
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["ip"], body["host"]["ip"])
        second = self.client.post("/api/topology/discover-local", headers=headers)
        self.assertEqual(second.status_code, 200)
        self.assertFalse(second.json()["created"])
        self.assertEqual(second.json()["removed_samples"], 0)

    def test_ingest_normalizes_non_utc_timestamps_to_utc(self):
        import json
        from datetime import datetime, timezone
        now_local = datetime.now(timezone.utc).isoformat()
        headers = self.sign_in()
        res = self.client.post("/api/logs/ingest", headers=headers, json={
            "filename": "tz.json",
            "content": json.dumps({"source_ip": "198.51.100.77", "timestamp": now_local.replace("+00:00", "+05:00"),
                                   "event_type": "TZ Test"}),
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["inserted"], 1)
        rows = self.client.get("/api/incidents?scope=operations&q=TZ+Test", headers=headers).json()
        self.assertTrue(rows[0]["timestamp"].endswith("+00:00"))
        act = self.client.get("/api/overview/activity?hours=24", headers=headers).json()
        self.assertTrue(any(item["id"] == rows[0]["id"] for item in act))

    def test_extra_parsers_and_custom_log_source_scan(self):
        from backend.log_parser import Detector, parse_line
        import tempfile
        from pathlib import Path

        det = Detector()
        ufw = parse_line("Dec 21 10:00:00 vps kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.20 DST=10.0.0.1 PROTO=TCP DPT=22")
        self.assertEqual(det.classify(ufw)[2:], ("Firewall Denial", "Suspicious"))
        f2b = parse_line("2026-12-21 10:00:01 fail2ban.actions [123]: NOTICE [sshd] Ban 203.0.113.45")
        self.assertEqual(det.classify(f2b)[2:], ("Fail2Ban Block", "High Risk"))
        sudo = parse_line("Dec 21 10:00:02 vps sudo: pam_unix(sudo:auth): authentication failure; user=admin")
        self.assertEqual(det.classify(sudo)[2:], ("Sudo Auth Failure", "High Risk"))

        headers = self.sign_in()
        bad_rel = self.client.post("/api/logs/sources/scan", headers=headers, json={"path": "relative/a.log"})
        self.assertEqual(bad_rel.status_code, 400)
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            log_file = base / "app.log"
            log_file.write_text("", encoding="utf-8")
            txt_file = base / "ignore.txt"
            txt_file.write_text("", encoding="utf-8")
            bad_ext = self.client.post("/api/logs/sources/scan", headers=headers, json={"path": str(txt_file)})
            self.assertEqual(bad_ext.status_code, 400)
            scan_dir = self.client.post("/api/logs/sources/scan", headers=headers, json={"path": str(base)})
            self.assertEqual(scan_dir.status_code, 200)
            self.assertEqual(scan_dir.json()["kind"], "directory")
            self.assertEqual(scan_dir.json()["total_found"], 1)
            listed = self.client.get("/api/logs/sources", headers=headers).json()
            self.assertIn(str(log_file.resolve()), listed["custom_paths"])
            removed = self.client.delete(f"/api/logs/sources?path={str(log_file.resolve())}", headers=headers)
            self.assertEqual(removed.status_code, 200)

    def test_filter_incidents_by_source_log_and_list_log_files(self):
        headers = self.sign_in()
        up_a = self.client.post("/api/logs/ingest", headers=headers, json={
            "filename": "alpha.log",
            "content": "Dec 21 10:00:01 host sshd[1]: Failed password for root from 203.0.113.10 port 22 ssh2\n",
        })
        up_b = self.client.post("/api/logs/ingest", headers=headers, json={
            "filename": "beta.log",
            "content": "Dec 21 10:00:02 host sshd[2]: Failed password for admin from 203.0.113.11 port 22 ssh2\n",
        })
        self.assertEqual(up_a.status_code, 200)
        self.assertEqual(up_b.status_code, 200)

        sources = self.client.get("/api/logs/sources?scope=operations", headers=headers).json()
        by_name = {item["source_log"]: item for item in sources["log_files"]}
        self.assertEqual(by_name["alpha.log"]["count"], 1)
        self.assertEqual(by_name["beta.log"]["count"], 1)

        filtered = self.client.get("/api/incidents?scope=operations&source_log=alpha.log", headers=headers).json()
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["source_log"], "alpha.log")

        sample_sources = self.client.get("/api/logs/sources?scope=sample", headers=headers).json()
        self.assertFalse(any(item["source_log"] == "alpha.log" for item in sample_sources["log_files"]))

    def test_plus_sqli_comment_bypass_burst_dedup_and_advisory_guards(self):
        from backend.log_parser import Detector, parse_line
        from backend.remediation import advisory
        from pathlib import Path
        import tempfile

        det = Detector()
        # + encoded SQLi and inline comment SQLi must be High Risk
        plus_line = parse_line('198.51.100.9 - - [26/Dec/2026:22:10:05 +0000] "GET /search?q=1%27+UNION+SELECT+password HTTP/1.1" 200 100 "-" "Mozilla"')
        self.assertEqual(det.classify(plus_line)[2:], ("Suspicious HTTP Request", "High Risk"))
        comment_line = parse_line('198.51.100.9 - - [26/Dec/2026:22:10:06 +0000] "GET /search?q=UNION/**/SELECT+1 HTTP/1.1" 200 100 "-" "Mozilla"')
        self.assertEqual(det.classify(comment_line)[2:], ("Suspicious HTTP Request", "High Risk"))

        # 15 identical-second 404 lines must still record the escalated Scanner Activity row
        same_line = '203.0.113.55 - - [26/Dec/2026:22:10:05 +0000] "GET /nope HTTP/1.1" 404 12 "-" "curl/8"'
        payload = "\n".join([same_line] * 16)
        with tempfile.TemporaryDirectory() as folder:
            from backend.database import Database
            db = Database(Path(folder) / "burst.db")
            db.initialize()
            summary = Detector().ingest(db, "access.log", payload, "log")
            self.assertEqual(summary["inserted"], 2)
            with db.connect() as conn:
                events = {row[0] for row in conn.execute("SELECT event_type FROM incidents")}
            self.assertIn("Scanner Activity", events)

        # Sudo hostname extraction
        sudo = parse_line("Dec 21 10:00:02 prod-vps-1 sudo: pam_unix(sudo:auth): authentication failure; user=admin")
        self.assertEqual(sudo["target_host"], "prod-vps-1")

        # Advisory quotes netsh name and rejects loopback IPs
        self.assertIn('name="Zega Guard-198.51.100.9"', advisory("netsh", "198.51.100.9"))
        with self.assertRaises(ValueError):
            advisory("ufw", "127.0.0.1")
