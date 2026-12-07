import os
import sys
import unittest
from fastapi.testclient import TestClient

# Ensure app directory is on path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__) + "/.."))

from app.main import app
from app.database import SessionLocal
from app.models.security_event import SecurityEvent
from app.reports.pdf_generator import PDFReportGenerator
from app.services.statistics_service import StatisticsService

client = TestClient(app)

class TestRealTimeAPISecurity(unittest.TestCase):

    def test_01_normal_request(self):
        """Test normal API GET request with browser/curl user-agent is ALLOWED (200 OK) with LOW risk score."""
        response = client.get("/data", headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data.get("data"), "Sensitive API response 🔐")
        self.assertEqual(data.get("classification"), "ALLOW")
        self.assertIn("x-request-id", response.headers)

    def test_02_curl_normal_request(self):
        """Test normal curl request is ALLOWED and NOT misclassified as a bot or attack."""
        response = client.get("/data", headers={"User-Agent": "curl/7.88.1"})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data.get("classification"), "ALLOW")

    def test_03_sql_injection_attack(self):
        """Test SQL Injection request is BLOCKED (403 Forbidden)."""
        response = client.get("/data?id=1' OR '1'='1' --", headers={"User-Agent": "Mozilla/5.0"})
        self.assertEqual(response.status_code, 403)
        data = response.json()
        self.assertEqual(data.get("action"), "BLOCK")
        self.assertEqual(data.get("attack_type"), "SQL_INJECTION")
        self.assertGreaterEqual(data.get("risk_score"), 60)

    def test_04_xss_attack(self):
        """Test XSS Payload request is BLOCKED (403 Forbidden)."""
        response = client.get("/data?search=<script>alert('xss')</script>", headers={"User-Agent": "Mozilla/5.0"})
        self.assertEqual(response.status_code, 403)
        data = response.json()
        self.assertEqual(data.get("action"), "BLOCK")
        self.assertEqual(data.get("attack_type"), "XSS")

    def test_05_path_traversal_attack(self):
        """Test Path Traversal request is BLOCKED (403 Forbidden)."""
        response = client.get("/data?file=../../../../etc/passwd", headers={"User-Agent": "Mozilla/5.0"})
        self.assertEqual(response.status_code, 403)
        data = response.json()
        self.assertEqual(data.get("action"), "BLOCK")
        self.assertEqual(data.get("attack_type"), "PATH_TRAVERSAL")

    def test_06_command_injection_attack(self):
        """Test Command Injection request is BLOCKED (403 Forbidden)."""
        response = client.get("/data?cmd=cat /etc/passwd; id", headers={"User-Agent": "Mozilla/5.0"})
        self.assertEqual(response.status_code, 403)
        data = response.json()
        self.assertEqual(data.get("action"), "BLOCK")
        self.assertEqual(data.get("attack_type"), "COMMAND_INJECTION")

    def test_07_malicious_scanner_bot(self):
        """Test malicious scanner bot UA (sqlmap) is BLOCKED (403 Forbidden)."""
        response = client.get("/data", headers={"User-Agent": "sqlmap/1.5.2#stable"})
        self.assertEqual(response.status_code, 403)
        data = response.json()
        self.assertEqual(data.get("action"), "BLOCK")
        self.assertEqual(data.get("attack_type"), "BOT")

    def test_08_brute_force_login(self):
        """Test brute force failed logins trigger BRUTE_FORCE detection."""
        ip_hdr = {"x-forwarded-for": "198.51.100.22"}
        for i in range(5):
            res = client.post("/login", data={"username": "admin", "password": f"wrong_{i}"}, headers=ip_hdr)
            self.assertEqual(res.status_code, 401)
        
        # 6th request should trigger brute force flag
        check_res = client.get("/data", headers=ip_hdr)
        data = check_res.json()
        self.assertIn(check_res.status_code, [403, 429])
        self.assertEqual(data.get("attack_type"), "BRUTE_FORCE")

    def test_09_database_logging_and_stats_api(self):
        """Test live database logging and stats API telemetry."""
        db = SessionLocal()
        try:
            event_count = db.query(SecurityEvent).count()
            self.assertGreater(event_count, 0)
        finally:
            db.close()

        stats_res = client.get("/stats")
        self.assertEqual(stats_res.status_code, 200)
        stats = stats_res.json()
        self.assertGreater(stats.get("total_requests", 0), 0)
        self.assertIn("attack_types", stats)

    def test_10_pdf_report_generation(self):
        """Test executive PDF report generation directly from live stats & events."""
        db = SessionLocal()
        try:
            svc = StatisticsService(db)
            stats = svc.get_dashboard_stats()
            events = [e.to_dict() for e in db.query(SecurityEvent).all()]
            pdf_gen = PDFReportGenerator()
            pdf_bytes = pdf_gen.generate_pdf(stats, events)
            self.assertTrue(len(pdf_bytes) > 500)
            self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        finally:
            db.close()

if __name__ == "__main__":
    unittest.main()
