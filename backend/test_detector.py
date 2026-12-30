import unittest
from unittest.mock import patch, Mock

from detector import analyze_url, check_threat_feeds
from outcomes import build_outcome
from url_guard import validate_public_url


class TestUrlGuard(unittest.TestCase):
    def test_blocks_private_ip(self):
        allowed, _ = validate_public_url("http://127.0.0.1/admin")
        self.assertFalse(allowed)

    def test_blocks_metadata_ip(self):
        allowed, _ = validate_public_url("http://169.254.169.254/latest/meta-data/")
        self.assertFalse(allowed)

    def test_blocks_localhost(self):
        allowed, _ = validate_public_url("http://localhost:8000/")
        self.assertFalse(allowed)

    def test_blocks_embedded_credentials(self):
        allowed, _ = validate_public_url("http://login.bank-alert.com@malicious-redirect.test/auth")
        self.assertFalse(allowed)

    def test_blocks_nonstandard_port(self):
        allowed, _ = validate_public_url("https://example.com:8443/")
        self.assertFalse(allowed)

    def test_blocks_non_http_scheme(self):
        allowed, _ = validate_public_url("ftp://example.com")
        self.assertFalse(allowed)

    def test_blocks_overlong_url(self):
        allowed, _ = validate_public_url("https://example.com/" + "a" * 3000)
        self.assertFalse(allowed)


class TestAnalyzeBlocked(unittest.TestCase):
    def test_private_ip_is_high_risk_without_fetch(self):
        result = analyze_url("http://127.0.0.1/admin")
        self.assertEqual(result["verdict"], "High Risk")
        self.assertEqual(result["risk_score"], 100)


class TestThreatFeeds(unittest.TestCase):
    @patch("detector.VIRUSTOTAL_KEY", None)
    @patch("detector.SAFE_BROWSING_KEY", "test-key")
    @patch("detector.requests.post")
    def test_google_safe_browsing_match(self, mock_post):
        mock_post.return_value = Mock(
            status_code=200,
            json=lambda: {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]},
        )

        score, reasons = check_threat_feeds("https://testsafebrowsing.appspot.com/s/phishing.html")

        self.assertEqual(score, 85)
        self.assertIn("Google Safe Browsing", reasons[0])
        endpoint = mock_post.call_args.args[0]
        self.assertIn("safebrowsing.googleapis.com/v4/threatMatches:find", endpoint)
        self.assertTrue(endpoint.endswith("?key=test-key"))

    @patch("detector.VIRUSTOTAL_KEY", "test-key")
    @patch("detector.SAFE_BROWSING_KEY", None)
    @patch("detector.requests.get")
    def test_virustotal_endpoint_uses_api_v3_url(self, mock_get):
        mock_get.return_value = Mock(
            status_code=200,
            json=lambda: {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}},
        )

        score, reasons = check_threat_feeds("https://example.com")

        self.assertEqual(score, 50)
        self.assertIn("VirusTotal", reasons[0])
        endpoint = mock_get.call_args.args[0]
        self.assertTrue(endpoint.startswith("https://www.virustotal.com/api/v3/urls/"))


class TestOutcomes(unittest.TestCase):
    def test_safe_outcome_has_no_false_signals(self):
        outcome = build_outcome({
            "verdict": "Safe",
            "risk_score": 0,
            "domain": "example.com",
            "reasons": ["Passed all heuristic, DNS, SSL, and threat-feed checks."],
        })
        self.assertEqual(outcome["key_signals"], [])
        self.assertIn("100% safe", outcome["what_could_happen"])

    def test_high_risk_password_signal(self):
        outcome = build_outcome({
            "verdict": "High Risk",
            "risk_score": 85,
            "domain": "paypa1-secure.xyz",
            "reasons": [
                "Possible impersonation of paypal",
                "Page contains a password input field (credential-harvesting risk).",
            ],
        })
        self.assertTrue(any("password" in s for s in outcome["key_signals"]))
        self.assertIn("Do not open", outcome["recommended_action"])

    def test_blocked_credentials_no_false_password_signal(self):
        outcome = build_outcome({
            "verdict": "High Risk",
            "risk_score": 100,
            "domain": "malicious-redirect.test",
            "reasons": ["Blocked for safety: Links with embedded usernames or passwords are blocked."],
        })
        self.assertFalse(any("asks for a password" in s for s in outcome["key_signals"]))


if __name__ == "__main__":
    unittest.main()
