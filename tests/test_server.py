"""Tests that contact nothing. python3 -m unittest discover tests"""

import html
import importlib.util
import os
import re
import ssl
import unittest
from unittest.mock import MagicMock, patch

SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "mcp-server", "mcp_security_server.py")
spec = importlib.util.spec_from_file_location("mcp_security_server", SERVER)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

CERTIFICATE = {
    "subject": ((("commonName", "shop.example"),),),
    "issuer": ((("organizationName", "Example"),), (("commonName", "Example CA"),)),
    "notBefore": "Dec  4 12:00:00 2026 GMT", "notAfter": "Mar  4 12:00:00 2027 GMT", "serialNumber": "0A",
}
REDIS = {"port": 6379, "service": "Redis"}


def tls(reason=None):
    """What vuln_ssl says of a server whose certificate is trusted, or is refused for a reason"""
    context = MagicMock(verify_mode=ssl.CERT_REQUIRED)

    def wrap(sock, server_hostname):
        if reason and context.verify_mode != ssl.CERT_NONE:
            error = ssl.SSLCertVerificationError()
            error.verify_message = reason
            raise error
        connection = MagicMock()
        connection.version.return_value = "TLSv1.3"
        connection.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        # an untrusted certificate comes back empty, as it does from Python itself
        connection.getpeercert.return_value = {} if context.verify_mode == ssl.CERT_NONE else CERTIFICATE
        return MagicMock(__enter__=lambda _: connection, __exit__=lambda *_: False)
    context.wrap_socket.side_effect = wrap
    with patch.object(server.ssl, "create_default_context", return_value=context), \
            patch.object(server.socket, "create_connection", return_value=MagicMock()):
        return server.vuln_ssl("shop.example")


class Certificate(unittest.TestCase):
    def test_a_trusted_one_is_returned(self):
        answer = tls()
        self.assertEqual(answer["issues"], [])
        self.assertEqual(answer["certificate"]["subject"], "commonName=shop.example")
        self.assertEqual(answer["certificate"]["issuer"], "organizationName=Example, commonName=Example CA")
        self.assertEqual(answer["certificate"]["notAfter"], "Mar  4 12:00:00 2027 GMT")

    def test_the_reason_is_given_when_it_is_not_trusted(self):
        answer = tls("certificate has expired")
        self.assertEqual(answer["issues"], [{"severity": "HIGH", "finding": "The certificate is not trusted: certificate has expired"}])
        self.assertEqual((answer["protocol"], answer["certificate"]), ("TLSv1.3", {}))


class Paths(unittest.TestCase):
    def test_no_findings_no_risk(self):
        self.assertEqual(server.exploit_chain({})["highest_risk"], "NONE")

    def test_the_highest_of_the_paths(self):
        self.assertEqual(server.exploit_chain({"open_ports": [{"port": 443, "service": "HTTPS"}]})["highest_risk"], "HIGH")
        self.assertEqual(server.exploit_chain({"open_ports": [REDIS]})["highest_risk"], "CRITICAL")


class Page(unittest.TestCase):
    def test_it_prints_what_the_server_says(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(SERVER))), "docs", "index.html"), encoding="utf-8") as f:
            page = html.unescape(re.sub(r"<[^>]+>", "", f.read()))
        exposed = server.exploit_chain({"open_ports": [REDIS]})["attack_chains"][0]
        report = server.generate_report("shop.example", {"open_ports": [REDIS]})
        for text in [exposed["name"], exposed["mitre"], *exposed["steps"], report["title"], report["tool"], *report["recommendations"][:2]]:
            self.assertIn(f'"{text}"', page)


class Rating(unittest.TestCase):
    def rate(self, **findings):
        return server.generate_report("shop.example", findings)["risk_rating"]

    def test_an_exposed_service_counts(self):
        self.assertEqual(self.rate(open_ports=[REDIS], header_issues=[]), "CRITICAL")
        self.assertEqual(self.rate(open_ports=[{"port": 443, "service": "HTTPS"}]), "LOW")

    def test_every_list_counts(self):
        high = {"severity": "HIGH", "finding": "x"}
        self.assertEqual(self.rate(issues=[high]), "MEDIUM")
        self.assertEqual(self.rate(issues=[high], header_issues=[high], ssl_issues=[high]), "HIGH")
        self.assertEqual(self.rate(ssl_issues=[{"severity": "CRITICAL", "finding": "x"}]), "CRITICAL")

    def test_nothing_given_is_not_a_low_risk(self):
        self.assertEqual(self.rate(), "UNKNOWN")

    def test_the_summary_counts_in_words(self):
        high = {"severity": "HIGH", "finding": "x"}
        one = server.generate_report("shop.example", {"issues": [high], "open_ports": [REDIS]})["executive_summary"]
        self.assertTrue(one.startswith("1 finding on shop.example, 0 critical and 1 high, and 1 service open"), one)
        two = server.generate_report("shop.example", {"issues": [high, high]})["executive_summary"]
        self.assertTrue(two.startswith("2 findings on shop.example, 0 critical and 2 high, and 0 services open"), two)


if __name__ == "__main__":
    unittest.main()
