import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import tls_scope as tls


def u(value, n=2):
    return value.to_bytes(n, "big")


def vec(data, n=2):
    return u(len(data), n) + data


def ext(kind, data):
    return u(kind) + vec(data)


def trace(direction, kind, body):
    full = u(kind, 1) + vec(body, 3)
    lines = [full[i:i + 16].hex(" ") for i in range(0, len(full), 16)]
    return direction + f" TLS 1.3, Handshake [length {len(full):04x}], fixture\n    " + (
        "\n    ".join(lines)
    ) + "\n"


def example_transcript(group=4588):
    prefix = u(0x0303) + b"\0" * 32 + vec(b"", 1)
    offer = prefix + vec(u(0x1302) + u(0x1301)) + vec(b"\0", 1) + vec(
        ext(43, vec(u(0x0304) + u(0x0303), 1)) + ext(10, vec(u(4588) + u(29)))
        + ext(13, vec(u(0x0804) + u(0x0403))) + ext(16, vec(vec(b"h2", 1)))
    )
    tail = vec(b"", 1) + u(0x1301) + b"\0"
    hrr = u(0x0303) + tls.HRR_RANDOM + tail + vec(ext(43, u(0x0304)) + ext(51, u(group)))
    server = prefix + u(0x1301) + b"\0" + vec(
        ext(43, u(0x0304)) + ext(51, u(group) + vec(b"\0" * 64))
    )
    return (
        trace(">>>", 1, offer) + trace("<<<", 2, hrr) + trace(">>>", 1, offer)
        + trace("<<<", 2, server)
        + trace("<<<", 8, vec(ext(16, vec(vec(b"h2", 1)))))
        + trace("<<<", 15, u(0x0804) + vec(b"\0" * 32))
        + trace("<<<", 20, b"\0" * 32) + "Verify return code: 0 (ok)\n"
    )


class OfflineTests(unittest.TestCase):
    def test_hybrid_and_retry(self):
        offers, selected, retry, finished, errors = tls.parse_trace(example_transcript())
        self.assertEqual(len(offers), 2)
        self.assertEqual(offers[0]["groups"], [4588, 29])
        self.assertEqual(offers[0]["versions"], [0x0304, 0x0303])
        self.assertEqual(offers[0]["alpn"], ["h2"])
        self.assertEqual(selected, dict(version=0x0304, suite=0x1301, group=4588,
                                        signature=0x0804, alpn="h2"))
        self.assertTrue(retry and finished)
        self.assertFalse(errors)

    def test_hrr_is_not_a_completed_handshake(self):
        hello = u(0x0303) + tls.HRR_RANDOM + vec(b"", 1) + u(0x1301) + b"\0" + vec(
            ext(43, u(0x0304)) + ext(51, u(4588))
        )
        self.assertEqual(tls.parse_trace(trace("<<<", 2, hello))[1:4], (None, True, False))

    def test_malformed_trace(self):
        _, _, _, _, errors = tls.parse_trace(trace(">>>", 1, b"\x03"))
        self.assertTrue(errors)
        self.assertEqual(list(tls.messages(">>> TLS 1.3, RecordHeader [length 0005]\n    00")),
                         [])

    def test_targets(self):
        cases = {"https://ExAmple.com:444/foo?x=1": "example.com:444",
                 "::1": "[::1]:443", "[::1]:444": "[::1]:444",
                 "café.example": "xn--caf-dma.example:443", "127.0.0.1": "127.0.0.1:443"}
        for name, result in cases.items():
            self.assertEqual(tls.target(name)[1], result)
        for value in ("http://example.com", "https://user@example.com", "-host",
                      "example.com:0", "[::1]:70000", "https://[fe80::1%25eth0]"):
            with self.assertRaises(tls.argparse.ArgumentTypeError):
                tls.target(value)

    def test_pq_classification_and_unknown(self):
        for group, text in ((4588, "hybride"), (513, "ML-KEM seul"), (29, "pas d'echange"),
                            (25497, "obsolete"), (65535, "indetermine"), (None, "indetermine")):
            self.assertIn(text, tls.pq_status(0x0304, group))
        self.assertEqual(tls.label(0x7A7A, {}), "GREASE (0x7A7A)")

    def test_verified_report_and_ascii(self):
        good = subprocess.CompletedProcess([], 0, example_transcript(), "")
        with patch.object(tls, "run", return_value=good):
            result = tls.handshake("openssl", tls.target("example.com"), 2, tls.TLS13,
                                   details=True)
        self.assertTrue(result["certificate_verified"])
        self.assertEqual(result["group"], "X25519MLKEM768")
        self.assertEqual(result["hkdf_hash"], "SHA256")
        data = {"target": "example.com", "openssl": "OpenSSL 3.5",
                "negotiated": result, "comparisons": []}
        plain = tls.render(data, width=76)
        colored = tls.render(data, width=76, color=True)
        self.assertIn("[OK]  TLS 1.3 / Certificat verifie", plain)
        self.assertIn("PQC  Echange de cles post-quantique hybride", plain)
        self.assertTrue(plain.isascii())
        self.assertNotIn("\x1b", plain)
        self.assertIn("\x1b[1;35m", colored)
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", colored), plain)
        for width in (24, 40, 76, 120):
            self.assertLessEqual(max(map(len, tls.render(data, width=width).splitlines())), width)

    def test_color_precedence(self):
        tty, redirect = Mock(), Mock()
        tty.isatty.return_value = True
        redirect.isatty.return_value = False
        self.assertTrue(tls.color_enabled("auto", tty, {}))
        self.assertFalse(tls.color_enabled("auto", redirect, {}))
        self.assertFalse(tls.color_enabled("auto", tty, {"NO_COLOR": "1"}))
        self.assertFalse(tls.color_enabled("auto", tty, {"TERM": "dumb"}))
        self.assertTrue(tls.color_enabled("always", redirect, {"NO_COLOR": "1"}))
        self.assertFalse(tls.color_enabled("never", tty, {}))

    def test_json_is_never_decorated(self):
        failed = {"ok": False, "error": "negociation echouee"}
        version = subprocess.CompletedProcess([], 0, "OpenSSL 3.5.0", "")
        with patch.object(tls.shutil, "which", return_value="/usr/bin/openssl"), \
                patch.object(tls, "run", return_value=version), \
                patch.object(tls, "suite_names", return_value={}), \
                patch.object(tls, "handshake", return_value=failed), \
                patch("builtins.print") as output:
            self.assertEqual(tls.main(["example.com", "--json", "--color", "always"]), 1)
        payload, = output.call_args.args
        self.assertNotIn("\x1b", payload)
        self.assertEqual(json.loads(payload)["negotiated"], failed)

    def test_failure_diagnostic_is_sanitized_and_wrapped(self):
        data = {"target": "example.com", "openssl": "OpenSSL 3.5",
                "negotiated": {"ok": False, "error": "\x1b[31m" + "x" * 100},
                "comparisons": []}
        plain = tls.render(data, width=32)
        self.assertIn("[ECHEC]", plain)
        self.assertNotIn("\x1b", plain)
        self.assertLessEqual(max(map(len, plain.splitlines())), 32)

    def test_verify_failure_never_reports_success(self):
        for status, output in ((0, example_transcript().replace("Verify return code", "other")),
                               (1, example_transcript()), (0, "")):
            with patch.object(tls, "run", return_value=subprocess.CompletedProcess(
                    [], status, output, "verify error:certificate failure")):
                self.assertFalse(tls.handshake("openssl", tls.target("example.com"), 2,
                                               tls.TLS13)["ok"])

    def test_actual_client_hello_generated_by_ssl_without_a_socket(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["h2", "http/1.1"])
        outbound = ssl.MemoryBIO()
        session = context.wrap_bio(ssl.MemoryBIO(), outbound, server_hostname="example.com")
        with self.assertRaises(ssl.SSLWantReadError):
            session.do_handshake()
        data = outbound.read()
        self.assertEqual(data[0], 22)  # handshake record
        messages = list(tls.messages(trace(">>>", data[5], data[9:])))
        self.assertEqual(len(messages), 1)
        offer = tls.client_hello(messages[0][2])
        self.assertEqual(offer["alpn"], ["h2", "http/1.1"])
        self.assertIn(0x0303, offer["versions"])
        self.assertTrue(offer["suites"])


class LocalIntegrationTests(unittest.TestCase):
    def test_openssl_server_and_certificate_validation(self):
        exe = shutil.which(os.environ.get("TLS_SCOPE_OPENSSL", "openssl"))
        if not exe or not tls.run(exe, ["version"], 2).stdout.startswith(("OpenSSL 3.", "OpenSSL 4.")):
            self.skipTest("local test requires OpenSSL 3.x or 4.x")
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
        except OSError as error:
            self.skipTest(f"loopback unavailable: {error}")
        with tempfile.TemporaryDirectory() as working:
            cert, key = str(Path(working) / "cert.pem"), str(Path(working) / "key.pem")
            subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                            "-days", "1", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            server = subprocess.Popen([exe, "s_server", "-accept", f"127.0.0.1:{port}", "-www",
                                       "-cert", cert, "-key", key, "-alpn", "h2"],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True)
            try:
                # Wait until the temporary server starts accepting connections.
                for _ in range(20):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                else:
                    self.fail("s_server did not accept loopback connections")
                addr = tls.target(f"127.0.0.1:{port}")
                suites = tls.suite_names(exe, 3)
                for proto, expected in (("-tls1_2", "TLS 1.2"), ("-tls1_3", "TLS 1.3")):
                    info = tls.handshake(exe, addr, 3, suites, cert, (proto,), details=True)
                    self.assertTrue(info["ok"], info)
                    self.assertEqual(info["version"], expected)
                    self.assertEqual(info["alpn"], "h2")
                    self.assertTrue(info["certificate"]["sha256"])
                    self.assertTrue(info["client_hellos"])
                self.assertFalse(tls.handshake(exe, addr, 3, suites)["ok"])
            finally:
                server.terminate()
                server.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
