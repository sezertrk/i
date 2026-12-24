# -*- coding: utf-8 -*-
"""iett_tarama modülü için birim testleri (unittest, bağımlılıksız)."""

import socket
import threading
import unittest

import iett_tarama as t


class TestParseTargets(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(t.parse_targets("10.0.0.5"), ["10.0.0.5"])

    def test_range(self):
        self.assertEqual(
            t.parse_targets("192.168.1.1-192.168.1.3"),
            ["192.168.1.1", "192.168.1.2", "192.168.1.3"],
        )

    def test_cidr(self):
        ips = t.parse_targets("10.0.0.0/30")  # .1 ve .2 host
        self.assertEqual(ips, ["10.0.0.1", "10.0.0.2"])

    def test_dedupe_and_order(self):
        ips = t.parse_targets("10.0.0.2,10.0.0.1,10.0.0.2")
        self.assertEqual(ips, ["10.0.0.2", "10.0.0.1"])

    def test_invalid(self):
        with self.assertRaises(ValueError):
            t.parse_targets("999.1.1.1")
        with self.assertRaises(ValueError):
            t.parse_targets("10.0.0.5-10.0.0.1")  # ters aralık


class TestParsePorts(unittest.TestCase):
    def test_list(self):
        self.assertEqual(t.parse_ports("443,22,80"), [22, 80, 443])

    def test_range(self):
        self.assertEqual(t.parse_ports("20-24"), [20, 21, 22, 23, 24])

    def test_mixed(self):
        self.assertEqual(t.parse_ports("22,80-82"), [22, 80, 81, 82])

    def test_invalid(self):
        for bad in ("0", "70000", "100-50"):
            with self.assertRaises(ValueError):
                t.parse_ports(bad)


class TestScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Yerel test sunucusu: rastgele portta dinleyen TCP socket
        cls.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.server.bind(("127.0.0.1", 0))
        cls.port = cls.server.getsockname()[1]
        cls.server.listen(5)
        cls.stop = threading.Event()

        def accept_loop():
            cls.server.settimeout(0.2)
            while not cls.stop.is_set():
                try:
                    conn, _ = cls.server.accept()
                    conn.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        cls.thread = threading.Thread(target=accept_loop, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.stop.set()
        cls.thread.join(timeout=2)
        cls.server.close()

    def test_open_port_detected(self):
        r = t.scan_port("127.0.0.1", self.port, timeout=2)
        self.assertIsNotNone(r)
        self.assertEqual(r[0], self.port)

    def test_closed_port(self):
        # Dinlenmeyen yüksek port kapalı olmalı
        closed = self.port + 1 if self.port < 65535 else self.port - 1
        s = socket.socket()
        try:
            # Portun boş olduğundan emin olmak için bağlanmayı dene
            s.connect(("127.0.0.1", closed))
            s.close()
        except OSError:
            pass
        self.assertIsNone(t.scan_port("127.0.0.1", closed, timeout=0.5))

    def test_scan_host(self):
        res = t.scan_host("127.0.0.1", [self.port, 60099], timeout=2)
        self.assertTrue(res.alive)
        self.assertIn(self.port, [p for p, _ in res.open_ports])
        self.assertGreaterEqual(res.scan_time, 0)

    def test_main_end_to_end(self):
        import os, tempfile
        out = tempfile.mktemp(suffix=".csv")
        rc = t.main(["--targets", "127.0.0.1", "--ports", str(self.port), "-o", out])
        self.assertEqual(rc, 0)
        with open(out, encoding="utf-8-sig") as f:
            content = f.read()
        self.assertIn("127.0.0.1", content)
        self.assertIn(str(self.port), content)
        os.remove(out)

    def test_main_bad_input(self):
        self.assertEqual(t.main(["--targets", "bogus-ip"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
