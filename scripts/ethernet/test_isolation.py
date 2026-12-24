import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from calibrate import check_isolation, send
from gauntlet import run


class IsolationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        (self.base / "test0").mkdir()
        for family in ("ipv4", "ipv6"):
            for name in ("test0", "all"):
                path = self.base / family / "conf" / name
                path.mkdir(parents=True)
                (path / "forwarding").write_text("0\n")
        self.default = [{"dev": "management"}]
        self.local = dict(priority=0, src="all", table="local")
        self.main = dict(priority=32766, src="all", table="main")
        self.drop = dict(priority=200, src="all", iif="test0", action="blackhole",
                         dst="198.18.0.0", dstlen=15)
        self.rules = [self.local, self.main]

    def probe(self):
        def read(cmd, text):
            self.assertTrue(text)
            self.assertIn(cmd[2], ("-4", "-6"))
            self.assertEqual(cmd[:2], ["ip", "-j"])
            if cmd[3:] == ["route", "show", "table", "all", "default"]:
                return json.dumps(self.default)
            self.assertEqual(cmd[3:], ["rule", "show"])
            return json.dumps(self.rules)
        with patch("gauntlet.subprocess.check_output", side_effect=read):
            return check_isolation("test0", net=self.base, sysctl=self.base)

    def test_standalone_no_forwarding(self):
        self.assertEqual(self.probe(), dict(ipv4="off", ipv6="off"))

    @patch("calibrate.send_verbs")
    @patch("calibrate.check_isolation", return_value=dict(ipv4="off", ipv6="off"))
    def test_worker_rechecks_controller_evidence(self, check, transmit):
        case = dict(tx="test0", verbs_flows=1)
        for stale in (None, dict(ipv4="blackhole", ipv6="off")):
            with self.assertRaisesRegex(ValueError, "isolation"):
                send(dict(case, tx_isolation=stale))
        transmit.assert_not_called()
        current = dict(case, tx_isolation=check.return_value)
        self.assertIs(send(current), transmit.return_value)
        transmit.assert_called_once_with(current)

    def test_local_checks_both_ports_before_configuring_pktgen(self):
        opts = SimpleNamespace(tx="test0", rx="test1", rate=1, cpus="0")
        (self.base / "test1").mkdir()
        for port in (opts.tx, opts.rx):
            for name, value in (("type", 1), ("carrier", 1), ("speed", 1000)):
                (self.base / port / name).write_text(str(value))
        with patch("gauntlet.NET", self.base), patch("gauntlet.PG", self.base), \
                patch("gauntlet.check_isolation",
                      side_effect=[{}, ValueError("forwarding")]) as check:
            with self.assertRaisesRegex(ValueError, "forwarding"):
                run(opts)
        self.assertEqual(check.call_args_list, [call("test0"), call("test1")])

    def test_refuse_master_and_default_devices(self):
        for route in [dict(dev="test0"), dict(nexthops=[dict(dev="test0")]), dict(nhid=5)]:
            self.default = [route]
            with self.subTest(route=route), self.assertRaisesRegex(ValueError, "default"):
                self.probe()
        self.default = []
        (self.base / "test0/master").symlink_to(self.base)
        with self.assertRaisesRegex(ValueError, "master"):
            self.probe()

    def test_forwarding_must_be_guarded_before_any_usable_route(self):
        (self.base / "ipv4/conf/test0/forwarding").write_text("1")
        for rule in [None, dict(iif="test1"), dict(src="10.0.0.0", srclen=8), dict(fwmark=1),
                     dict(dstlen=16), dict(action="unicast"), dict(not_=True), dict(priority=32766)]:
            self.rules = [self.local] + ([] if rule is None else [dict(self.drop, **rule)]) + [self.main]
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, "test0.*198.18.0.0/15"):
                self.probe()
        self.rules = [self.local, self.main, dict(self.drop, priority=33000)]
        with self.assertRaisesRegex(ValueError, "forwarding"):
            self.probe()
        self.rules = [self.local, dict(self.drop, iif="test1", priority=199), self.drop, self.main]
        self.assertEqual(self.probe(), dict(ipv4="blackhole", ipv6="off"))

    def test_global_ipv6_forwarding_and_missing_evidence(self):
        (self.base / "ipv6/conf/all/forwarding").write_text("1")
        with self.assertRaisesRegex(ValueError, "test0.*2001:db8::/32"):
            self.probe()
        self.rules.insert(1, dict(self.drop, dst="2001:db8::", dstlen=32))
        self.assertEqual(self.probe(), dict(ipv4="off", ipv6="blackhole"))
        (self.base / "ipv4/conf/test0/forwarding").unlink()
        with self.assertRaises(FileNotFoundError):
            self.probe()


if __name__ == "__main__":
    unittest.main()
