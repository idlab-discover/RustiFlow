from pathlib import Path
import unittest

from benchmark import parse_args
from ladder import command, plans


class LadderTest(unittest.TestCase):
    def test_controller(self):
        lab = ['--sender', 's', '--receiver', 'r', '--tx', 'tx', '--rx', 'rx',
               '--workdir', 'lab', '--prime', 'fe80::1']
        names = set()
        for stage, group in plans().items():
            for case in group:
                with self.subTest(stage=stage, case=case):
                    self.assertNotIn(case.label, names)
                    names.add(case.label)
                    args = parse_args(command(case, lab, Path('out'), 'rx')[3:])
                    self.assertEqual(args.verbs_flows, case.tuples)
                    self.assertEqual(args.seconds, case.seconds)
                    self.assertEqual(args.verbs_queues, len(args.rx_cpus))
                    self.assertEqual(args.verbs_session_packets, case.session_packets)
                    self.assertEqual(args.verbs_windows, case.windows)
                    self.assertEqual(args.verbs_tcp_options, case.tcp_options)
                    self.assertEqual(args.csv_visibility_ms, case.visibility_ms)
                    self.assertTrue(args.age_bound and args.wire_samples and args.verbs_empw
                                    and args.require_complete and args.staged_lookup)
                    self.assertEqual(args.projection, 'csv')
                    self.assertEqual(args.refresh_prime_at, 150 if case.seconds == 300 else None)
                    self.assertEqual(args.verbs_tagged, case.profile != 'udp' and 'caida' not in case.size)

    def test_reference_and_extension_change_only_capacity_and_duration(self):
        plan = plans()
        reference = plan["reference"]
        self.assertEqual([t.csv for t in reference], [4096, 12288, 12288, 4096])
        self.assertEqual([(t.tuples, t.seconds) for t in plan["sustain"]],
                         [(n, t) for t in (60, 300, 300) for n in (300000, 600000)])
        for trial in reference + plan["sustain"]:
            self.assertEqual((trial.rate, trial.profile, trial.size), (200, "mixed-sessions", "mix-364"))
            self.assertIsNone(trial.session_packets)
            self.assertIsNone(trial.windows)
            self.assertIsNone(trial.tcp_options)
            self.assertIsNone(trial.visibility_ms)
