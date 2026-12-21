#!/usr/bin/env python3
"""Print reproducible single-direction benchmark.py commands for the 200 Gb/s ladder.

Run the printed commands sequentially on an isolated test link. Check the
summary and PAUSE counters before moving to longer intervals.
CPU IDs are for the two 16-core nodes used here, with SMT siblings 16 apart.
"""
from argparse import ArgumentParser
from dataclasses import dataclass
from pathlib import Path
import shlex

POLLERS = [i for i in range(32) if i % 8 != 7]


@dataclass(frozen=True)
class Trial:
    label: str
    seconds: int = 15
    tuples: int = 300_000
    rate: int = 200
    profile: str = 'mixed-sessions'
    size: str = 'mix-364'
    timeout: int | None = None
    csv: int | None = None
    strides: int | None = None
    session_packets: int | None = None
    windows: str | None = None
    visibility_ms: int | None = None
    tcp_options: str | None = None

    def flags(self):
        big = self.tuples > 300_000
        csv = self.csv or (16_384 if big else 12_288)
        strides = self.strides or (2_097_152 if big else 1_048_576)
        tags = self.profile != 'udp' and self.size not in ('caida-a', 'caida-b')
        args = ['--cpus', ','.join(map(str, range(16))),
                '--rate', str(self.rate), '--seconds', str(self.seconds),
                '--calibration-seconds', str(10 if self.seconds >= 60 else 3), '--repeat', '1',
                '--verbs-flows', str(self.tuples), '--verbs-profile', self.profile,
                '--size', self.size, '--verbs-empw', '--verbs-queues', str(len(POLLERS)),
                '--verbs-striding', f'{strides}x64', '--staged-lookup',
                '--reserve-per-queue', str(24_576 if big else 12_288),
                '--runtime-workers', '2', '--csv-queue-capacity', str(csv), '--separate-aux',
                '--rx-cpus', ','.join(map(str, POLLERS)), '--latency', '--age-bound',
                '--wire-samples', '--require-complete']
        if tags:
            args.append('--verbs-tagged')
        if self.timeout is not None:
            args.extend(['--active-timeout', str(self.timeout)])
        if self.session_packets is not None:
            args.extend(['--verbs-session-packets', str(self.session_packets)])
        if self.windows is not None:
            args.extend(['--verbs-windows', self.windows])
        if self.tcp_options is not None:
            args.extend(['--verbs-tcp-options', self.tcp_options])
        if self.visibility_ms is not None:
            args.extend(['--csv-visibility-ms', str(self.visibility_ms)])
        if self.seconds == 300:
            args.extend(['--refresh-prime-at', '150'])
        return args


def plans():
    sizes = [30, 100, 150, 200, 250, 300]
    rates = [120, 145, 160, 170, 180, 190, 200]
    return {
        'sessions': [Trial(f'session{n}', seconds=t, session_packets=n)
                     for n, t in [(1024, 15), (512, 15), (256, 12), (128, 10), (64, 10)]],
        'windows': [Trial(f'window{w}', windows=w) for w in ('fixed', 'endpoint', 'sliding', 'zero')],
        'options': [Trial(f'options{o}', tcp_options=o) for o in ('none', 'mss', 'timestamp')],
        'visibility': [Trial(f'visible{n}', tuples=n * 1000, visibility_ms=5) for n in (300, 600)],
        'packet-rate': [Trial(f'frame{size}', seconds=10, size=str(size), strides=2_097_152)
                        for size in (364, 320, 300, 280, 256, 220, 200, 172)],
        'reference': [Trial('reference' + letter, csv=n) for letter, n in
                      zip('abcd', [4096, 12_288, 12_288, 4096], strict=True)],
        'tuples': [trial for n in sizes for trial in (
            Trial(f'mixed{n}', tuples=n * 1000),
            Trial(f'udp{n}', tuples=n * 1000, profile='udp', size='364'))],
        'extension': [Trial(f'mixed{n}', tuples=n * 1000) for n in [400, 500, 600]],
        'frames': [Trial('fixed', size='364'), Trial('caidaA', 20, size='caida-a'),
                   Trial('caidaB', 20, size='caida-b'), Trial('mtu', 25, size='mtu'),
                   Trial('streams', profile='mixed-streams')],
        'turnover': [Trial(f'{p}{t}', profile=p, size=s, timeout=t)
                     for t in (3, 1) for p, s in [('udp', '364'), ('mixed-streams', 'mix-364')]],
        'rates': [Trial(f'rate{r}', rate=r) for r in rates],
        'widerates': [Trial(f'wide{r}', 20, 600_000, r) for r in rates],
        'retention': [Trial('retain100', 60, 100_000), Trial('retainUDP', 60, profile='udp', size='364'),
                      Trial('retainUDP300', 300, profile='udp', size='364')],
        'sustain': [Trial(f'full{n}_{duration}{rep}', duration, n * 1000)
                    for duration, rep in [(60, 'a'), (300, 'a'), (300, 'b')] for n in (300, 600)],
    }


def command(trial, lab, out, binary):
    return ['python3', '-B', 'scripts/ethernet/benchmark.py', *lab, '--out', str(out / trial.label),
            '--binary', binary, *trial.flags()]


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=plans())
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--binary', required=True)
    keys = ('sender', 'receiver', 'tx', 'rx', 'workdir', 'prime')
    for key in keys:
        parser.add_argument('--' + key, required=True)
    args = parser.parse_args()
    lab = [part for key in keys for part in ('--' + key, getattr(args, key))]
    for trial in plans()[args.stage]:
        print(shlex.join(command(trial, lab, args.out, args.binary)))
