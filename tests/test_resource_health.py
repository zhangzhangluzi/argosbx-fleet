import json
from pathlib import Path
import tempfile
import unittest

import resource_health as health


class ResourceHealthTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.proc = root / 'proc'
        self.state = root / 'state/last.json'
        (self.proc / 'pressure').mkdir(parents=True)
        (self.proc / 'sys/kernel/random').mkdir(parents=True)
        self.snapshot()

    def snapshot(self, index=0, *, available=175, total=566, steal=0, oom=8, some=0, full=0,
                 boot='private-boot', gap=0):
        (self.proc / 'sys/kernel/random/boot_id').write_text(boot)
        (self.proc / 'uptime').write_text(f'{600 + index * 300 + gap}.25 0.0\n')
        (self.proc / 'meminfo').write_text(
            f'MemTotal: {total * 1024} kB\nMemFree: 12 kB\nMemAvailable: {available * 1024} kB\n')
        (self.proc / 'vmstat').write_text(f'oom_kill {oom}\n')
        (self.proc / 'pressure/memory').write_text(
            f'some avg10=100 avg60=100 avg300={some} total=300\nfull avg300={full} total=200\n')
        # Each sample adds 100 total ticks. Large guest values must not be double-counted.
        (self.proc / 'stat').write_text(
            f'cpu  {100 + index*100 - steal} 0 0 0 0 0 0 {steal} {index*300} 0\ncpu0 0\n')

    def run_sample(self, index, **kwargs):
        self.snapshot(index, **kwargs)
        return health.run(self.proc, self.state)

    def test_observe_is_stateless_and_first_counters_are_unknown(self):
        result = health.run(self.proc, self.state, observe=True)
        self.assertFalse(self.state.parent.exists())
        self.assertIsNone(result['cpu_steal_percent'])
        self.assertIsNone(result['oom_kill_delta'])
        self.assertEqual(result['available_mib'], 175)
        self.assertNotIn('private-boot', json.dumps(result))
        self.assertEqual(result['alerts'], [])

    def test_three_sustained_samples_two_recovery_samples_and_no_repeated_alert(self):
        self.run_sample(0)
        for index in (1, 2, 3, 4):
            report = self.run_sample(index, available=84, steal=10*index, some=10)
            self.assertEqual(report['cpu_steal_percent'], 10)
            expected = {'low_memory', 'memory_pressure', 'cpu_steal'} if index == 3 else set()
            self.assertEqual(set(report['alerts']), expected)
        self.assertEqual(report['level'], 'warning')
        self.assertEqual(self.run_sample(5, steal=40)['recovered'], [])
        normal = self.run_sample(6, steal=40)
        self.assertEqual(set(normal['recovered']), {'low_memory', 'memory_pressure', 'cpu_steal'})
        self.assertTrue(normal['steal_warning'])
        self.assertEqual(normal['active'], [])
        self.assertEqual(self.run_sample(7, steal=40)['level'], 'warning')
        self.assertEqual(self.run_sample(8, steal=40)['level'], 'info')
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_rolling_warning_with_intermittent_steal(self):
        self.run_sample(0)
        for i in range(1,7):
            row = self.run_sample(i, steal=11*(i//2))
            self.assertEqual(row['steal_warning_started'],i==6)
            self.assertFalse(row['active'])
        self.assertEqual(row['level'],'warning')
        self.assertFalse(self.run_sample(8,steal=38)['steal_warning'])

    def test_absolute_memory_floor_full_pressure_and_immediate_oom(self):
        self.run_sample(0)
        first = self.run_sample(1, available=63, total=256, full=2, oom=10)
        self.assertEqual(first['alerts'], ['oom_kill'])
        self.assertEqual(first['oom_kill_delta'], 2)
        self.run_sample(2, available=63, total=256, full=2, oom=10)
        result = self.run_sample(3, available=63, total=256, full=2, oom=10)
        self.assertEqual(set(result['alerts']), {'low_memory', 'memory_pressure'})
        self.assertEqual(result['recovered'], ['oom_kill'])
        for index in (4, 5):
            self.snapshot(index, oom=10)
            (self.proc / 'pressure/memory').unlink()
            (self.proc / 'vmstat').unlink()
            result = health.run(self.proc, self.state)
        self.assertIn('memory_pressure', result['unknown'])
        self.assertIn('oom_kill', result['unknown'])
        self.assertEqual(result['active'], ['memory_pressure'])

    def test_missed_samples_counter_reset_and_reboot_break_streaks(self):
        self.run_sample(0, available=45)
        self.run_sample(1, available=45, steal=35)
        gap = self.run_sample(3, available=45, steal=180)
        self.assertEqual(gap['alerts'], [])
        self.assertIsNone(gap['cpu_steal_percent'])
        reset = self.run_sample(4, available=45, steal=0, oom=0)
        self.assertIsNone(reset['cpu_steal_percent'])
        self.assertIsNone(reset['oom_kill_delta'])
        fresh = self.run_sample(5, available=45, boot='different-boot', oom=11)
        self.assertIsNone(fresh['cpu_steal_percent'])
        self.assertIsNone(fresh['oom_kill_delta'])
        self.assertEqual(fresh['alerts'], [])
        self.state.write_bytes(b'{broken')
        self.assertTrue(self.run_sample(6)['baseline_reset'])

    def test_invalid_core_sample_preserves_last_baseline(self):
        self.run_sample(0)
        before = self.state.read_bytes()
        self.snapshot(1, available=99999)
        with self.assertRaises(ValueError):
            health.run(self.proc, self.state)
        self.assertEqual(before, self.state.read_bytes())


if __name__ == '__main__':
    unittest.main()
