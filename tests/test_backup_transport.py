import hashlib
import io
import subprocess
import unittest
from unittest.mock import patch

import fleetctl


class BackupTransport(unittest.TestCase):
    def transfer(self, effects):
        with patch('lease.reachable_ssh_args', return_value=['primary']), \
                patch('lease.ssh_candidates', return_value=[['primary'], ['relay']]), \
                patch.object(fleetctl.subprocess, 'check_output', side_effect=effects) as send:
            data = fleetctl._transfer_backup({'coordinator': 'us'})
            return data, send.call_args_list

    @staticmethod
    def packet(data, start, stamp=123):
        digest = hashlib.sha256(data).hexdigest()
        return f'{stamp} {len(data)} {digest} {start}\n'.encode() + data[start:start + 131072]

    def test_read_retries_only_after_transport_error(self):
        expired = subprocess.TimeoutExpired([], 3, output=b'partial')
        body = b'x' * 131074
        data, calls = self.transfer([expired, self.packet(body, 0), subprocess.CalledProcessError(255, []),
                                     self.packet(body, 131072)])
        self.assertEqual(data, body)
        self.assertEqual([c.args[0][0] for c in calls], ['primary', 'relay', 'relay', 'primary'])
        self.assertIn(b'_send_backup_part(123, 131072, 131072)', calls[3].kwargs['input'])
        with self.assertRaisesRegex(ValueError, '采集失败'):
            self.transfer([subprocess.CalledProcessError(1, [])])
        with self.assertRaisesRegex(RuntimeError, '传输中断'):
            self.transfer([expired] * 5)

    def test_truncated_mixed_and_corrupted_archives_are_refused(self):
        expired = subprocess.TimeoutExpired([], 3)
        body = b'x' * 131075
        a = self.packet(body, 0)
        b = self.packet(body, 131072)
        for last in (b[:-1], b[:-1] + b'z', self.packet(body, 131072, 125),
                     self.packet(body+b'y', 131072), a, b'bad'):
            with self.subTest(size=len(last)), self.assertRaises(ValueError):
                self.transfer([expired, a, last])

    def test_run_actual_sender_and_check_packet(self):
        with patch.object(fleetctl, '_collect_backup', return_value=b'name') as collect, \
                patch('sys.stdout') as out:
            out.buffer = io.BytesIO()
            fleetctl._send_backup_part(123, 2, 131072)
            collect.assert_called_once_with(now=123)
            self.assertEqual(out.buffer.getvalue(), self.packet(b'name', 2))
