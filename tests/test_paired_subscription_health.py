import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import paired_subscription_health as paired


class PairedHealthTests(unittest.TestCase):
    def test_batches_share_the_registered_url_without_reporting_it(self):
        url = 'https://test.example/s/synthetic-private-alias?format=clash'
        peer = Mock()
        mac = {'url':url,'observer':'mac'}
        batch = 'a'*32
        rows = [{'path':path,'batch':batch,'observer':'us','passed':True,'profile_sha256':'match'}
                for path in paired.PATHS]
        local = {'path':'public','batch':batch,'observer':'mac','passed':False,'stage':'tls'}
        with patch.object(paired,'uuid4',return_value=SimpleNamespace(hex=batch)), \
                patch.object(paired,'measure',return_value=local) as measure, patch.object(paired,'receive',return_value=rows):
            report = paired.collect(peer,mac,6)
        measure.assert_called_once_with(mac,'public',batch,timeout=6)
        self.assertEqual(json.loads(peer.stdin.write.call_args.args[0]), {'batch':batch,'url':url})
        self.assertNotIn(url,json.dumps(report))
        self.assertIsNone(report['profile_consistent'])

    def test_mismatched_batch_is_rejected(self):
        rows = [{'path':path,'batch':'old','observer':'us'} for path in paired.PATHS]
        with patch.object(paired,'measure'), patch.object(paired,'receive',return_value=rows), self.assertRaises(ValueError):
            paired.collect(Mock(),{'url':'https://test.example/s/synthetic-private-alias'},6)

    def test_collect_supports_non_clash_variants(self):
        import io
        class FakePeer:
            def __init__(self):
                self.stdin = io.StringIO()

        peer = FakePeer()
        mac = {'url': 'https://sub.example.com:8443/s/' + 'a' * 24 + '?format=clash', 'observer': 'mac', 'minimum_by_prefix': {'JP-': 1}}
        with patch.object(paired, 'measure_variant', return_value={'observer': 'mac', 'path': 'public', 'passed': True, 'profile_sha256': 'abc'}), \
                patch.object(paired, 'receive', side_effect=lambda *_: [
                    {'observer': 'us', 'path': p, 'batch': json.loads(peer.stdin.getvalue().splitlines()[-1])['batch'],
                     'passed': True, 'profile_sha256': 'abc'} for p in paired.PATHS
                ]):
            out = paired.collect(peer, mac, 6, variant='stash-legacy')
            sent = json.loads(peer.stdin.getvalue().splitlines()[-1])
            self.assertTrue(sent['url'].endswith('?format=stash'))
            self.assertEqual(sent['variant'], 'stash-legacy')
            self.assertEqual(out['variant'], 'stash-legacy')
            self.assertTrue(out['profile_consistent'])
