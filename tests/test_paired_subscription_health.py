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
