import unittest
from unittest.mock import patch

import bestcf_refresh as refresh


class SixRegions(unittest.TestCase):
    def setUp(self):
        self.regions = tuple(region for region, _ in refresh.REGION_PREFIXES)
        self.enterContext(patch.object(refresh, 'REGIONS', self.regions))
        self.nodes = {prefix + 'T-node': {} for _, prefix in refresh.REGION_PREFIXES}
        self.groups = {region: {'proxies': [prefix + 'T-node']}
                       for region, prefix in refresh.REGION_PREFIXES}

    def test_keep_ordinary_japan(self):
        self.assertEqual(refresh.check_japan(self.nodes, self.groups), (0, 0))
        self.assertIn('地区-日本', self.groups)
        self.assertEqual(len(self.groups), 6)

    def test_missing_region(self):
        self.groups.pop('地区-日本')
        with self.assertRaisesRegex(refresh.RefreshError, 'missing-region'):
            refresh.check_japan(self.nodes, self.groups)

    def test_retired_host_under_normal_name(self):
        self.nodes['JP-T-node']['servername'] = refresh.JAPAN_HOST
        with self.assertRaisesRegex(refresh.RefreshError, 'retired-source'):
            refresh.check_japan(self.nodes, self.groups)

    def test_retired_group(self):
        self.groups[refresh.JAPAN] = {'proxies': []}
        with self.assertRaisesRegex(refresh.RefreshError, 'retired-source'):
            refresh.check_japan(self.nodes, self.groups)

    def test_standard_group_is_independent(self):
        self.enterContext(patch.object(refresh, 'REGIONS', self.regions + (refresh.STANDARD,)))
        self.assertNotIn(refresh.STANDARD, refresh.observation(self.nodes, self.groups, b'k', prior=True))
        with self.assertRaisesRegex(refresh.RefreshError, 'missing-region'):
            refresh.check_japan(self.nodes, self.groups)
        name = 'T26-T-CF-WS-01'
        self.nodes[name] = {'type': 'vless', 'network': 'ws', 'tls': True,
                            'servername': refresh.JAPAN_HOST,
                            'ws-opts': {'headers': {'Host': refresh.JAPAN_HOST}}}
        self.groups[refresh.STANDARD] = {'proxies': [name]}
        self.assertEqual(refresh.check_japan(self.nodes, self.groups), (0, 0))
        self.nodes[name]['dialer-proxy'] = 'JP-T-node'
        with self.assertRaisesRegex(refresh.RefreshError, 'invalid-standard-source'):
            refresh.check_japan(self.nodes, self.groups)
