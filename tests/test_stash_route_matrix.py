"""Compare generated Caddy classifiers with the deployed JavaScript guards."""
import json
from pathlib import Path
import subprocess
import unittest

import country_routes
import stash_refresh


class StashRouteMatrixTests(unittest.TestCase):
    def test_regional_and_unified_guards_follow_dynamic_templates(self):
        matrix = [
            'Stash', 'Mozilla/5.0', '', 'Stash/2.9.0', 'Stash/3.4.0 CFNetwork',
            'Stash/3.5.0', 'Stash/3.6.0', 'Stash/3.10.0', 'Stash/4.2 iOS Darwin',
            'Stash/4.2 macOS', 'Stash/4.2.0 Darwin', 'Stash/4.3.1 Mac OS X',
            'StashMac/4.2.0', 'Stash Mac/4.3.0', 'Stash-Mac/4.2.0',
            'Stash_Mac/4.3.0', 'STASH/4.1 ipad', 'Stash/4.1 tvOS',
            'Stash/4.1 iPhone', 'Stash/10.1', 'Stash/03.006', 'Stash/3.6beta',
        ]
        src = Path(country_routes.__file__).with_name('stash-compat.js').read_text()
        for unified in (True, False):
            guard = stash_refresh.unified_file(src, complete=unified)
            expr = country_routes.stash_modern_expression('agent', unified=unified)
            script = guard + '''
const rows = MATRIX.map(ua => {
    const agent = {matches:pattern => new RegExp(pattern.slice(4),'i').test(ua)};
    const req = {path:'/api/file/stash', headers:{'User-Agent':ua}};
    return [stashUseComplete(req), EXPRESSION];
});
console.log(JSON.stringify(rows));
'''.replace('MATRIX', json.dumps(matrix)).replace('EXPRESSION', expr)
            rows = json.loads(subprocess.check_output(['node', '-e', script]))
            for agent, (dynamic, cached) in zip(matrix, rows, strict=True):
                with self.subTest(agent=agent, unified=unified):
                    self.assertEqual(dynamic, cached)
            self.assertEqual(rows[0][1], unified)
            self.assertTrue(rows[matrix.index('Stash/4.2 iOS Darwin')][1])
            self.assertFalse(rows[matrix.index('Stash/4.2 macOS')][1])
