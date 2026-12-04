import unittest

import ci_validation


class ValidationReuseTests(unittest.TestCase):
    def setUp(self):
        self.repo = 'owner/fleet'
        self.sha = 'a' * 40
        self.run = {'id': 1234, 'run_attempt': 2, 'status': 'completed', 'conclusion': 'success',
                    'head_sha': self.sha, 'event': 'push', 'head_branch': 'main',
                    'path': ci_validation.WORKFLOW, 'head_repository': {'full_name': self.repo},
                    'repository': {'full_name': self.repo}}
        self.jobs = [{'name': name, 'status': 'completed', 'conclusion': 'success'}
                     for name in sorted(ci_validation.REQUIRED)]

    def test_only_exact_trusted_dual_arch_attempt_is_reused(self):
        def fetch(path):
            if '/workflows/' in path:
                self.assertIn('head_sha=' + self.sha, path)
                return {'workflow_runs': [self.run]}
            self.assertIn('/runs/1234/attempts/2/jobs', path)
            return {'jobs': self.jobs}

        self.assertEqual(ci_validation.select(self.repo, self.sha, fetch=fetch, wait=0), ('reuse', 1234))
        self.assertEqual(ci_validation.verdict(self.run, self.jobs[:1]), 'run')
        self.assertEqual(ci_validation.verdict(self.run, [*self.jobs, self.jobs[0]]), 'run')
        self.jobs[0]['conclusion'] = 'failure'
        self.assertEqual(ci_validation.select(self.repo, self.sha, fetch=fetch, wait=0), ('blocked', 1234))

    def test_untrusted_or_incomplete_run_requires_fresh_matrix(self):
        for change in ({'head_sha': 'b' * 40}, {'event': 'pull_request'}, {'head_branch': 'v1.2.66'},
                       {'path': '.github/workflows/anything.yml'}, {'status': 'in_progress'},
                       {'head_repository': {'full_name': 'fork/fleet'}}):
            def fetch(path):
                self.assertIn('/workflows/', path)
                return {'workflow_runs': [{**self.run, **change}]}
            with self.subTest(change=change):
                self.assertEqual(ci_validation.select(self.repo, self.sha, fetch=fetch, wait=0), ('run', None))
