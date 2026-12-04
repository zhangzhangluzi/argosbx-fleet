import unittest

from local_source import is_local_url, local_url, render


class LocalSourceTests(unittest.TestCase):
    def test_reuses_private_path_and_tls_on_loopback_only(self):
        path = '/argo-source/' + 'fixture' * 4
        original = 'https://source.example:8443' + path
        self.assertEqual(local_url(original), 'http://127.0.0.1:18086' + path)
        self.assertTrue(is_local_url(local_url(original)))
        self.assertFalse(is_local_url(local_url(original) + '/more'))
        caddy = render('original\n', original)
        self.assertTrue(caddy.startswith('original\n'))
        self.assertIn('bind 127.0.0.1', caddy)
        self.assertIn('handle ' + path, caddy)
        self.assertIn('reverse_proxy https://127.0.0.1:8443', caddy)
        self.assertIn('tls_server_name source.example', caddy)
        with self.assertRaises(ValueError):
            render(caddy, original)

    def test_refuses_admin_routes_and_non_private_source_paths(self):
        for original in ('https://source.example:8443/admin', 'https://user@source.example/argo-source/' + 'a' * 30,
                         'http://source.example/argo-source/' + 'a' * 30,
                         'https://source.example/argo-source/' + 'a' * 30 + '?q=x'):
            with self.subTest(original=original), self.assertRaises(ValueError):
                local_url(original)
