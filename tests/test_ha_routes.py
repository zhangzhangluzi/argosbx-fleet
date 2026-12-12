import unittest

import ha_routes as routes


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.args = dict(peer='peer.example', prefix='/receiver-123456', us_ip='192.0.2.8',
                         hosts=['sub.example', 'backend.example'])
        self.original = '''{
 admin off
}
# https://peer.example:8443 {
https://unrelated.example:8443 {
 route {
  respond 404
 }
}
https://peer.example:8443 { # existing site
 # route {
 route {
  # Original routes
  @first path /keep
  reverse_proxy @first https://backend.example:8443 {
   header_up Host {http.request.hostport}
  }
 }
 route {
  respond 404
 }
}
# trailing comment'''

    def render(self, text=None, **changes):
        return routes.render(self.original if text is None else text, **{**self.args, **changes})

    def test_exact_routes_and_host_passthrough(self):
        result = self.render()
        self.assertIn('https://peer.example:8443 { # existing site\n # route {\n route {\n'
                      '  # BEGIN FLEET HA RECEIVE\n  @fleet_ha_receive {\n'
                      '   remote_ip 192.0.2.8\n   method POST\n'
                      '   path /receiver-123456/deny /receiver-123456/check /receiver-123456/bundle /receiver-123456/cert\n'
                      '  }\n  reverse_proxy @fleet_ha_receive unix//run/argosbx-ha/receive.sock\n'
                      '  # END FLEET HA RECEIVE\n  # Original routes', result)
        self.assertEqual(result.count(routes.RECEIVE), 1)
        self.assertEqual(result.count(routes.DOWNLOAD), 2)
        for host in self.args['hosts']:
            cert = '/var/lib/argosbx-ha-tls/active/' + host
            self.assertIn(f'https://{host}:8443 {{\n tls {cert}.crt {cert}.key\n route {{\n'
                          '  reverse_proxy unix//run/argosbx-ha/download.sock {\n'
                          '   header_up Host {http.request.hostport}', result)
        self.assertEqual(self.render(result), result)
        a = result.index('  # BEGIN FLEET HA RECEIVE')
        b = result.index('  # Original routes')
        c = result.index('\n# BEGIN FLEET HA DOWNLOAD')
        self.assertEqual(result[:a] + result[b:c], self.original)

    def test_line_endings_and_custom_root(self):
        result = self.render(self.original.replace('\n', '\r\n'), cert_root='/opt/ha/tls')
        self.assertNotIn('\n', result.replace('\r\n', ''))
        self.assertIn('/opt/ha/tls/active/backend.example.key', result)
        self.assertEqual(self.render(result, cert_root='/opt/ha/tls'), result)

    def test_conflicting_sites_and_drift_are_rejected(self):
        existing = self.render()
        for bad in (self.original + '\nsub.example:8443 {\n}\n',
                    self.original + '\nhttps://backend.example:8443, extra.example {\n}\n',
                    self.original + '\nhttps://peer.example:8443 {\n}\n',
                    self.original + '\n# END FLEET HA DOWNLOAD',
                    self.original.replace('/keep', '/receiver-123456/deny'),
                    self.original.replace('@first', routes.MATCHER),
                    self.original.replace('peer.example', 'different.example'),
                    self.original.replace(' route {', ' handle {'),
                    existing.replace('method POST', 'method GET'),
                    existing.replace('receive.sock', 'send.sock'),
                    existing.replace('sub.example.crt', 'different.crt')):
            with self.subTest(text=bad), self.assertRaises(ValueError):
                self.render(bad)

    def test_reject_untrusted_operands(self):
        for changes in [dict(prefix='/unsafe/*'), dict(prefix='no-slash'), dict(prefix='/bad\nroute'),
                        dict(us_ip='0.0.0.0/0'), dict(us_ip='2001:db8::1'), dict(peer='*.example'),
                        dict(hosts=['x.example', 'x.example']), dict(hosts=['peer.example', 'x.example']),
                        dict(cert_root='/tmp/../tls'), dict(cert_root='/tmp/tls\nrespond')]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.render(**changes)

    def test_existing_unified_handles_and_nested_errors(self):
        original = ("https://peer.example:8443 {\n import /etc/caddy-sub/argosbx.caddy\n"
                    "handle @ti_unified {\n respond 200\n}\n"
                    "handle_errors {\n route {\n  respond 404\n }\n}\n}\n")
        result = self.render(original)
        self.assertIn("handle @fleet_ha_receive {", result)
        self.assertLess(result.index(routes.RECEIVE), result.index("handle_errors"))
        self.assertEqual(self.render(result), result)
