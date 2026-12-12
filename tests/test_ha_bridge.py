import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import ha_bridge as b


class BridgeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name).resolve() / 'authority.json'
        self.ids = {name: b.hashlib.sha256(name.encode()).hexdigest() for name in b.SCOPES}
        self.state = dict(schema=1, armed=True, approved=self.ids, denied={})
        b.atomic(self.db, b.encode(self.state))
        self.cfg = dict(prefix='/sync', push_key='ab'*32, deny_key='cd'*32,
                        peer='peer.example', peer_ip='192.0.2.6')

    def test_revocation_is_durable_idempotent_and_scoped(self):
        digest = self.ids['ads']
        self.assertTrue(b.authorize('ads', digest, self.db))
        self.assertFalse(b.authorize('policy', digest, self.db))
        self.assertFalse(b.authorize('ads', 'f'*64, self.db))
        b.deny(self.db, {'ads': digest})
        saved = self.db.read_bytes()
        b.deny(self.db, {'ads': digest})
        self.assertEqual(saved, self.db.read_bytes())
        self.assertFalse(b.authorize('ads', digest, self.db))
        self.assertTrue(b.authorize('collection', self.ids['collection'], self.db))
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)

    def test_missing_ack_and_corrupt_state(self):
        with patch.object(b, 'atomic', side_effect=OSError):
            with self.assertRaises(OSError):
                b.deny(self.db, self.ids)
        with self.assertRaises(ValueError):
            b.deny(self.db, {'new': '0'*64})
        self.state['armed'] = False
        for body in (b.encode(self.state), b'{}', b'broken'):
            b.atomic(self.db, body)
            self.assertIsNone(b.authorize('ads', self.ids['ads'], self.db))
        self.db.unlink()
        self.assertIsNone(b.authorize('ads', self.ids['ads'], self.db))

    def test_only_valid_fresh_signed_requests(self):
        stamp, nonce = '1800000000', 'e'*32
        uri, body = '/sync/deny', b.encode(self.ids)
        digest = b.proof(self.cfg['deny_key'],uri.encode(),stamp.encode(),nonce.encode(),body)
        args = [uri, stamp, nonce, digest, body, int(stamp)]
        self.assertEqual(b.validate(self.cfg, *args)[0], 'deny')
        for i, change in enumerate(('/sync/bundle','1700000000','c'*32,'0'*64,b'{}',int(stamp)+91)):
            with self.assertRaises(ValueError):
                b.validate(self.cfg, *(args[:i]+[change]+args[i+1:]))

    def test_cannot_acknowledge_without_authentic_bound_response(self):
        client = Mock()
        response = client.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"accepted":true}'
        response.getheader.return_value = '0'*64
        with patch.object(b.http.client,'HTTPSConnection',return_value=client):
            with self.assertRaises(ValueError):
                b.send(self.cfg,'deny',b.encode(self.ids))
            def sign(key, default):
                self.assertEqual(key, 'X-Ti-Ack')
                request = client.request.call_args.args[-1]['X-Ti-Proof'].encode()
                return b.proof(self.cfg['deny_key'],b'ack',request,response.read.return_value)
            response.getheader.side_effect = sign
            self.assertEqual(b.send(self.cfg, 'deny', b.encode(self.ids)), {'accepted':True})

    def test_private_permissions(self):
        self.db.chmod(0o644)
        self.assertIsNone(b.authorize('collection',self.ids['collection'],self.db))

    def test_limit_only_new_bridge_socket_before_connect(self):
        with patch.object(b.socket, "socket") as create:
            sock = create.return_value
            self.assertIs(b._connect(self.cfg["peer_ip"], 9), sock)
            create.assert_called_once_with(b.socket.AF_INET, b.socket.SOCK_STREAM)
            self.assertEqual([c[0] for c in sock.method_calls], ["settimeout","setsockopt","connect"])
            sock.setsockopt.assert_called_once_with(b.socket.IPPROTO_TCP, b.socket.TCP_MAXSEG, 1200)
            sock.connect.assert_called_once_with(("192.0.2.6",8443))
            sock.connect.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                b._connect(self.cfg["peer_ip"], 1)
            sock.close.assert_called_once()

    def test_bound_bundle_retry_only_on_transport_error(self):
        for failures, pid, count, err in [
            ([TimeoutError(), {"accepted":True}], 90, 2, None),
            ([ConnectionResetError(), TimeoutError()], 90, 2, TimeoutError),
            ([TimeoutError()], 91, 1, ValueError),
            ([ValueError()], 90, 1, ValueError),
        ]:
            with patch.object(b, "send", side_effect=failures) as send, patch.object(
                    b, "protected", return_value=pid), patch.object(b.time,"sleep"):
                if err:
                    with self.assertRaises(err):
                        b._send_bundle(self.cfg, b"packet", 90)
                else:
                    self.assertTrue(b._send_bundle(self.cfg,b"packet",90)["accepted"])
                self.assertEqual(send.call_count, count)
                self.assertTrue(all(c.args==(self.cfg,"bundle",b"packet") for c in send.call_args_list))
