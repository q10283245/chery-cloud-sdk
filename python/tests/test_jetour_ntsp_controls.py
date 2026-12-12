import base64
import copy
import json
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from chery_vehicle_sdk import CommandTicket, JetourSTSPClient, control_catalog
from chery_vehicle_sdk.crypto import ntsp_sign
from chery_vehicle_sdk.errors import (AuthenticationError, BusinessError, CommandUncertain,
                                       ProtocolError, UnsupportedFeature)
from chery_vehicle_sdk.jetour_stsp import NTSP_PUBLIC_KEY, NTSP_PASSWORD_VALID, NTSP_RESULT, NTSP_STATE
from test_jetour_ntsp import NTSPGateway, VECTORS


class ControlGateway(NTSPGateway):
    def __init__(self, private, platform='0'):
        super().__init__(private, platform)
        self.native = []
        self.mode = ''
        self.status = 200
        self.code = None
        self.ttl = 120000
        self.pin_result = None
        self.receipt = None
        self.public_key = base64.b64encode(private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()

    def request(self, method, url, *, headers, json, **kwargs):
        path = urlsplit(url).path
        allowed = {NTSP_PUBLIC_KEY, NTSP_PASSWORD_VALID, NTSP_RESULT} | {spec['path'] for spec in control_catalog().values()}
        if path not in allowed:
            return super().request(method, url, headers=headers, json=json, **kwargs)
        self.native.append({'path': path, 'headers': dict(headers), 'body': copy.deepcopy(json), 'options': kwargs})
        assert method == 'POST' and kwargs['allow_redirects'] is False
        assert headers['userId'] == 'fixture-user-' + headers['Authorization']
        assert headers['sign'] == ntsp_sign(json, self.config['jetour_ntsp']['app_secret'], headers['nonce'], headers['timestamp'], 'jetour')
        if self.mode == 'lost':
            raise requests.ConnectionError('synthetic interruption')
        response = requests.Response()
        response.status_code = self.status
        if path == NTSP_PUBLIC_KEY:
            assert json == {'channelCode': 'jetour'}
            body = {'publicKey': self.public_key, 'expiresIn': 99999}
        elif path == NTSP_PASSWORD_VALID:
            assert set(json) == {'tid', 'channelCode', 'password', 'type'}
            assert json['channelCode'] == 'jetour' and json['type'] == 0
            assert self.private.decrypt(base64.b64decode(json['password']), padding.PKCS1v15()) == b'synthetic-pin'
            body = {'jtwToken': 'synthetic-ntsp-credential', 'expiresIn': self.ttl} if self.pin_result is None else self.pin_result
        elif path == NTSP_RESULT:
            body = self.receipt if self.receipt is not None else {'content': {'vin': json['vin'], 'serviceType': '5A01',
                    'data': {'seq': json['seq'], 'result': '2', 'hasAsy': '0', 'resultTime': 'fixture-time'}}}
        else:
            body = None
        code = self.code or ('A00079' if path.startswith('/asc/') else '000000')
        value = {'code': code, 'msg': 'synthetic permission denied' if self.code else '', 'body': body}
        if self.mode == 'missing-code':
            value.pop('code')
        response._content = b'not-json' if self.mode == 'bad-json' else globals()['json'].dumps(value).encode()
        return response


class JetourNTSPControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def client(self, platform='0'):
        gateway = ControlGateway(self.private, platform)
        client = JetourSTSPClient(sdk_token='tokenA', device_id='fixture-device', config=gateway.config, http=gateway)
        return client, gateway

    def ready(self, client, ttl=120000):
        client.set_ntsp_control_credential('synthetic-ntsp-credential', expires_in_ms=ttl)

    def test_three_shared_requests_are_single_attempt_and_journaled_before_sending(self):
        client, gateway = self.client()
        self.ready(client)
        journal = []
        for fixture in VECTORS['controls']:
            ticket = client.submit_ntsp_control(VECTORS['vin'], fixture['action'], before_submit=journal.append)
            call = gateway.native[-1]
            self.assertEqual(fixture['path'], call['path'])
            self.assertEqual({'vin': ticket.vin, 'seq': ticket.seq, 'clientType': 1, **fixture['fields']}, call['body'])
            self.assertEqual('jetour-ntsp:' + fixture['action'], ticket.action)
            self.assertEqual(0, ticket.platform)
            self.assertTrue(ticket.accepted)
            self.assertEqual(ticket.seq, journal[-1].seq)
            self.assertFalse(journal[-1].accepted)
            self.assertEqual('synthetic-ntsp-credential', call['headers']['x-Rc-Pwd'])
            self.assertNotIn('pcode_token', call['headers'])
            self.assertNotIn('pwd_token', call['headers'])
            self.assertEqual(fixture['sign'], ntsp_sign(fixture['body'], VECTORS['profile']['app_secret'],
                                                     VECTORS['request']['nonce'], VECTORS['request']['timestamp'], 'jetour'))
        self.assertEqual(3, len(gateway.native))
        self.assertEqual(3, len({x.seq for x in journal}))

    def test_password_exchange_encrypts_pin_and_scopes_credentials_to_controls(self):
        client, gateway = self.client()
        client.set_control_credential('stsp-is-different')
        self.assertEqual({'cache_expires_in_ms': 120000, 'reusable': True}, client.verify_ntsp_control_password(VECTORS['vin'], 'synthetic-pin'))
        ticket = client.submit_ntsp_control(VECTORS['vin'], 'lock')
        result = client.command_result(ticket)
        client.state(VECTORS['vin'])
        self.assertEqual('success', result.status)
        self.assertEqual('2', result.result_code)
        self.assertEqual('fixture-time', result.result_time)
        for call in gateway.native:
            self.assertEqual(call['path'].startswith('/asc/'), 'x-Rc-Pwd' in call['headers'])
            self.assertNotIn('synthetic-pin', json.dumps(call))
        self.assertNotIn('x-Rc-Pwd', gateway.ntsp_calls[-1]['headers'])
        self.assertNotIn('synthetic-ntsp-credential', repr(client))

    def test_invalid_or_missing_cache_ttl_is_single_use_not_thirty_minutes(self):
        for ttl in (None, 'invalid', 0, -1, True, 1.5, '1200000000000', 604800001):
            with self.subTest(ttl=ttl):
                client, gateway = self.client()
                gateway.ttl = ttl
                metadata = client.verify_ntsp_control_password(VECTORS['vin'], 'synthetic-pin')
                self.assertEqual({'cache_expires_in_ms': 0, 'reusable': False}, metadata)
                client.submit_ntsp_control(VECTORS['vin'], 'lock')
                count = len(gateway.native)
                with self.assertRaises(AuthenticationError):
                    client.submit_ntsp_control(VECTORS['vin'], 'unlock')
                self.assertEqual(count, len(gateway.native))

    def test_ascii_digit_cache_ttl_is_milliseconds(self):
        client, gateway = self.client()
        gateway.ttl = '120000'
        with patch('chery_vehicle_sdk.jetour_stsp.time.monotonic', return_value=100):
            metadata = client.verify_ntsp_control_password(VECTORS['vin'], 'synthetic-pin')
        self.assertTrue(metadata['reusable'])
        with patch('chery_vehicle_sdk.jetour_stsp.time.monotonic', return_value=219.99):
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        with patch('chery_vehicle_sdk.jetour_stsp.time.monotonic', return_value=220):
            with self.assertRaises(AuthenticationError):
                client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertEqual(120000, client._ntsp_cache_duration(120000.0))
        self.assertEqual(0, client._ntsp_cache_duration('120000.0'))

    def test_sequence_advances_even_when_the_wall_clock_is_unchanged(self):
        client, gateway = self.client()
        self.ready(client)
        with patch('chery_vehicle_sdk.jetour_stsp.time.time', return_value=1797114900.560):
            tickets = [client.submit_ntsp_control(VECTORS['vin'], action) for action in ('lock', 'unlock', 'lock')]
        self.assertEqual([1797114900560, 1797114900561, 1797114900562], [int(t.seq.split('-')[-1]) for t in tickets])

    def test_callback_failure_does_not_send_or_consume_and_reentry_is_rejected(self):
        client, gateway = self.client()
        self.ready(client, 0)
        def fail(_):
            raise RuntimeError('synthetic journal unavailable')
        with self.assertRaises(RuntimeError):
            client.submit_ntsp_control(VECTORS['vin'], 'lock', before_submit=fail)
        self.assertEqual([], gateway.native)
        def reenter(_):
            client.submit_ntsp_control(VECTORS['vin'], 'unlock')
        with self.assertRaises(ProtocolError):
            client.submit_ntsp_control(VECTORS['vin'], 'lock', before_submit=reenter)
        self.assertEqual([], gateway.native)
        client.submit_ntsp_control(VECTORS['vin'], 'lock')

    def test_credentials_changed_or_expired_inside_callback_are_not_sent(self):
        for kind in ('identity', 'credential', 'expiry', 'close'):
            with self.subTest(kind=kind):
                client, gateway = self.client()
                self.ready(client)
                def change(_):
                    if kind == 'identity':
                        client.update_credentials(sdk_token='tokenB', device_id='fixture-device')
                    elif kind == 'credential':
                        client.set_ntsp_control_credential('changed', expires_in_ms=120000)
                    elif kind == 'expiry':
                        client._ntsp_credential['deadline'] = 0
                    else:
                        client.close()
                with self.assertRaises(AuthenticationError):
                    client.submit_ntsp_control(VECTORS['vin'], 'lock', before_submit=change)
                self.assertEqual([], gateway.native)

    def test_same_identity_update_keeps_lease_but_other_identity_retires_it(self):
        client, gateway = self.client()
        self.ready(client)
        client.update_credentials(sdk_token='tokenA', device_id='fixture-device')
        client.submit_ntsp_control(VECTORS['vin'], 'lock')
        client.update_credentials(sdk_token='tokenB', device_id='fixture-device')
        with self.assertRaises(AuthenticationError):
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertEqual(1, len(gateway.native))

    def test_definite_business_rejection_keeps_code_without_retry_or_fallback(self):
        client, gateway = self.client()
        self.ready(client)
        gateway.code = 'A08980'
        with self.assertRaises(BusinessError) as rejected:
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertEqual('A08980', rejected.exception.code)
        self.assertEqual('synthetic permission denied', rejected.exception.server_message)
        self.assertEqual(1, len(gateway.native))

    def test_lost_or_malformed_response_retains_original_uncertain_ticket(self):
        for mode, status in [('lost', 200), ('bad-json', 200), ('missing-code', 200), ('', 503), ('', 302)]:
            client, gateway = self.client()
            self.ready(client, 0)
            gateway.mode, gateway.status = mode, status
            journal = []
            with self.assertRaises(CommandUncertain) as uncertain:
                client.submit_ntsp_control(VECTORS['vin'], 'lock', before_submit=journal.append)
            self.assertEqual(journal[0], uncertain.exception.ticket)
            self.assertEqual(1, len(gateway.native))
            gateway.mode, gateway.status = '', 200
            client.command_result(uncertain.exception.ticket)
            self.assertNotIn('x-Rc-Pwd', gateway.native[-1]['headers'])
            with self.assertRaises(AuthenticationError):
                client.submit_ntsp_control(VECTORS['vin'], 'lock')

    def test_http401_clears_credential_and_authentication(self):
        client, gateway = self.client()
        self.ready(client)
        gateway.status = 401
        with self.assertRaises(AuthenticationError):
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertIsNone(client._auth)
        self.assertIsNone(client._ntsp_credential)
        self.assertEqual(1, len(gateway.native))

    def test_preflight_rejects_unsupported_actions_stsp_and_foreign_vin(self):
        client, gateway = self.client()
        self.ready(client)
        for action in ('engine_on', 'engine_off', 'air_on', 'window_open', 'raw', 'sunroof'):
            with self.assertRaises(UnsupportedFeature):
                client.submit_ntsp_control(VECTORS['vin'], action)
        self.assertEqual([], gateway.calls)
        client, gateway = self.client('2')
        self.ready(client)
        with self.assertRaises(UnsupportedFeature):
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertEqual([], gateway.native)
        client, gateway = self.client()
        self.ready(client)
        gateway.vehicles['bindDtos'] = []
        with self.assertRaises(AuthenticationError):
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertEqual([], gateway.native)

    def test_setter_pin_preflight_and_stsp_token_cannot_substitute_for_ntsp(self):
        client, gateway = self.client()
        for ttl in (True, 1.2, -1, 604800001, '1000'):
            with self.assertRaises(ValueError):
                client.set_ntsp_control_credential('opaque', expires_in_ms=ttl)
        for token in ('bad\nvalue', 'bad value', '中', 'x' * 4097):
            with self.assertRaises(ValueError):
                client.set_ntsp_control_credential(token)
        for password in ('', 'bad password', 'x' * 65, '中'):
            with self.assertRaises(ValueError):
                client.verify_ntsp_control_password(VECTORS['vin'], password)
        client.set_control_credential('stsp-only')
        with self.assertRaises(AuthenticationError):
            client.submit_ntsp_control(VECTORS['vin'], 'lock')
        self.assertEqual([], gateway.calls)

    def test_invalid_rsa_key_or_verification_payload_is_not_cached(self):
        client, gateway = self.client()
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        gateway.public_key = base64.b64encode(small.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()
        with self.assertRaises(ProtocolError):
            client.verify_ntsp_control_password(VECTORS['vin'], 'synthetic-pin')
        self.assertEqual([NTSP_PUBLIC_KEY], [x['path'] for x in gateway.native])
        client, gateway = self.client()
        self.ready(client)
        gateway.pin_result = {'jtwToken': 'bad\nvalue'}
        with self.assertRaises(ProtocolError):
            client.verify_ntsp_control_password(VECTORS['vin'], 'synthetic-pin')
        self.assertIsNone(client._ntsp_credential)

    def test_receipt_shared_states_and_mismatches_never_report_false_success(self):
        client, gateway = self.client()
        seq = VECTORS['vin'] + '-1797114900560'
        ticket = CommandTicket(VECTORS['vin'], seq, 'jetour-ntsp:lock', platform=0)
        for fixture in VECTORS['control_receipts']:
            gateway.receipt = {'content': {'vin': ticket.vin, 'data': {'seq': seq,
                'result': fixture['result'], 'hasAsy': fixture['hasAsy'], 'reason': ['synthetic'], 'resultTime': 'fixture'}}}
            result = client.command_result(ticket)
            self.assertEqual(fixture['status'], result.status)
            self.assertEqual(fixture['result'], result.result_code)
        for content in ({'vin': 'L' + '9' * 16, 'data': {'seq': seq, 'result': '2'}},
                        {'vin': ticket.vin, 'data': {'seq': ticket.vin + '-2', 'result': '2'}},
                        {'serviceType': '5A02', 'data': {'seq': ticket.vin + '-2'}},
                        {'vin': None, 'data': {'seq': seq}}, {'data': {'seq': None}}):
            gateway.receipt = {'content': content}
            with self.assertRaises(ProtocolError):
                client.command_result(ticket)
        for call in gateway.native:
            self.assertNotIn('x-Rc-Pwd', call['headers'])

    def test_pending_receipt_and_wait_and_foreign_tickets(self):
        client, gateway = self.client()
        ticket = CommandTicket(VECTORS['vin'], VECTORS['vin'] + '-1', 'jetour-ntsp:lock', platform=0)
        gateway.receipt = {'content': {'serviceType': '5A02'}}
        self.assertEqual('pending', client.command_result(ticket).status)
        gateway.receipt = None
        self.assertEqual('success', client.wait_for_command(ticket, timeout=1, interval=.1).status)
        count = len(gateway.native)
        for bad in (CommandTicket(ticket.vin, ticket.seq, 'lock', platform=0),
                    CommandTicket(ticket.vin, ticket.seq, 'jetour-ntsp:engine_off', platform=0),
                    CommandTicket(ticket.vin, 'other-1', ticket.action, platform=0)):
            with self.assertRaises(ValueError):
                client.command_result(bad)
        self.assertEqual(count, len(gateway.native))


if __name__ == '__main__':
    unittest.main()
