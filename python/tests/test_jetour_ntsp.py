import copy
import base64
import hashlib
import hmac
import json
from pathlib import Path
import unittest
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from chery_vehicle_sdk import JetourSTSPClient, CommandTicket
from chery_vehicle_sdk.crypto import ntsp_sign
from chery_vehicle_sdk.errors import AuthenticationError, BusinessError, ProtocolError, TransportError, UnsupportedFeature
from chery_vehicle_sdk.jetour_stsp import AUTH, VEHICLES, STATE, PERMISSIONS, SCENES, CONTROL, RESULT, NTSP_STATE
from test_jetour_stsp import Gateway

VECTORS = json.loads(Path(__file__).with_name('jetour_ntsp_vectors.json').read_text())


class NTSPGateway(Gateway):
    def __init__(self, private, platform='0'):
        super().__init__(private)
        self.config['jetour_ntsp'] = copy.deepcopy(VECTORS['profile'])
        self.vehicles = {'bindDtos': [{'vin': VECTORS['vin'], 'platform': platform}], 'grantDtos': []}
        self.ntsp_calls = []
        self.ntsp_status = 200
        self.ntsp_reply = {'code': '000000', 'body': copy.deepcopy(VECTORS['state'])}
        self.raw_reply = None

    def request(self, method, url, *, headers, json, **kwargs):
        if urlsplit(url).path != NTSP_STATE:
            return super().request(method, url, headers=headers, json=json, **kwargs)
        self.ntsp_calls.append({'method': method, 'url': url, 'headers': headers, 'body': json, 'options': kwargs})
        response = requests.Response()
        response.status_code = self.ntsp_status
        response._content = self.raw_reply if self.raw_reply is not None else globals()['json'].dumps(self.ntsp_reply).encode()
        return response


class JetourNTSPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def client(self, platform='0'):
        gateway = NTSPGateway(self.private, platform)
        client = JetourSTSPClient(sdk_token='tokenA', device_id='fixture-device', http=gateway, config=gateway.config)
        return client, gateway

    def test_ntsp_routing_preserves_native_state_and_signs_without_stsp_envelope(self):
        for platform in ['0', 0, 0.0]:
            with self.subTest(platform=platform):
                client, gateway = self.client(platform)
                self.assertEqual(VECTORS['state'], client.state(VECTORS['vin']))
                self.assertEqual([AUTH, VEHICLES], [row[0] for row in gateway.calls])
                self.assertEqual(1, len(gateway.ntsp_calls))
                call = gateway.ntsp_calls[0]
                self.assertEqual('POST', call['method'])
                self.assertEqual(VECTORS['profile']['base_url'] + NTSP_STATE, call['url'])
                self.assertEqual({'vin': VECTORS['vin']}, call['body'])
                self.assertFalse(call['options']['allow_redirects'])
                headers = call['headers']
                self.assertEqual('fixture-user-tokenA', headers['userId'])
                self.assertEqual('tokenA', headers['Authorization'])
                self.assertEqual('jetour', headers['x-App-Id'])
                for name in ('Access_token', 'tenantId', 'channelCode', 'channel_code', 'X-BIZ-BRAND', 'x-Rc-Pwd'):
                    self.assertNotIn(name, headers)
                secret = VECTORS['profile']['app_secret']
                canonical = 'vin=' + VECTORS['vin'] + '&secretKey=' + secret + '&nonce=' + headers['nonce'] + '&timestamp=' + headers['timestamp'] + '&x-App-Id=jetour'
                expected = base64.b64encode(hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).digest()).decode().upper()
                self.assertEqual(expected, headers['sign'])
        request = VECTORS['request']
        self.assertEqual(request['sign'], ntsp_sign(request['body'], VECTORS['profile']['app_secret'], request['nonce'], request['timestamp'], 'jetour'))

    def test_legacy_stsp_state_remains_on_stsp_and_unknown_platforms_stop(self):
        for platform in ['2', 2, 2.0, None]:
            client, gateway = self.client(platform)
            value = client.state(VECTORS['vin'])
            self.assertEqual(VECTORS['vin'], value['vin'])
            self.assertEqual(STATE, gateway.calls[-1][0])
            self.assertFalse(gateway.ntsp_calls)
        client, gateway = self.client()
        del gateway.vehicles['bindDtos'][0]['platform']
        client.state(VECTORS['vin'])
        self.assertEqual(STATE, gateway.calls[-1][0])
        for platform in [False, True, 1, 3, '1', '3', ' 0', '0.0', {}, []]:
            client, gateway = self.client(platform)
            with self.assertRaises(UnsupportedFeature):
                client.state(VECTORS['vin'])
            self.assertEqual([AUTH, VEHICLES], [row[0] for row in gateway.calls])
            self.assertFalse(gateway.ntsp_calls)

    def test_current_account_binding_is_checked_before_native_read(self):
        client, gateway = self.client()
        gateway.vehicles['bindDtos'] = []
        with self.assertRaises(AuthenticationError):
            client.state(VECTORS['vin'])
        self.assertFalse(gateway.ntsp_calls)

    def test_no_fallback_or_retry_on_http_and_business_failures(self):
        for status, error_type in [(401, AuthenticationError), (503, TransportError)]:
            client, gateway = self.client()
            gateway.ntsp_status = status
            with self.assertRaises(error_type):
                client.state(VECTORS['vin'])
            self.assertEqual(1, len(gateway.ntsp_calls))
            self.assertNotIn(STATE, [row[0] for row in gateway.calls])
            if status == 401:
                self.assertIsNone(client._auth)
        client, gateway = self.client()
        gateway.ntsp_reply = {'code': '613', 'msg': 'synthetic permission denied'}
        with self.assertRaises(BusinessError) as denied:
            client.state(VECTORS['vin'])
        self.assertEqual('613', denied.exception.code)
        self.assertEqual('synthetic permission denied', denied.exception.server_message)
        self.assertEqual(1, len(gateway.ntsp_calls))

    def test_business_message_uses_first_nonempty_string_without_dumping_payload(self):
        for fields, expected in [({'msg': 'from msg'}, 'from msg'),
                                 ({'message': '', 'msg': 'from msg'}, 'from msg'),
                                 ({'message': 7, 'msg': False, 'description': 'from description'}, 'from description'),
                                 ({'message': 'preferred', 'msg': 'secondary'}, 'preferred'),
                                 ({'message': {}, 'msg': [], 'description': True}, '')]:
            client, gateway = self.client()
            gateway.ntsp_reply = {'code': '613', **fields}
            with self.assertRaises(BusinessError) as rejected:
                client.state(VECTORS['vin'])
            self.assertEqual('613', rejected.exception.code)
            self.assertEqual(expected, rejected.exception.server_message)
            self.assertEqual(1, len(gateway.ntsp_calls))

    def test_string_body_is_supported_but_malformed_or_cross_vehicle_state_is_rejected(self):
        client, gateway = self.client()
        gateway.ntsp_reply['body'] = json.dumps(VECTORS['state'])
        self.assertEqual(VECTORS['state'], client.state(VECTORS['vin']))
        for body in [None, [], '[]', 'broken', {'vin': 'L' + '9' * 16}, {}]:
            client, gateway = self.client()
            gateway.ntsp_reply['body'] = body
            with self.assertRaises(ProtocolError):
                client.state(VECTORS['vin'])
            self.assertEqual(1, len(gateway.ntsp_calls))
        for raw in [b'<html>upstream unavailable</html>', b'[]', b' ' * (1024 * 1024 + 1)]:
            client, gateway = self.client()
            gateway.raw_reply = raw
            with self.assertRaises(ProtocolError):
                client.state(VECTORS['vin'])

    def test_ntsp_permissions_scenes_and_controls_never_hit_stsp_endpoints(self):
        client, gateway = self.client()
        journal = []
        actions = [lambda: client.permissions(VECTORS['vin']), lambda: client.scenes(VECTORS['vin']),
                   lambda: client.submit_control(VECTORS['vin'], 'lock', {'lockType': '0'}, model_code='fixture-model', before_submit=journal.append),
                   lambda: client.command_result(CommandTicket(VECTORS['vin'], 'fixture-command', 'jetour:lock', platform=2))]
        for action in actions:
            with self.assertRaises(UnsupportedFeature):
                action()
        self.assertFalse(journal)
        self.assertFalse(gateway.ntsp_calls)
        self.assertFalse(any(row[0] in (STATE, PERMISSIONS, SCENES, CONTROL, RESULT) for row in gateway.calls))

    def test_configuration_is_checked_before_ntsp_http_and_identity_updates_reauthenticate(self):
        for profile in [None, {}, {'base_url': 3}, {'base_url': 'http://ntsp.example.invalid', 'brand': 'jetour', 'app_secret': 'synthetic'},
                        {'base_url': 'https://ntsp.example.invalid/x', 'brand': 'jetour', 'app_secret': 'synthetic'},
                        {'base_url': 'https://ntsp.example.invalid', 'brand': 'chery', 'app_secret': 'synthetic'}]:
            client, gateway = self.client()
            client._config['jetour_ntsp'] = profile
            with self.assertRaises((UnsupportedFeature, ValueError)):
                client.state(VECTORS['vin'])
            self.assertFalse(gateway.ntsp_calls)
        client, gateway = self.client()
        client.state(VECTORS['vin'])
        client.update_credentials(sdk_token='tokenB', device_id='fixture-device')
        client.state(VECTORS['vin'])
        self.assertEqual(['tokenA', 'tokenB'], [row['headers']['Authorization'] for row in gateway.ntsp_calls])
        self.assertEqual('fixture-user-tokenB', gateway.ntsp_calls[-1]['headers']['userId'])
        self.assertEqual(2, sum(row[0] == AUTH for row in gateway.calls))


if __name__ == '__main__':
    unittest.main()
