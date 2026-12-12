import base64
import copy
import hashlib
import json
from pathlib import Path
import unittest
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from chery_vehicle_sdk import JetourSTSPClient, normalize_jetour_stsp_state
from chery_vehicle_sdk.errors import AuthenticationError, BusinessError, ProtocolError
from chery_vehicle_sdk.jetour_stsp import AUTH, VEHICLES, STATE, STATE_EV, PERMISSIONS, SCENES, CONTROL, RESULT
from chery_vehicle_sdk.stsp import aes, compact, derived_key, rsa_response

JSON = json
VECTORS = json.loads((Path(__file__).parents[2] / 'protocol' / 'jetour_stsp_vectors.json').read_text())


class Gateway:
    def __init__(self, private):
        self.private = private
        self.config = {'base_url': 'https://fixture.invalid:86', 'app_id': 'fixture-app',
                       'app_secret': 'fixture-only-key', 'brand': 'chery',
                       'public_key_base64': base64.b64encode(private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()}
        self.calls = []
        self.vehicles = copy.deepcopy(VECTORS['vehicles']['input'])
        self.state = copy.deepcopy(VECTORS['state']['input'])
        self.error_code = None
        self.bad_route = False
        self.response_prefix = True
        self.wrong_vin = False
        self.command_mode = ""
        self.last_pcode = None
        self.bad_rsa = False
        self.wrong_user = False
        self.empty_fuel_state = False  # 模拟电车：燃油端点返回空壳
        self.state_by_path = {}
        self.headers = []
        self.device_id = 'fixture-device'

    def close(self):
        pass

    def request(self, method, url, *, headers, json, **kwargs):
        wire = json
        route = urlsplit(url).path
        self.headers.append((route, dict(headers)))
        assert method == 'POST' and route in (AUTH, VEHICLES, STATE, STATE_EV, PERMISSIONS, SCENES, CONTROL, RESULT)
        assert kwargs['allow_redirects'] is False
        assert all(headers[k] == 'jetour' for k in ('tenantId', 'channelCode', 'channel_code', 'X-BIZ-BRAND'))
        token = headers['Access_token']
        secret = 'fixture-server-' + token
        key = derived_key(secret)
        clear = self.private.decrypt(base64.b64decode(wire['body']), padding.PKCS1v15()) if route == AUTH else aes(base64.b64decode(wire['body']), key, False)
        body = JSON.loads(clear)
        fields = {k: v for k, v in wire.items() if k != 'sign'}
        fields['body'] = clear.decode()
        canonical = ''.join(k + '=' + fields[k].strip() + '&' for k in sorted(fields)) + 'secretKey=' + self.config['app_secret']
        assert wire['sign'] == base64.b64encode(hashlib.sha256(canonical.encode()).digest()).decode().upper()
        assert wire['apiCode'] == route
        self.calls.append((route, body, token))
        if route == AUTH:
            assert body['userId'] == '' and body['phoneSn'] == hashlib.md5(self.device_id.encode()).hexdigest()
            result = {'userId': 'fixture-user-' + token, 'aesKey': secret}
        else:
            assert body['userId'] == 'fixture-user-' + token
            if route == VEHICLES:
                assert body['brandCode'] == 'JETOUR'
                result = self.vehicles
            elif route == CONTROL:
                self.last_pcode = body['pcode']
                if self.command_mode == 'password':
                    response = requests.Response(); response.status_code = 200
                    response._content = JSON.dumps({'status': 'FAILED', 'errorCode': '508', 'errorMessage': '车控密码错误'}).encode()
                    return response
                assert body['modelCode'] == 'fixture-model'
                if self.command_mode == 'lost':
                    raise requests.ConnectionError('synthetic interruption')
                result = {'sendId': '' if self.command_mode == 'bad-ack' else 'fixture-command'}
            elif route == RESULT:
                result = {'sendId': 'other' if self.command_mode == 'wrong-ticket' else body['sendId'],
                          'vin': body['vin'], 'status': 'CMD_FAILED' if self.command_mode == 'failed' else 'CMD_SUCCEED',
                          'failedReason': 'synthetic vehicle refusal' if self.command_mode == 'failed' else ''}
            elif route in (STATE, STATE_EV):
                result = copy.deepcopy(self.state_by_path.get(route, self.state))
                if self.empty_fuel_state and route == STATE:
                    result = {'vin': body['vin'], 'isSupplement': '1', 'isAuth': '1'}
                result['vin'] = 'L' + '9' * 16 if self.wrong_vin else body['vin']
            else:
                result = {'vin': body['vin'], 'funs': []}
            result = copy.deepcopy(result)
            if self.wrong_user:
                result['userId'] = 'unrelated-account'
        payload = compact(result).encode()
        if route == AUTH:
            encoded = self.wrap(payload, bad=self.bad_rsa)
        else:
            encoded = aes(payload, key, True)
        response = requests.Response()
        response.status_code = 200
        response._content = compact({'status': 'SUCCEED', 'errorCode': self.error_code or '200',
                                     'apiCode': '/other-origin' + route if self.bad_route else ('/jetour.mychery.com:86' if self.response_prefix else '') + route,
                                     'body': base64.b64encode(encoded).decode()}).encode()
        return response

    def wrap(self, plain, *, bad=False):
        values = self.private.private_numbers()
        result = bytearray()
        for start in range(0, len(plain), 245):
            payload = plain[start:start + 245]
            padded = b'\0\1' + b'\xff' * (253 - len(payload)) + b'\0' + payload
            if bad:
                padded = padded[:2] + b'\x01' + padded[3:]
            number = pow(int.from_bytes(padded, 'big'), values.d, values.public_numbers.n)
            result += number.to_bytes(256, 'big')
        return bytes(result)


class JetourSTSPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.gateway = Gateway(self.private)
        self.client = JetourSTSPClient(sdk_token='tokenA', device_id='fixture-device', http=self.gateway, config=self.gateway.config)
        self.vin = VECTORS['vehicles']['expectedVINs'][0]

    def test_shared_crypto_vectors_match_executed_java(self):
        for row in VECTORS['crypto']:
            self.assertEqual(row['sessionKeyHex'], derived_key(row['aesKeyInput']).hex())
            self.assertEqual(row['signature'], base64.b64encode(hashlib.sha256(row['canonical'].encode()).digest()).decode().upper())
            self.assertEqual(row['encryptedBody'], base64.b64encode(aes(row['plainJson'].encode(), bytes.fromhex(row['sessionKeyHex']), True)).decode())

    def test_auth_list_and_state_bind_current_account(self):
        self.assertEqual({'userId': 'fixture-user-tokenA'}, self.client.sdk_auth())
        values = self.client.vehicles()
        self.assertEqual(VECTORS['vehicles']['expectedVINs'], [v['vin'] for v in values])
        self.assertEqual(VECTORS['vehicles']['sources'], [v['jetourListSources'] for v in values])
        self.assertNotIn('nickname', values[0])  # Bound row wins; shared duplicate does not override it.
        state = self.client.state(self.vin)
        for key, value in VECTORS['state']['expected'].items():
            self.assertEqual(value, state[key], key)
        self.assertEqual('chery', self.gateway.config['brand'])  # No global defaults mutation.
        self.assertEqual(1, sum(route == AUTH for route, _, _ in self.gateway.calls))

    def test_state_auto_falls_back_to_ev_and_caches_choice(self):
        self.gateway.empty_fuel_state = True
        state = self.client.state(self.vin)
        for key, value in VECTORS['state']['expected'].items():
            self.assertEqual(value, state[key], key)
        routes = [x[0] for x in self.gateway.calls]
        self.assertIn(STATE, routes)
        self.assertIn(STATE_EV, routes)  # 空壳后回退到 EV
        before = len(routes)
        self.client.state(self.vin)
        self.assertNotIn(STATE, [x[0] for x in self.gateway.calls[before:]])  # 已缓存，不再试燃油端点

    def test_state_explicit_ev_and_fuel_force_endpoint(self):
        self.client.state(self.vin, ev=True)
        self.assertEqual(STATE_EV, [x[0] for x in self.gateway.calls if x[0] in (STATE, STATE_EV)][0])
        self.gateway.calls.clear()
        self.client.state(self.vin, ev=False)
        self.assertEqual(STATE, [x[0] for x in self.gateway.calls if x[0] in (STATE, STATE_EV)][0])

    def test_shared_routing_recovery_and_unknown_value_contracts(self):
        for case in VECTORS['normalizationCases']:
            value = normalize_jetour_stsp_state(case['input'])
            for key, expected in case['expected'].items():
                self.assertEqual(expected, value[key], (case['name'], key))
        for case in VECTORS['stateRoutingCases']:
            gateway = Gateway(self.private)
            client = JetourSTSPClient(sdk_token='tokenA', device_id='fixture-device', http=gateway, config=gateway.config)
            for step in case['steps']:
                gateway.state_by_path = {STATE: step['general'], STATE_EV: step['ev']}
                before = len(gateway.calls)
                value = client.state(self.vin)
                paths = [path for path, _, _ in gateway.calls[before:] if path in (STATE, STATE_EV)]
                self.assertEqual([STATE if path == 'general' else STATE_EV for path in step['expectedPaths']], paths, case['name'])
                for key, expected in step['expected'].items():
                    self.assertEqual(expected, value[key], (case['name'], key))

    def test_control_credential_is_bound_to_session_and_control_route(self):
        from chery_vehicle_sdk import jetour_client_from_session
        self.client = jetour_client_from_session({'version': 1, 'provider': 'jetour', 'sdk_token': 'tokenA',
            'device_id': 'fixture-device', 'pwd_token': 'synthetic-control-A'}, http=self.gateway, config=self.gateway.config)
        def submit():
            self.client.submit_control(self.vin, 'lock', {'lockType': '0'}, model_code='fixture-model')
            return self.gateway.headers[-1][1].get('pcode_token')
        self.client.state(self.vin)
        self.assertTrue(all('pcode_token' not in header for _, header in self.gateway.headers))
        self.assertEqual('synthetic-control-A', submit())
        self.client.update_credentials(sdk_token='tokenA', device_id='fixture-device')
        self.assertEqual('synthetic-control-A', submit())
        self.client.update_credentials(sdk_token='tokenB', device_id='fixture-device')
        self.assertIsNone(submit())
        self.client.set_control_credential('synthetic-control-B')
        self.client.set_control_credential(None)
        self.assertIsNone(submit())
        self.client.set_control_credential('synthetic-control-B')
        self.client.update_credentials(sdk_token='tokenB', device_id='next-device')
        self.gateway.device_id = 'next-device'
        self.assertIsNone(submit())

    def test_shared_vehicle_permissions_and_missing_car_fail_closed(self):
        granted = VECTORS['vehicles']['expectedVINs'][1]
        self.assertEqual(granted, self.client.permissions(granted)['vin'])
        before = len(self.gateway.calls)
        with self.assertRaises(AuthenticationError):
            self.client.state('L' + '8' * 16)
        self.assertEqual([VEHICLES], [x[0] for x in self.gateway.calls[before:]])

    def test_token_change_reauthenticates_and_never_uses_old_aes(self):
        self.client.state(self.vin)
        self.client.update_credentials(sdk_token='tokenB', device_id='fixture-device')
        self.client.state(self.vin)
        auths = [token for route, _, token in self.gateway.calls if route == AUTH]
        self.assertEqual(['tokenA', 'tokenB'], auths)

    def test_rejects_wrong_vin_response_and_unrelated_route(self):
        self.gateway.wrong_vin = True
        with self.assertRaises(ProtocolError):
            self.client.state(self.vin)
        self.gateway.wrong_vin = False
        self.gateway.bad_route = True
        with self.assertRaises(ProtocolError):
            self.client.vehicles()

    def test_business_failure_is_not_treated_as_success(self):
        self.gateway.error_code = '403'
        with self.assertRaises(BusinessError):
            self.client.sdk_auth()
        self.assertEqual(1, len(self.gateway.calls))

    def test_strict_rsa_padding_reused_and_empty_rejected(self):
        self.gateway.bad_rsa = True
        with self.assertRaises(ProtocolError):
            self.client.sdk_auth()
        with self.assertRaises(ProtocolError):
            rsa_response(b'', self.private.public_key())

    def test_unknown_lock_and_bool_door_do_not_become_normal(self):
        value = normalize_jetour_stsp_state({'lockParameter': 'true', 'unlockStatus': '1', 'lfbfDoor': True, 'soc': None})
        self.assertEqual('0xFFFF', value['doorLock'])
        self.assertEqual('0xFFFF', value['frontLeftDoor'])
        self.assertIsNone(value['electricitySurplus'])
        self.assertNotIn('trunkDoor', value)
        self.assertNotIn('stspRawTrunkDoor', value)
        raw = {'doorLock': '1', 'lockParameter': True, 'latitude': '0', 'longitude': '0'}
        normalized = normalize_jetour_stsp_state(raw)
        self.assertEqual('1', normalized['stspRawDoorLock'])
        self.assertNotIn('latitude', normalized)
        self.assertEqual('0', normalized['lat'])
        self.assertEqual('1', raw['doorLock'])

    def test_malformed_list_and_empty_list_do_not_allow_state_fallback(self):
        self.gateway.vehicles = {'bindDtos': [], 'grantDtos': []}
        with self.assertRaises(AuthenticationError):
            self.client.state(self.vin)
        self.assertNotIn(STATE, [x[0] for x in self.gateway.calls])
        self.gateway.vehicles = {'bindDtos': [{'vin': 'bad'}], 'grantDtos': []}
        with self.assertRaises(ProtocolError):
            self.client.vehicles()

    def test_duplicate_in_same_list_and_wrong_account_are_rejected(self):
        row = self.gateway.vehicles['bindDtos'][0]
        self.gateway.vehicles['bindDtos'].append(copy.deepcopy(row))
        with self.assertRaises(ProtocolError):
            self.client.vehicles()
        self.gateway.vehicles['bindDtos'].pop()
        self.gateway.wrong_user = True
        with self.assertRaises(ProtocolError):
            self.client.vehicles()


if __name__ == '__main__':
    unittest.main()


class JetourFullFlowTests(unittest.TestCase):
    setUpClass = JetourSTSPTests.__dict__["setUpClass"]
    setUp = JetourSTSPTests.setUp
    def test_submit_once_and_query_original_receipt(self):
        journal = []
        ticket = self.client.submit_control(self.vin, 'lock', {'lockType': '0'}, model_code='fixture-model',
            before_submit=lambda pending: journal.append((pending, len(self.gateway.calls))))
        self.assertFalse(journal[0][0].accepted)
        self.assertEqual('fixture-command', ticket.seq)
        self.assertEqual('success', self.client.wait_for_command(ticket, timeout=1, interval=.01).status)
        self.assertEqual(1, sum(x[0] == CONTROL for x in self.gateway.calls))
        self.gateway.command_mode = 'failed'
        self.assertIn('synthetic vehicle refusal', self.client.command_result(ticket).message)
        self.gateway.command_mode = 'wrong-ticket'
        with self.assertRaises(ProtocolError): self.client.command_result(ticket)

    def test_preparation_failure_never_sends_and_lost_ack_never_retries(self):
        from chery_vehicle_sdk.errors import CommandUncertain
        def stop(_): raise RuntimeError('journal unavailable')
        with self.assertRaises(RuntimeError):
            self.client.submit_command(self.vin, {'code': 'FindCar', 'value': 0}, model_code='fixture-model', before_submit=stop)
        self.assertFalse(any(x[0] == CONTROL for x in self.gateway.calls))
        for mode in ('lost', 'bad-ack'):
            self.gateway.command_mode = mode
            before = sum(x[0] == CONTROL for x in self.gateway.calls)
            with self.assertRaises(CommandUncertain) as error:
                self.client.submit_command(self.vin, {'code': 'FindCar', 'value': 0}, model_code='fixture-model')
            self.assertFalse(error.exception.ticket.accepted)
            self.assertEqual(before+1, sum(x[0] == CONTROL for x in self.gateway.calls))
        with self.assertRaises(ValueError): self.client.submit_command(self.vin, {'code': 'FindCar'}, model_code='')

    def test_account_headers_manual_captcha_and_session(self):
        from chery_vehicle_sdk import JetourAccountClient, jetour_client_from_session
        calls = []
        class AccountHTTP:
            def request(inner, method, url, **kwargs):
                calls.append((url, kwargs))
                response = requests.Response(); response.status_code = 200
                response._content = json.dumps({'status': 200, 'data': {'accessToken': 'access', 'externalToken': {'sdkToken': 'sdk'}}}).encode()
                return response
        account = JetourAccountClient(device_id='stable-device', http=AccountHTTP(), profile='java')
        phone = '1' + '3800000000'
        account.send_sms(phone, slide_verify_param={'verified': 'manual-result'})
        self.assertNotIn('tenantId', calls[-1][1]['headers'])
        self.assertEqual({'verified': 'manual-result'}, calls[-1][1]['json']['slideVerifyParam'])
        session = account.login_sms(phone, '123456')
        self.assertEqual('stable-device', calls[-1][1]['json']['deviceId'])
        self.assertEqual('jetour', calls[-1][1]['headers']['channelCode'])
        self.assertEqual({'version','provider','device_id','access_token','sdk_token','pwd_token'}, set(session))
        self.assertIsInstance(jetour_client_from_session(session, config=self.gateway.config, http=self.gateway), JetourSTSPClient)
        account.login(phone, 'synthetic-password')
        self.assertEqual('synthetic-password', calls[-1][1]['json']['password'])
        self.assertNotIn('password', session)

    def test_control_credential_passes_through_and_508_is_not_retried(self):
        self.gateway.command_mode = 'password'
        with self.assertRaises(BusinessError) as rejected:
            self.client.submit_control(self.vin,'lock',{'lockType':'0'},model_code='fixture-model',pcode='654321')
        self.assertEqual('508',rejected.exception.code)
        self.assertEqual('车控密码错误',rejected.exception.server_message)
        self.assertEqual('654321',self.gateway.last_pcode)
        self.assertEqual(1,sum(x[0]==CONTROL for x in self.gateway.calls))
        self.assertNotIn('654321',repr(self.client))
