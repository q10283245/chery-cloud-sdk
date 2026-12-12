import base64
import json
import unittest
from urllib.parse import urlsplit
import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from chery_vehicle_sdk import JetourAccountClient
from chery_vehicle_sdk.errors import BusinessError, ProtocolError, TransportError

KEY = base64.b64decode('vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=')
RANDOM = '0123456789abcdef'
IV = 'abcdef0123456789'


def decrypt(raw, key, iv):
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = d.update(raw) + d.finalize()
    u = PKCS7(128).unpadder()
    return (u.update(padded) + u.finalize()).decode()


def outer(value):
    raw = base64.b64decode(value.replace('-', '+'))
    return decrypt(raw[16:], KEY, raw[:16]), raw[:16]


class AppHTTP:
    def __init__(self, test, mode=''):
        self.test, self.mode, self.calls = test, mode, []

    def request(self, method, url, *, headers, data, params, **options):
        t = self.test
        self.calls.append(urlsplit(url).path)
        t.assertEqual('POST', method)
        t.assertEqual('uaa-consumer.jetour.com.cn', urlsplit(url).hostname)
        t.assertFalse(options['allow_redirects'])
        t.assertEqual('true', headers['encryptFlag'])
        t.assertEqual('com.jetour.traveller', headers['App-Bundle-Id'])
        for key in ('tenantId', 'channelCode', 'X-BIZ-BRAND'):
            t.assertNotIn(key, headers)
        query, qiv = outer(params['encryptParam'])
        body, biv = outer(data)
        t.assertEqual('access_token=&terminal=3', query)
        t.assertNotEqual(qiv, biv)
        fields = json.loads(body)
        t.assertEqual(3, fields.pop('terminal'))
        route = self.calls[-1]
        status, result = 200, None
        if route.endswith('/sms'):
            t.assertEqual({'mobile', 'slideVerifyParam'} if 'slideVerifyParam' in fields else {'mobile'}, set(fields))
            if 'slideVerifyParam' in fields: t.assertEqual({'verified': 'manual'}, fields['slideVerifyParam'])
        elif route.endswith('/secret') and '/token/' not in route:
            t.assertEqual('aes', fields['algorithm'])
            result = {'random': 'bad' if self.mode == 'bad-material' else RANDOM, 'iv': IV}
            if self.mode == 'rejected': status, result = 400, None
            if self.mode == 'lost': raise requests.ConnectionError('synthetic interruption')
        else:
            t.assertEqual(2, fields['source'])
            t.assertEqual('stable-app-device', fields['deviceId'])
            t.assertEqual('android', fields['devicePlatform'])
            t.assertNotIn('deviceType', fields)
            t.assertEqual({'verified': 'manual'}, fields['slideVerifyParam'])
            encoded = fields['password' if '/token/' in route else 'verificationCode']
            plain = decrypt(base64.b64decode(encoded), RANDOM.encode(), IV.encode())
            t.assertEqual(('test-pass' if '/token/' in route else '001234') + '|' + RANDOM, plain)
            if '/token/' in route: t.assertEqual('bigapp', fields['client_id'])
            else: t.assertIs(fields['isCreatePassword'], False)
            result = {'accessToken': 'access', 'externalToken': {'sdkToken': 'sdk'}}
        response = requests.Response(); response.status_code = 200
        response._content = json.dumps({'status': status, 'error': None, 'message': None, 'data': result}).encode()
        return response


class JetourAppAccountTests(unittest.TestCase):
    def test_default_app_sms_and_login_encrypt_both_layers(self):
        http = AppHTTP(self); client = JetourAccountClient(device_id='stable-app-device', http=http)
        phone = '1' + '3800000000'
        client.send_sms(phone)
        client.send_sms(phone, slide_verify_param={'verified': 'manual'})
        session = client.login_sms(phone, '001234', slide_verify_param={'verified': 'manual'})
        self.assertEqual(['version', 'provider', 'device_id', 'sdk_token', 'access_token', 'pwd_token'], list(session))
        self.assertEqual('sdk', session['sdk_token'])
        client.login(phone, 'test-pass', slide_verify_param={'verified': 'manual'})
        self.assertEqual(6, len(http.calls))  # one SMS, secret+login twice, never a fallback
        self.assertNotIn('test-pass', repr(client))

    def test_missing_error_fields_keep_business_status_and_never_fallback(self):
        http = AppHTTP(self, 'rejected'); client = JetourAccountClient(device_id='stable-app-device', http=http)
        with self.assertRaises(BusinessError) as result:
            client.login_sms('1' + '3800000000', '001234')
        self.assertEqual('400', result.exception.code)
        self.assertEqual(['/api/v1/common/secret'], http.calls)

    def test_bad_material_or_transport_stops_before_login(self):
        for mode, error in [('bad-material', ProtocolError), ('lost', TransportError)]:
            http = AppHTTP(self, mode)
            with self.assertRaises(error):
                JetourAccountClient(device_id='stable-app-device', http=http).login_sms('1' + '3800000000', '001234')
            self.assertEqual(1, len(http.calls))

    def test_invalid_proof_and_profile_send_nothing(self):
        http = AppHTTP(self)
        for profile in ('', 'unknown'):
            with self.assertRaises(ValueError): JetourAccountClient(device_id='stable-app-device', http=http, profile=profile)
        with self.assertRaises(ValueError):
            JetourAccountClient(device_id='stable-app-device', http=http).login_sms('1' + '3800000000', '001234', slide_verify_param='string')
        self.assertFalse(http.calls)
