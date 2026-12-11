"""Jetour App account flow, with an explicit legacy Java compatibility profile."""
import base64
import copy
import re
import threading

import requests

from .crypto import app_encrypt, compact, login_password
from .errors import AuthenticationError, BusinessError, ProtocolError, TransportError
from .jetour_stsp import JetourSTSPClient, _text

BASE = 'https://uaa-consumer.jetour.com.cn'
PASSWORD = '/api/v1/uaa/mobile/token'
APP_PASSWORD = '/api/v1/uaa/mobile/token/secret'
SECRET = '/api/v1/common/secret'
SMS = '/api/v1/common/mobile/sms'
SMS_LOGIN = '/api/v1/uaa/mobile/mobile-code-login'
APP_BODY_KEY = base64.b64decode('vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=')


class JetourAccountClient:
    def __init__(self, *, device_id, http=None, timeout=20, profile='app'):
        self.device_id = _text(device_id, 'device ID', 256)
        if profile not in ('app', 'java'):
            raise ValueError('Invalid Jetour account profile')
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)) or not 0 < timeout <= 120:
            raise ValueError('Invalid timeout')
        self._profile = profile
        self.timeout = timeout
        self.http = http if http is not None else requests.Session()
        if http is None:
            self.http.trust_env = False
        self._lock = threading.RLock()

    def __repr__(self):
        return 'JetourAccountClient([redacted])'

    @staticmethod
    def _phone(phone):
        if not isinstance(phone, str) or not re.fullmatch(r'1[3-9][0-9]{9}', phone):
            raise ValueError('Invalid phone')

    def _verification(self, value, *, login=False):
        if value is not None and not isinstance(value, dict) and not (self._profile == 'java' and not login and isinstance(value, str)):
            raise ValueError('Expected manual verification object or None')
        if self._profile == 'java' and login and value is not None:
            raise ValueError('Java login profile does not support verification objects')
        compact(value)  # Reject malformed JSON before sending any request.
        return copy.deepcopy(value)

    def _post(self, path, body):
        if self._profile == 'java':
            headers = {'Content-Type': 'application/json; charset=UTF-8', 'User-Agent': 'okhttp/4.12.0',
                       'agent': 'android', 'request-channel': 'app', 'appVersion': '3.2.92',
                       'appVersionCode': '30292', 'Accept': 'application/json, text/plain, */*'}
            if path != SMS:
                headers.update({'tenantId': 'jetour', 'channelCode': 'jetour', 'X-BIZ-BRAND': 'jetour'})
            request = {'json': body}
        else:
            headers = {'Content-Type': 'application/json; charset=UTF-8', 'Accept': 'application/json, text/plain, */*',
                       'Accept-Language': 'zh-CN,zh;q=0.9', 'agent': 'android', 'encryptFlag': 'true',
                       'App-Version': '3.2.93', 'App-Bundle-Id': 'com.jetour.traveller',
                       'App-Build-Number': '26113001', 'App-OS': 'Android', 'App-OS-Version': '33',
                       'App-Device-Model': 'generic'}
            request = {'params': {'encryptParam': app_encrypt('access_token=&terminal=3', APP_BODY_KEY)},
                       'data': app_encrypt(compact({**body, 'terminal': 3}), APP_BODY_KEY)}
        try:
            response = self.http.request('POST', BASE + path, headers=headers,
                                         timeout=self.timeout, allow_redirects=False, **request)
        except requests.RequestException:
            raise TransportError('Jetour account transport failed; request not retried') from None
        if response.status_code == 401:
            raise AuthenticationError('Jetour account HTTP 401')
        if response.status_code != 200:
            raise TransportError('Jetour account HTTP status ' + str(response.status_code))
        if len(response.content) > 1024 * 1024:
            raise ProtocolError('Jetour account response exceeds limit')
        try:
            result = response.json()
        except (ValueError, TypeError):
            raise ProtocolError('Invalid Jetour account JSON') from None
        if not isinstance(result, dict):
            raise ProtocolError('Jetour account response must be an object')
        status = str(result.get('status'))
        if status != '200' and not (self._profile == 'java' and status == 'SUCCEED'):
            messages = list(dict.fromkeys(result[k] for k in ('message', 'msg', 'error') if isinstance(result.get(k), str) and result[k]))
            raise BusinessError(result.get('status') or result.get('code') or 'missing', path,
                                server_message='；'.join(messages))
        return result

    def send_sms(self, phone, *, slide_verify_param=None):
        """Send one SMS; manual verification data is forwarded without solving/retry."""
        self._phone(phone)
        proof = self._verification(slide_verify_param)
        body = {'mobile': phone}
        if self._profile == 'java':
            body.update(template='register_verification_code', slideVerifyParam=proof, version='3.2.92')
        elif proof is not None:
            body['slideVerifyParam'] = proof
        with self._lock:
            self._post(SMS, body)

    def _session(self, response):
        data = response.get('data')
        if not isinstance(data, dict) or not isinstance(data.get('externalToken'), dict):
            raise ProtocolError('Jetour login is missing token data')
        try:
            sdk = _text(data['externalToken'].get('sdkToken'), 'SDK token')
            access = _text(data.get('accessToken'), 'access token')
        except ValueError:
            raise ProtocolError('Invalid Jetour login token data') from None
        # pwdToken（BFG JWT）是车控必需的 pcode_token 请求头来源。
        pwd = data.get('pwdToken') or data.get('pcodeToken') or data['externalToken'].get('pwdToken')
        return {'version': 1, 'provider': 'jetour', 'device_id': self.device_id,
                'sdk_token': sdk, 'access_token': access,
                'pwd_token': pwd if self._valid_pwd(pwd) else None}

    @staticmethod
    def _valid_pwd(value):
        return isinstance(value, str) and 0 < len(value) <= 4096 and all(33 <= ord(c) <= 126 for c in value)

    def _app_login(self, phone, secret, *, password, proof, device_model):
        material = self._post(SECRET, {'algorithm': 'aes', 'username': phone}).get('data')
        if not isinstance(material, dict) or not all(isinstance(material.get(k), str) for k in ('random', 'iv')):
            raise ProtocolError('Jetour login encryption material missing')
        try:
            encoded = login_password(secret, material['random'], material['iv'])
        except (ValueError, TypeError):
            raise ProtocolError('Invalid Jetour login encryption material') from None
        body = {'username': phone, 'password': encoded, 'client_id': 'bigapp'} if password else {
            'mobile': phone, 'verificationCode': encoded, 'isCreatePassword': False}
        body.update(slideVerifyParam=proof, source=2, deviceModel=device_model, version='3.2.93',
                    devicePlatform='android', deviceBrand='generic', osVersion='33', devToken='', deviceId=self.device_id)
        return self._session(self._post(APP_PASSWORD if password else SMS_LOGIN, body))

    def login(self, phone, password, *, slide_verify_param=None):
        self._phone(phone)
        if not isinstance(password, str) or not password or len(password.encode()) > 4096:
            raise ValueError('Invalid password')
        proof = self._verification(slide_verify_param, login=True)
        with self._lock:
            if self._profile == 'java':
                return self._session(self._post(PASSWORD, {'username': phone, 'password': password}))
            return self._app_login(phone, password, password=True, proof=proof, device_model='generic')

    def login_sms(self, phone, code, *, device_model=None, slide_verify_param=None):
        self._phone(phone)
        if not isinstance(code, str) or not re.fullmatch(r'[0-9]{4,8}', code):
            raise ValueError('Invalid verification code')
        model = _text(device_model if device_model is not None else ('Google' if self._profile == 'java' else 'generic'), 'device model', 256)
        proof = self._verification(slide_verify_param, login=True)
        with self._lock:
            if self._profile == 'java':
                return self._session(self._post(SMS_LOGIN, {'mobile': phone, 'verificationCode': code, 'source': 20,
                    'deviceModel': model, 'deviceType': 'android', 'deviceId': self.device_id}))
            return self._app_login(phone, code, password=False, proof=proof, device_model=model)

    def close(self):
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def jetour_client_from_session(session, **options):
    """Persist explicit session credentials using the host's encrypted storage."""
    if not isinstance(session, dict) or type(session.get('version')) is not int or session.get('version') != 1 or session.get('provider') != 'jetour':
        raise ValueError('Invalid Jetour session')
    pwd = session.get('pwd_token') or session.get('pcode_token')
    if pwd:
        options.setdefault('pcode_token', pwd)
    return JetourSTSPClient(sdk_token=session.get('sdk_token'), device_id=session.get('device_id'), **options)
