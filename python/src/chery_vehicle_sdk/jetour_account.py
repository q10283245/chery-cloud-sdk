"""Jetour UAA account operations from the supplied Java client."""
import copy
import re
import threading

import requests

from .errors import AuthenticationError, BusinessError, ProtocolError, TransportError
from .jetour_stsp import JetourSTSPClient, _text

BASE = 'https://uaa-consumer.jetour.com.cn'
PASSWORD = '/api/v1/uaa/mobile/token'
SMS = '/api/v1/common/mobile/sms'
SMS_LOGIN = '/api/v1/uaa/mobile/mobile-code-login'


class JetourAccountClient:
    def __init__(self, *, device_id, http=None, timeout=20):
        self.device_id = _text(device_id, 'device ID', 256)
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)) or not 0 < timeout <= 120:
            raise ValueError('Invalid timeout')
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

    def _post(self, path, body):
        headers = {'Content-Type': 'application/json; charset=UTF-8', 'User-Agent': 'okhttp/4.12.0',
                   'agent': 'android', 'request-channel': 'app', 'appVersion': '3.2.92',
                   'appVersionCode': '30292', 'Accept': 'application/json, text/plain, */*'}
        if path != SMS:
            headers.update({'tenantId': 'jetour', 'channelCode': 'jetour', 'X-BIZ-BRAND': 'jetour'})
        try:
            response = self.http.request('POST', BASE + path, json=body, headers=headers,
                                         timeout=self.timeout, allow_redirects=False)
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
        if str(result.get('status')) not in ('200', 'SUCCEED'):
            raise BusinessError(result.get('error', result.get('code', result.get('status', 'missing'))),
                                path, server_message=result.get('message', result.get('msg', '')))
        return result

    def send_sms(self, phone, *, slide_verify_param=None):
        """Sends one SMS. Supply verification data obtained by the user's captcha UI."""
        self._phone(phone)
        if slide_verify_param is not None and not isinstance(slide_verify_param, (dict, str)):
            raise ValueError('Invalid slide verification parameter')
        with self._lock:
            self._post(SMS, {'mobile': phone, 'template': 'register_verification_code',
                             'slideVerifyParam': copy.deepcopy(slide_verify_param), 'version': '3.2.92'})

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

    def login(self, phone, password):
        self._phone(phone)
        if not isinstance(password, str) or not password or len(password.encode()) > 4096:
            raise ValueError('Invalid password')
        with self._lock:
            return self._session(self._post(PASSWORD, {'username': phone, 'password': password}))

    def login_sms(self, phone, code, *, device_model='Google'):
        self._phone(phone)
        if not isinstance(code, str) or not re.fullmatch(r'[0-9]{4,8}', code):
            raise ValueError('Invalid verification code')
        _text(device_model, 'device model', 256)
        with self._lock:
            return self._session(self._post(SMS_LOGIN, {
                'mobile': phone, 'verificationCode': code, 'source': 20, 'deviceModel': device_model,
                'deviceType': 'android', 'deviceId': self.device_id}))

    def close(self):
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def jetour_client_from_session(session, **options):
    """Session contains credentials. Persist it using the host's encrypted storage."""
    if not isinstance(session, dict) or type(session.get('version')) is not int or session.get('version') != 1 or session.get('provider') != 'jetour':
        raise ValueError('Invalid Jetour session')
    pwd = session.get('pwd_token') or session.get('pcode_token')
    if pwd:
        options.setdefault('pcode_token', pwd)
    return JetourSTSPClient(sdk_token=session.get('sdk_token'), device_id=session.get('device_id'), **options)
