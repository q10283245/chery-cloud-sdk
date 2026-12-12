"""Jetour Java-compatible STSP vehicle operations."""
import base64
import copy
import hashlib
import json
import math
import re
import threading
import time
from contextlib import contextmanager
from importlib.resources import files
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .errors import AuthenticationError, BusinessError, ProtocolError, TransportError, UnsupportedFeature
from .crypto import ntsp_sign, random_nonce
from .control_catalog import control_catalog, prepare_control, validate_control_semantics
from . import stsp
from .models import CommandTicket, CommandResult
from .errors import CommandTimeout, CommandUncertain
from .stsp import aes, compact, derived_key, envelope, rsa_response

AUTH = '/app-vehicle/v1/appKey/sdkAuth'
VEHICLES = '/app-btkey/v1/btKey/queryBindList'
# 实测：EV 端点对燃油车（如 X90 PLUS）返回全 null；官方 App 使用 queryVehStatus。
STATE = '/app-vehicle/v2/appVehicle/queryVehStatus'
STATE_EV = '/app-vehicle/v2/appVehicle/queryVehStatusEV'
PERMISSIONS = '/app-vehicle/v1/appVehicle/getVehFuns'
SCENES = '/app-vehicle/v1/appVehicle/getSceneControlTask'
CONTROL = '/app-vehicle/v1/appVehicle/remoteControl'
RESULT = '/app-vehicle/v1/appVehicle/remote/result'
NTSP_STATE = '/asd/v1/rt/data'
NTSP_PUBLIC_KEY = '/asd/v1/password/getPublicKey'
NTSP_PASSWORD_VALID = '/asd/v1/password/valid'
NTSP_RESULT = '/asd/v1/vehicle/control/result'
_NTSP_ACTIONS = {
    'find_car': ('/asc/v1/vc/findCar', {'controlType': 1}),
    'lock': ('/asc/v1/vc/lockControl', {'lockType': '0'}),
    'unlock': ('/asc/v1/vc/lockControl', {'lockType': '1'}),
}
_NTSP_CATALOG = control_catalog()
_NTSP_CONTROL_PATHS = frozenset(path for path, _ in _NTSP_ACTIONS.values()) | frozenset(
    spec['path'] for spec in _NTSP_CATALOG.values())
_NTSP_ROUTES = frozenset((NTSP_STATE, NTSP_PUBLIC_KEY, NTSP_PASSWORD_VALID, NTSP_RESULT,
                           *_NTSP_CONTROL_PATHS))
_NTSP_CACHE_LIMIT_MS = 604800000
_ROUTES = frozenset((AUTH, VEHICLES, STATE, PERMISSIONS, SCENES, CONTROL, RESULT))
_RESPONSE_PREFIX = '/jetour.mychery.com:86'
# 服务端对“错误类型”的车况接口返回空壳：只有 vin/isSupplement/isAuth，
# 其余字段全为 null。用这些字段判断响应是否含真实车况数据。
_STATE_SIGNALS = frozenset(('vehStatus', 'mileage', 'drivMileage', 'fuelLevel',
                            'soc', 'batteryCapacity', 'electricEnduranceMileage', 'electricitySurplus',
                            'lfbfDoor', 'rhbfDoor', 'lrbfDoor', 'rrbfDoor', 'doorLock',
                            'lockParameter', 'fortification', 'airCondSwitch', 'batteryVoltage'))


def state_has_data(payload):
    """响应是否含真实车况字段（用于 EV/燃油接口自动选择与回退）。
    只给服务端 raw 响应使用；归一化后 doorLock 等会带 0xFFFF 哨兵，不可再据此判断。"""
    return isinstance(payload, dict) and any(
        ((isinstance(payload.get(key), str) and payload[key] not in ('', '0xFFFF')) or
         type(payload.get(key)) in (bool, int) or
         (type(payload.get(key)) is float and math.isfinite(payload[key])))
        for key in _STATE_SIGNALS)


def _text(value, name, maximum=8192):
    if not isinstance(value, str) or not value or len(value) > maximum or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError('Invalid Jetour ' + name)
    return value


def _vin(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError('Invalid VIN')
    result = value.strip().upper()
    if not re.fullmatch(r'[A-HJ-NPR-Z0-9]{17}', result):
        raise ValueError('Invalid VIN')
    return result


def _identity(value):
    if type(value) is int and 0 <= value <= 9007199254740991:
        return str(value)
    if isinstance(value, str):
        try:
            return _text(value, 'authenticated user', 256)
        except ValueError:
            pass
    raise ProtocolError('Invalid Jetour account identifier')


def normalize_jetour_stsp_state(raw):
    """Preserve raw data; use the observed Jetour bool lock field, not unlockStatus."""
    if not isinstance(raw, dict):
        raise ProtocolError('Jetour state must be an object')
    out = copy.deepcopy(raw)
    if 'doorLock' in raw:
        out['stspRawDoorLock'] = copy.deepcopy(raw['doorLock'])
    lock = raw.get('lockParameter')
    if type(lock) is bool:
        out['doorLock'] = '0' if lock else '1'
    elif 'fortification' in raw and str(raw['fortification']) in ('0', '1'):
        # 非 EV 车况用 fortification（与设防指令 Fortification 同语义：0=锁止，1=解锁）
        out['stspRawFortification'] = raw['fortification']
        out['doorLock'] = '0' if str(raw['fortification']) == '0' else '1'
    else:
        out['doorLock'] = '0xFFFF'
    for source, target in [('lfbfDoor', 'frontLeftDoor'), ('rhbfDoor', 'frontRightDoor'),
                           ('lrbfDoor', 'backLeftDoor'), ('rrbfDoor', 'backRightDoor')]:
        value = raw.get(source)
        out[target] = value if type(value) in (str, int) and value in ('0', '1', 0, 1) else '0xFFFF'
    if 'trunkDoor' in raw:
        out['stspRawTrunkDoor'] = copy.deepcopy(raw['trunkDoor'])
        trunk = raw['trunkDoor']
        enum = str(int(trunk)) if type(trunk) in (int, float) and trunk in (0, 1, 2) else trunk
        out['trunkDoor'] = {'0': '0', '1': '1', '2': '0'}.get(enum, '0xFFFF') if isinstance(enum, str) else '0xFFFF'
    for source, target in [('soc', 'electricitySurplus'), ('electricEnduranceMileage', 'electricitymileage'),
                           ('latitude', 'lat'), ('longitude', 'lon')]:
        if source in raw:
            out[target] = copy.deepcopy(raw[source])
    out.pop('latitude', None)
    out.pop('longitude', None)
    return out


class JetourSTSPClient:
    """Uses the supplied Jetour SDK token with its own account/device-bound AES session.

    The default profile follows the supplied Java implementation, not the historical iOS appId.
    Construction/update do not perform HTTP. Requests use fixed routes and single attempts.
    """
    def __init__(self, *, sdk_token, device_id, config=None, http=None, timeout=20,
                 pcode_token=None):
        defaults = json.loads(files('chery_vehicle_sdk').joinpath('stsp_defaults.json').read_text()) if config is None else config
        self._config = copy.deepcopy(defaults)
        if not isinstance(self._config, dict):
            raise ValueError('Invalid Jetour STSP configuration')
        parsed = urlsplit(self._config.get('base_url', ''))
        if parsed.scheme != 'https' or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
            raise ValueError('Jetour STSP requires an HTTPS origin')
        _text(self._config.get('app_id'), 'app id', 256)
        _text(self._config.get('app_secret'), 'app configuration', 4096)
        self._key = load_der_public_key(base64.b64decode(self._config['public_key_base64'], validate=True))
        if not hasattr(self._key, 'encrypt') or self._key.key_size != 2048:
            raise ValueError('Jetour requires an RSA2048 key')
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 120:
            raise ValueError('Invalid timeout')
        self._lock = threading.RLock()
        self._sdk_token = _text(sdk_token, 'SDK token')
        self._device_id = _text(device_id, 'device ID', 256)
        # 车控凭证（登录响应 pwdToken / BFG JWT）。服务端用 pcode_token 请求头校验，
        # 仅填 body 的 pcode 会返回 508「车控密码错误」。
        self._pcode_token = _text(pcode_token, 'control credential', 4096) if pcode_token else None
        self._auth = None
        self._ntsp_credential = None
        self._ntsp_last_seq = 0
        self._ntsp_busy = False
        self._state_paths = {}  # vin -> selected state path, cached after auto-detection
        self.timeout = timeout
        self.http = http if http is not None else requests.Session()
        if http is None:
            self.http.trust_env = False
    def __repr__(self):
        return 'JetourSTSPClient([redacted])'

    def set_control_credential(self, pcode_token):
        """设置登录响应里的 pwdToken（BFG JWT），车控请求会带上 pcode_token 头。"""
        value = None if pcode_token is None or pcode_token == '' else _text(pcode_token, 'control credential', 4096)
        with self._lock:
            self._pcode_token = value

    def update_credentials(self, *, sdk_token, device_id):
        token = _text(sdk_token, 'SDK token')
        device = _text(device_id, 'device ID', 256)
        with self._lock:
            if (token, device) != (self._sdk_token, self._device_id):
                self._pcode_token = None
                self._ntsp_credential = None
            self._sdk_token, self._device_id = token, device
            self._auth = None
            self._state_paths.clear()

    def close(self):
        with self._lock:
            self._auth = None
            self._ntsp_credential = None
            self._state_paths.clear()
            self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _request(self, path, body, *, key=None, before_send=None, timeout=None):
        if (path not in _ROUTES and path != STATE_EV) or (path in (CONTROL, RESULT, SCENES) and key is None):
            raise ValueError('Unsupported Jetour route or missing authenticated session')
        plain = compact(body).encode('utf-8')
        encrypted = self._key.encrypt(plain, padding.PKCS1v15()) if key is None else aes(plain, key, True)
        wire = envelope(self._config, path, body, encrypted)
        headers = {'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'okhttp/4.12.0',
                   'Access_token': self._sdk_token, 'tenantId': 'jetour', 'channelCode': 'jetour',
                   'channel_code': 'jetour', 'X-BIZ-BRAND': 'jetour'}
        if path == CONTROL and self._pcode_token:
            headers['pcode_token'] = self._pcode_token
        if path == CONTROL and before_send is not None:
            before_send()
        try:
            response = self.http.request('POST', self._config['base_url'].rstrip('/') + path,
                                         headers=headers, json=wire, timeout=self.timeout if timeout is None else min(self.timeout, timeout), allow_redirects=False)
        except requests.RequestException:
            raise TransportError('Jetour STSP transport failed; request not retried') from None
        if response.status_code == 401:
            self._auth = None
            self._ntsp_credential = None
            raise AuthenticationError('Jetour STSP HTTP 401')
        if response.status_code != 200:
            raise TransportError('Jetour STSP HTTP status ' + str(response.status_code))
        if len(response.content) > 1024 * 1024:
            raise ProtocolError('Jetour STSP response exceeds limit')
        try:
            value = response.json()
        except (TypeError, ValueError):
            raise ProtocolError('Jetour STSP response is not JSON') from None
        if not isinstance(value, dict):
            raise ProtocolError('Jetour STSP response must be an object')
        if value.get('status') != 'SUCCEED' or str(value.get('errorCode')) != '200':
            message = '；'.join(str(value[k]) for k in ('errorMessage', 'extMessage') if value.get(k))
            raise BusinessError(value.get('errorCode', 'missing'), path, server_message=message)
        route = value.get('apiCode')
        if route is not None and route not in (path, _RESPONSE_PREFIX + path):
            raise ProtocolError('Jetour STSP response route mismatch')
        try:
            carrier = value['body']
            if not isinstance(carrier, str):
                raise ValueError()
            data = base64.b64decode(re.sub(r'[ \t\r\n]', '', carrier), validate=True)
            opened = rsa_response(data, self._key) if key is None else aes(data, key, False)
            clear = json.loads(opened)
        except (KeyError, TypeError, ValueError):
            raise ProtocolError('Invalid Jetour STSP response body') from None
        if not isinstance(clear, dict):
            raise ProtocolError('Jetour STSP payload must be an object')
        return clear

    def _ensure_auth(self):
        if self._auth is None:
            auth = self._request(AUTH, {'userId': '', 'phoneSn': hashlib.md5(self._device_id.encode()).hexdigest(),
                                        'osType': 'ANDROID', 'osVersion': '33', 'deviceToken': ''})
            user, key = auth.get('userId'), auth.get('aesKey')
            if not isinstance(key, str) or not key:
                raise ProtocolError('Jetour sdkAuth is missing userId/aesKey')
            self._auth = {'userId': _identity(user), 'key': derived_key(_text(key, 'session key', 4096))}
        return self._auth

    def _check_returned_user(self, payload):
        if 'userId' in payload and _identity(payload['userId']) != self._ensure_auth()['userId']:
            raise ProtocolError('Jetour response account mismatch')

    def sdk_auth(self):
        """Only expose the account identifier, never its AES material."""
        with self._lock:
            return {'userId': self._ensure_auth()['userId']}

    def vehicles(self):
        with self._lock:
            auth = self._ensure_auth()
            data = self._request(VEHICLES, {'brandCode': 'JETOUR', 'userId': auth['userId']}, key=auth['key'])
            self._check_returned_user(data)
            if any(not isinstance(data.get(key), list) for key in ('bindDtos', 'grantDtos')):
                raise ProtocolError('Jetour vehicle lists are missing')
            if len(data['bindDtos']) + len(data['grantDtos']) > 4096:
                raise ProtocolError('Jetour vehicle list exceeds limit')
            result = {}
            for key, label in (('bindDtos', 'bound'), ('grantDtos', 'granted')):
                seen = set()
                for row in data[key]:
                    if not isinstance(row, dict) or not isinstance(row.get('vin'), str):
                        raise ProtocolError('Malformed Jetour vehicle')
                    try:
                        vin = _vin(row['vin'])
                    except ValueError:
                        raise ProtocolError('Malformed Jetour vehicle VIN') from None
                    if row['vin'] != vin:
                        raise ProtocolError('Noncanonical Jetour vehicle VIN')
                    if vin in seen:
                        raise ProtocolError('Duplicate Jetour vehicle in one list')
                    seen.add(vin)
                    if vin not in result:
                        result[vin] = copy.deepcopy(row)
                        result[vin]['jetourListSources'] = []
                    if label not in result[vin]['jetourListSources']:
                        result[vin]['jetourListSources'].append(label)
            return list(result.values())

    def _bound_read(self, path, vin):
        with self._lock:
            vin = _vin(vin)
            car = self._require_vehicle(vin)
            if self._platform(car) == '0':
                if path != STATE:
                    raise UnsupportedFeature('Unsupported Jetour NTSP read operation')
                return self._ntsp_state(vin)
            auth = self._ensure_auth()
            result = self._request(path, {'userId': auth['userId'], 'vin': vin}, key=auth['key'])
            self._check_returned_user(result)
            # 非 EV 车况响应不带 vin 字段；只在服务端明确返回 vin 时核对。
            if 'vin' in result and result['vin'] != vin:
                raise ProtocolError('Jetour response VIN mismatch')
            return normalize_jetour_stsp_state(result) if path == STATE else result

    def state(self, vin, ev=None):
        """车况。ev=None 自动选择（先燃油/通用端点，空壳则回退 EV，按 VIN 缓存）；
        ev=True/False 强制使用 EV/燃油端点。"""
        with self._lock:
            vin = _vin(vin)
            car = self._require_vehicle(vin)
            if self._platform(car) == '0':
                return self._ntsp_state(vin)
            auth = self._ensure_auth()
            if ev is not None and type(ev) is not bool:
                raise ValueError('ev must be a boolean or None')
            cached = self._state_paths.get(vin) if ev is None else None
            if ev is True:
                paths = (STATE_EV,)
            elif ev is False:
                paths = (STATE,)
            elif cached is not None:
                paths = (cached, STATE if cached == STATE_EV else STATE_EV)
            else:
                paths = (STATE, STATE_EV)
            empty = None
            for index, path in enumerate(paths):
                result = self._request(path, {'userId': auth['userId'], 'vin': vin}, key=auth['key'])
                self._check_returned_user(result)
                if 'vin' in result and result['vin'] != vin:
                    raise ProtocolError('Jetour response VIN mismatch')
                if ev is None and not state_has_data(result):
                    self._state_paths.pop(vin, None)
                    empty = result
                    continue
                if ev is None:
                    self._state_paths[vin] = path
                return normalize_jetour_stsp_state(result)
            return normalize_jetour_stsp_state(empty if empty is not None else result)

    def permissions(self, vin):
        return self._bound_read(PERMISSIONS, vin)

    @staticmethod
    def _platform(car):
        value = car.get('platform')
        # Older explicit STSP integrations did not include this metadata.
        if value is None:
            return '2'
        if isinstance(value, bool):
            raise UnsupportedFeature('Unsupported Jetour vehicle platform')
        if value in (0, 2) and isinstance(value, (int, float)):
            return str(int(value))
        if isinstance(value, str) and value in ('0', '2'):
            return value
        raise UnsupportedFeature('Unsupported Jetour vehicle platform')

    def _ntsp_request(self, path, body, *, accepted=('000000',), credential=None,
                      before_send=None, timeout=None, decode=True):
        if path not in _NTSP_ROUTES:
            raise ValueError('Unsupported Jetour NTSP route')
        if credential is not None and path not in _NTSP_CONTROL_PATHS:
            raise ValueError('NTSP control credentials belong only on control requests')
        profile = self._config.get('jetour_ntsp')
        if not isinstance(profile, dict):
            raise UnsupportedFeature('Jetour NTSP configuration is required')
        if not isinstance(profile.get('base_url'), str):
            raise ValueError('Invalid Jetour NTSP configuration')
        target = urlsplit(profile['base_url'])
        if (target.scheme != 'https' or not target.netloc or target.username is not None or
                target.password is not None or target.query or target.fragment or target.path not in ('', '/') or
                profile.get('brand') != 'jetour'):
            raise ValueError('Invalid Jetour NTSP configuration')
        secret = _text(profile.get('app_secret'), 'NTSP application configuration', 4096)
        auth = self._ensure_auth()
        timestamp, nonce = str(int(time.time() * 1000)), random_nonce()
        headers = {'Content-Type': 'application/json', 'userId': auth['userId'],
                   'Authorization': self._sdk_token, 'x-App-Id': 'jetour',
                   'x-App-Sys': 'Android', 'x-App-Sys-Version': '33', 'x-Mobile-Model': 'CheryVehicleSDK',
                   'timestamp': timestamp, 'nonce': nonce,
                   'sign': ntsp_sign(body, secret, nonce, timestamp, 'jetour')}
        if credential is not None:
            headers['x-Rc-Pwd'] = credential
        if before_send is not None:
            before_send()
        try:
            response = self.http.request('POST', profile['base_url'].rstrip('/') + path,
                                         headers=headers, json=body,
                                         timeout=self.timeout if timeout is None else min(self.timeout, timeout), allow_redirects=False)
        except requests.RequestException:
            raise TransportError('Jetour NTSP transport failed; request not retried') from None
        if response.status_code == 401:
            self._auth = None
            self._ntsp_credential = None
            raise AuthenticationError('Jetour NTSP HTTP 401')
        if response.status_code != 200:
            raise TransportError('Jetour NTSP HTTP status ' + str(response.status_code))
        if len(response.content) > 1024 * 1024:
            raise ProtocolError('Jetour NTSP response exceeds limit')
        try:
            value = response.json()
        except (ValueError, TypeError):
            raise ProtocolError('Jetour NTSP response is not JSON') from None
        if not isinstance(value, dict):
            raise ProtocolError('Jetour NTSP response must be an object')
        code = value.get('code')
        if type(code) not in (str, int) or not str(code):
            raise ProtocolError('Jetour NTSP response is missing a business code')
        if str(value.get('code')) not in accepted:
            message = next((value[key] for key in ('message', 'msg', 'description')
                            if isinstance(value.get(key), str) and value[key]), '')
            raise BusinessError(value.get('code', 'missing'), path,
                                server_message=message)
        if not decode:
            return value
        raw = value.get('body')
        if isinstance(raw, str) and raw:
            try:
                raw = json.loads(raw)
            except (ValueError, TypeError):
                raise ProtocolError('Invalid Jetour NTSP response body') from None
        return raw

    def _ntsp_state(self, vin):
        raw = self._ntsp_request(NTSP_STATE, {'vin': vin})
        if not isinstance(raw, dict) or raw.get('vin') != vin:
            raise ProtocolError('Jetour NTSP state VIN mismatch or missing object')
        # NTSP already emits its own canonical door/lock fields. STSP's bool
        # lockParameter and door remapping would destroy these values.
        return raw

    def set_ntsp_control_credential(self, value, *, expires_in_ms=0):
        """Import a verified opaque jtwToken. Zero TTL permits one submission."""
        if not isinstance(value, str) or type(expires_in_ms) is not int or not 0 <= expires_in_ms <= _NTSP_CACHE_LIMIT_MS:
            raise ValueError('Invalid NTSP control credential or cache duration')
        if value:
            _text(value, 'NTSP control credential', 4096)
        with self._lock:
            now = time.monotonic()
            self._ntsp_credential = ({'value': value, 'created': now,
                                      'deadline': now + expires_in_ms / 1000 if expires_in_ms else None}
                                     if value else None)

    @staticmethod
    def _ntsp_cache_duration(value):
        if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 9:
            value = int(value)
        elif type(value) is float and math.isfinite(value) and value.is_integer():
            value = int(value)
        return value if type(value) is int and 0 < value <= _NTSP_CACHE_LIMIT_MS else 0

    def _ntsp_ready_credential(self):
        current, now = self._ntsp_credential, time.monotonic()
        if (current is None or now < current['created'] or
                (current['deadline'] is not None and now >= current['deadline'])):
            self._ntsp_credential = None
            raise AuthenticationError('Verify the NTSP control password first')
        return current

    def _require_ntsp_vehicle(self, vin):
        car = self._require_vehicle(vin)
        if self._platform(car) != '0':
            raise UnsupportedFeature('Jetour NTSP controls require platform 0')
        return car

    @contextmanager
    def _ntsp_operation(self):
        with self._lock:
            if self._ntsp_busy:
                raise ProtocolError('Jetour NTSP operation already in progress')
            self._ntsp_busy = True
            try:
                yield
            finally:
                self._ntsp_busy = False

    def verify_ntsp_control_password(self, vin, password):
        """Normal OEM RSA PIN verification; stores no PIN and returns no token."""
        vin = _vin(vin)
        _text(password, 'control password', 64)
        with self._ntsp_operation():
            self._ntsp_credential = None
            self._require_ntsp_vehicle(vin)
            material = self._ntsp_request(NTSP_PUBLIC_KEY, {'channelCode': 'jetour'})
            try:
                if not isinstance(material, dict):
                    raise ValueError()
                key = load_der_public_key(base64.b64decode(material['publicKey'], validate=True))
                if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 4096:
                    raise ValueError()
                encrypted = base64.b64encode(key.encrypt(password.encode('ascii'), padding.PKCS1v15())).decode('ascii')
            except (KeyError, TypeError, ValueError):
                raise ProtocolError('Invalid Jetour NTSP password public key') from None
            reply = self._ntsp_request(NTSP_PASSWORD_VALID, {'tid': self._auth['userId'], 'channelCode': 'jetour',
                                                          'password': encrypted, 'type': 0})
            try:
                if not isinstance(reply, dict):
                    raise ValueError()
                token = _text(reply.get('jtwToken'), 'NTSP password verification result', 4096)
            except ValueError:
                raise ProtocolError('Jetour NTSP password verification returned no credential') from None
            duration = self._ntsp_cache_duration(reply.get('expiresIn'))
            self.set_ntsp_control_credential(token, expires_in_ms=duration)
            return {'cache_expires_in_ms': duration, 'reusable': duration > 0}

    def submit_ntsp_control(self, vin, action, *, before_submit=None):
        """One known NTSP find/lock/unlock request; never retries or falls back."""
        vin = _vin(vin)
        if not isinstance(action, str) or action not in _NTSP_ACTIONS:
            raise UnsupportedFeature('Unsupported Jetour NTSP control action')
        path, fields = _NTSP_ACTIONS[action]
        return self._submit_ntsp_prepared(vin, action, path, copy.deepcopy(fields), before_submit)

    def submit_ntsp_command(self, vin, action, params, *, before_submit=None):
        """Submit a catalog action once. Catalog support is not live validation."""
        vin = _vin(vin)
        if not isinstance(action, str) or action not in _NTSP_CATALOG:
            raise UnsupportedFeature('Unsupported Jetour NTSP catalog action')
        fields = prepare_control(action, params)
        validate_control_semantics(action, fields)
        return self._submit_ntsp_prepared(vin, action, _NTSP_CATALOG[action]['path'], fields, before_submit)

    def _submit_ntsp_prepared(self, vin, action, path, fields, before_submit):
        if before_submit is not None and not callable(before_submit):
            raise ValueError('before_submit must be callable')
        with self._ntsp_operation():
            lease = self._ntsp_ready_credential()
            self._require_ntsp_vehicle(vin)
            binding = (self._sdk_token, self._device_id, self._auth)
            self._ntsp_last_seq = max(int(time.time() * 1000), self._ntsp_last_seq + 1)
            seq = vin + '-' + str(self._ntsp_last_seq)
            pending = CommandTicket(vin, seq, 'jetour-ntsp:' + action, accepted=False, platform=0)
            sent = False
            def mark_sent():
                nonlocal sent
                if before_submit is not None:
                    before_submit(pending)
                if ((self._sdk_token, self._device_id, self._auth) != binding or
                        self._ntsp_ready_credential() is not lease):
                    raise AuthenticationError('Jetour credentials changed before submission')
                if lease['deadline'] is None:
                    self._ntsp_credential = None
                sent = True
            try:
                self._ntsp_request(path, {'vin': vin, 'seq': seq, 'clientType': 1, **fields},
                    accepted=('000000', 'A00079'), credential=lease['value'], before_send=mark_sent, decode=False)
            except (TransportError, ProtocolError):
                if sent:
                    raise CommandUncertain(pending) from None
                raise
            return CommandTicket(vin, seq, pending.action, platform=0)

    def _ntsp_command_result(self, ticket, *, timeout=None):
        vin = _vin(ticket.vin)
        if (type(ticket.platform) is not int or ticket.platform != 0 or not isinstance(ticket.action, str) or
                ticket.vin != vin or ticket.action.removeprefix('jetour-ntsp:') not in (_NTSP_ACTIONS.keys() | _NTSP_CATALOG.keys()) or
                not ticket.action.startswith('jetour-ntsp:') or not isinstance(ticket.seq, str) or
                len(ticket.seq) > 64 or not re.fullmatch(re.escape(vin) + r'-[0-9]+', ticket.seq)):
            raise ValueError('Invalid Jetour NTSP command ticket')
        self._require_ntsp_vehicle(vin)
        raw = self._ntsp_request(NTSP_RESULT, {'vin': vin, 'seq': ticket.seq}, timeout=timeout)
        if raw is None or raw == '':
            return CommandResult('pending')
        if not isinstance(raw, dict):
            raise ProtocolError('Jetour NTSP receipt must be an object')
        content = raw.get('content')
        if not isinstance(content, dict):
            return CommandResult('pending')
        if 'vin' in content and content['vin'] != vin:
            raise ProtocolError('Jetour NTSP receipt VIN mismatch')
        data = content.get('data')
        if isinstance(data, dict) and 'seq' in data and data['seq'] != ticket.seq:
            raise ProtocolError('Jetour NTSP receipt sequence mismatch')
        if content.get('serviceType') == '5A02' or not isinstance(data, dict) or 'seq' not in data:
            return CommandResult('pending')
        result = str(data.get('result', ''))
        reasons = data.get('reason') or []
        if not isinstance(reasons, list) or any(not isinstance(value, str) for value in reasons):
            raise ProtocolError('Invalid Jetour NTSP receipt reasons')
        status = ('failed' if result in ('1', '3', '4', '6') else
                  'success' if result == '2' and str(data.get('hasAsy', '')) != '1' else
                  'intermediate' if result in ('2', '5') else 'pending')
        return CommandResult(status, result, str(data.get('resultTime', '')), tuple(reasons))


    def scenes(self, vin):
        with self._lock:
            return self._read_vehicle(SCENES, vin)

    def submit_control(self, vin, action, params, *, model_code, pcode='', before_submit=None):
        return self.submit_command(vin, stsp.command(action, copy.deepcopy(params)), model_code=model_code,
                                   pcode=pcode, action=action, before_submit=before_submit)

    def submit_feature(self, vin, feature, params=None, *, model_code, pcode='', before_submit=None):
        from .stsp_features import stsp_feature_command
        return self.submit_command(vin, stsp_feature_command(feature, params), model_code=model_code,
                                   pcode=pcode, action=feature, before_submit=before_submit)

    def submit_command(self, vin, command, *, model_code, pcode='', action='command', before_submit=None):
        command = stsp.validate_command(command)
        vin = _vin(vin)
        _text(model_code, 'model code', 128)
        if not isinstance(pcode, str) or len(pcode.encode()) > 256:
            raise ValueError('Invalid control credential')
        _text(action, 'command action', 128)
        if before_submit is not None and not callable(before_submit):
            raise ValueError('before_submit must be callable')
        with self._lock:
            self._require_vehicle(vin, stsp_only=True)
            pending = CommandTicket(vin, '', 'jetour:' + action, accepted=False, platform=2)
            sent = False
            binding = (self._sdk_token, self._device_id, self._auth)
            def mark_sent():
                nonlocal sent
                if before_submit is not None:
                    before_submit(pending)
                if (self._sdk_token, self._device_id, self._auth) != binding:
                    raise AuthenticationError('Jetour credentials changed before submission')
                sent = True
            try:
                result = self._request(CONTROL, {'userId': self._auth['userId'], 'vin': vin,
                    'modelCode': model_code, 'pcode': pcode, 'command': command},
                    key=self._auth['key'], before_send=mark_sent)
                self._check_returned_user(result)
                send_id = result.get('sendId')
                _text(send_id, 'server sendId', 256)
                if send_id == '0':
                    raise ProtocolError('Jetour command has no server sendId')
            except (TransportError, ProtocolError, ValueError):
                if sent:
                    raise CommandUncertain(pending) from None
                raise
            return CommandTicket(vin, send_id, 'jetour:' + action, platform=2)

    def _require_vehicle(self, vin, *, stsp_only=False):
        car = next((row for row in self.vehicles() if row['vin'] == vin), None)
        if car is None:
            raise AuthenticationError('Vehicle not present in current Jetour account')
        platform = self._platform(car)
        if stsp_only and platform != '2':
            raise UnsupportedFeature('This operation requires Jetour STSP; use the dedicated NTSP control API')
        return car

    def _read_vehicle(self, path, vin, *, extra=None, timeout=None):
        vin = _vin(vin)
        self._require_vehicle(vin, stsp_only=True)
        result = self._request(path, {'userId': self._auth['userId'], 'vin': vin, **(extra or {})},
                               key=self._auth['key'], timeout=timeout)
        self._check_returned_user(result)
        if result.get('vin', vin) != vin:
            raise ProtocolError('Jetour response VIN mismatch')
        return result

    def command_result(self, ticket, *, timeout=None):
        if isinstance(ticket, CommandTicket) and ticket.platform == 0:
            with self._lock:
                return self._ntsp_command_result(ticket, timeout=timeout)
        if not isinstance(ticket, CommandTicket) or ticket.platform != 2 or not ticket.action.startswith('jetour:'):
            raise ValueError('Expected a Jetour command ticket')
        _text(ticket.seq, 'server sendId', 256)
        if ticket.seq == '0':
            raise ValueError('Invalid Jetour sendId')
        with self._lock:
            value = self._read_vehicle(RESULT, ticket.vin, extra={'sendId': ticket.seq}, timeout=timeout)
            if not isinstance(value.get('status'), str) or not value['status']:
                raise ProtocolError('Jetour receipt missing status')
            return stsp.receipt(value, ticket)

    def wait_for_command(self, ticket, *, timeout=50, interval=3):
        if type(timeout) not in (int, float) or type(interval) not in (int, float) or not 0 < timeout <= 600 or not 0 < interval <= 60:
            raise ValueError('Invalid receipt deadline')
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CommandTimeout(ticket)
            result = self.command_result(ticket, timeout=remaining)
            if time.monotonic() >= deadline:
                raise CommandTimeout(ticket)
            if result.status in ('success', 'failed'):
                return result
            time.sleep(min(interval, max(0, deadline - time.monotonic())))
