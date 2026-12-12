import base64
import json
import re
import time
from dataclasses import dataclass, field
from importlib.resources import files
import requests
from .crypto import app_encrypt, compact, login_password, ntsp_sign, random_nonce
from .models import Session, VehicleState, CommandTicket, CommandResult, is_expired
from .stores import MemoryStore
from . import dtsp
from . import qq
from . import stsp
from .control_catalog import control_catalog, prepare_control, validate_control_semantics
from .errors import (AuthenticationError, BusinessError, CheryError, CommandTimeout,
                     CommandUncertain, ProtocolError, TransportError, UnsupportedFeature)


@dataclass(repr=False)
class Config:
    auth_base: str
    bff_base: str
    ntsp_base: str
    app_body_key_base64: str
    ntsp_app_secret: str
    brand: str = "chery"
    app_version: str = "3.7.4"
    app_version_code: str = "26052101"
    dtsp_base: str = dtsp.BASE
    dtsp_app_id: str = dtsp.APP_ID
    dtsp_app_secret: str = dtsp.APP_SECRET

    @classmethod
    def bundled(cls):
        return cls(**json.loads(files("chery_vehicle_sdk").joinpath("protocol_defaults.json").read_text()))

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as handle:
            return cls(**json.load(handle))


READ_PATHS = frozenset({
    "/asd/v1/rt/data", "/asd/v1/baseData/vehicle/permissions", "/asd/v1/vehicle/location",
    "/asd/v1/vehicle/travel", "/asd/v1/vehicle/charge", "/asd/v1/vehicle/theft",
    "/asd/v1/vehicle/drive/record/state", "/asd/v1/vehicle/drive/record",
    "/asd/v1/vehicle/drive/record/day", "/asd/v1/vehicle/drive/record/last",
    "/asd/v1/vehicle/drive/record/last/detail", "/asd/v1/vehicle/inspection",
})
# Parameter names/values for these routes are caller-supplied and NOT verified for every model.
UNVERIFIED_CONTROLS = {k: v["path"] for k, v in control_catalog().items()}


class CheryClient:
    """Vehicle client. Constructing/restoring sends no command."""
    def __init__(self, *, config=None, store=None, http=None, timeout=20):
        self.config = config or Config.bundled()
        for base in (self.config.auth_base, self.config.bff_base, self.config.ntsp_base, self.config.dtsp_base):
            if not base.startswith("https://"):
                raise ValueError("HTTPS API bases are required")
        self.store = store if store is not None else MemoryStore()
        self.session = Session()
        self._control_credential = ""
        self.http = http if http is not None else requests.Session()
        if http is None:
            self.http.trust_env = False
        self.timeout = timeout
        self._last_seq_ms = 0
        self._stsp_session = None
        self._body_key = base64.b64decode(self.config.app_body_key_base64, validate=True)

    def close(self):
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def restore(self):
        cached = self.store.load()
        if not cached:
            return False
        self.session = Session.from_cache(cached)
        self._control_credential = ""
        return bool(self.session.app.get("accessToken"))

    def clear_session(self):
        self.store.clear()
        self.session = Session()
        self._control_credential = ""

    def set_control_credential(self, value):
        """Opaque x-Rc-Pwd value only. No PIN hashing/encoding is inferred."""
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            raise ValueError("Invalid control credential header")
        self._control_credential = value

    def _save(self):
        self.store.save(self.session.to_cache())

    def _http(self, method, url, **kwargs):
        try:
            response = self.http.request(method, url, timeout=kwargs.pop("timeout", self.timeout),
                                         allow_redirects=False, **kwargs)
        except requests.RequestException:
            raise TransportError("Network request failed; credentials omitted") from None
        if response.status_code == 401:
            raise AuthenticationError("HTTP 401")
        if response.status_code < 200 or response.status_code >= 300:
            raise TransportError(f"HTTP status {response.status_code}; redirects are not followed")
        try:
            value = response.json()
        except ValueError:
            raise ProtocolError("Response was not JSON") from None
        if not isinstance(value, dict):
            raise ProtocolError("Response JSON was not an object")
        return value

    def _app(self, path, body=None, *, auth=True, method="POST", query=None, auth_service=False, retry=False):
        if auth:
            self._ensure_app()
        params = {"access_token": self.session.app["accessToken"], "terminal": 3} if auth else {"terminal": 3}
        if query:
            if "access_token" in query or "terminal" in query:
                raise ValueError("Authentication query fields cannot be overridden")
            params.update(query)
        query_text = "&".join(f"{key}={value}" for key, value in params.items())
        headers = {"Accept": "application/json, text/plain, */*", "Content-Type": "application/json; charset=UTF-8",
                   "Accept-Language": "zh-CN,zh;q=0.9", "agent": "android", "request-channel": "app",
                   "appVersion": self.config.app_version, "appVersionCode": self.config.app_version_code,
                   "encryptFlag": "true"}
        base = self.config.auth_base if auth_service else self.config.bff_base
        try:
            value = self._http(method, base.rstrip("/") + "/" + path.lstrip("/"), headers=headers,
                               params={"encryptParam": app_encrypt(query_text, self._body_key)},
                               data=app_encrypt(compact(body), self._body_key) if body is not None else None)
            if str(value.get("status")) == "401":
                raise AuthenticationError("App business status 401")
        except AuthenticationError:
            if retry and auth:
                self.refresh_app_token()
                return self._app(path, body, auth=auth, method=method, query=query, auth_service=auth_service, retry=False)
            raise
        if str(value.get("status")) != "200":
            raise BusinessError(value.get("status", "missing"), path, server_message=value.get("message") or value.get("msg"))
        return value.get("data")

    def _ensure_app(self):
        if not self.session.app.get("accessToken"):
            raise AuthenticationError("Login or restore a session first")
        if is_expired(self.session.app.get("expireAt")):
            self.refresh_app_token()

    def login(self, phone, password):
        if not re.fullmatch(r"\d{11}", phone):
            raise ValueError("Expected an 11-digit mobile number")
        info = self._app("api/v1/common/secret", {"algorithm": "aes", "username": phone}, auth=False, auth_service=True)
        if not isinstance(info, dict) or not all(isinstance(info.get(k), str) for k in ("random", "iv")):
            raise ProtocolError("Missing login AES parameters")
        encrypted = login_password(password, info["random"], info["iv"])
        payload = {"username": phone, "password": encrypted, "client_id": "bigapp", "source": 20,
                   "deviceCode": "Google", "deviceType": "android", "deviceId": self.session.device_id}
        value = self._app("api/v1/uaa/mobile/token/secret/app", payload, auth=False, auth_service=True)
        if not isinstance(value, dict) or not value.get("accessToken"):
            raise ProtocolError("Login did not return accessToken")
        self.session = Session(phone=phone, device_id=self.session.device_id, app=value)
        self._control_credential = ""
        self._save()
        return True

    def send_sms_code(self, phone, *, slide_verify_param=None):
        """Send ONE login SMS. Pass the legitimate slider result; never auto-retry."""
        if not isinstance(phone, str) or not re.fullmatch(r"[0-9]{11}", phone):
            raise ValueError("Expected an 11-digit mobile number")
        if slide_verify_param is not None and not isinstance(slide_verify_param, dict):
            raise ValueError("slide_verify_param must be an object or None")
        return self._app("api/v1/common/mobile/sms", {
            "mobile": phone, "template": "register_verification_code",
            "slideVerifyParam": slide_verify_param, "version": self.config.app_version,
        }, auth=False, auth_service=True)

    def send_sms_code_with_slider(self, phone, slider):
        from .slider import SliderSession
        if not isinstance(slider, SliderSession): raise ValueError('Expected a SliderSession')
        proof = slider.consume(phone)
        return self.send_sms_code(phone, slide_verify_param=proof)

    def send_sms_code_with_solver(self, phone, solver):
        """Solve explicitly, then send one SMS. No fallback UI or request retries."""
        from .captcha import CaptchaTicket
        ticket=solver.solve(phone)
        if not isinstance(ticket,CaptchaTicket):raise ProtocolError('Expected a CaptchaTicket')
        return self.send_sms_code(phone,slide_verify_param=ticket.consume(phone))

    def login_sms(self, phone, code, *, device_model="Google"):
        """Consume a user-entered code without requesting another SMS."""
        if not isinstance(phone, str) or not re.fullmatch(r"[0-9]{11}", phone):
            raise ValueError("Expected an 11-digit mobile number")
        if not isinstance(code, str) or (len(code) < 4 or not code.strip()):
            raise ValueError("Expected a verification code string of at least four characters")
        if not isinstance(device_model, str) or not device_model.strip():
            raise ValueError("device_model must be a nonempty string")
        value = self._app("api/v1/uaa/mobile/mobile-code-login", {
            "mobile": phone, "verificationCode": code, "source": 20,
            "deviceModel": device_model, "deviceType": "android", "deviceId": self.session.device_id,
        }, auth=False, auth_service=True)
        if not isinstance(value, dict) or not value.get("accessToken"):
            raise ProtocolError("SMS login did not return accessToken")
        self.session = Session(phone=phone, device_id=self.session.device_id, app=value)
        self._control_credential = ""
        self._save()
        return True

    def _qq_request(self, path, body, *, account_get=False):
        headers = qq.headers(path, body, self.session.device_id)
        if account_get:
            token = self.session.app.get("accessToken")
            if not isinstance(token, str) or not token.strip() or any(ord(c) < 32 or ord(c) == 127 for c in token):
                raise AuthenticationError("QQ account login required")
            headers["Authorization2"] = token
            value = self._http("GET", qq.BASE + path, headers=headers)
        else:
            value = self._http("POST", qq.BASE + path, json=body, headers=headers)
        if str(value.get("code")) != "0":
            raise BusinessError(value.get("code", "missing"), path, server_message=value.get("msg"))
        return value.get("data")

    def qq_vehicles(self):
        """QQ account vehicle list, raw records with vinCode. Empty is valid.

        Owner-account discovery verified; shared accounts can return no cars.
        Does not fall back to unrelated Chery vehicles or cached VINs.
        """
        data = self._qq_request("/iapp/appUserCar/v2/myCarList", {}, account_get=True)
        if not isinstance(data, list) or any(not isinstance(row, dict) or not isinstance(row.get("vinCode"), str) or not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", row["vinCode"]) for row in data):
            raise ProtocolError("Invalid QQ vehicle list")
        return data

    def qq_image_challenge(self, phone):
        """Return the image Base64 for the user to solve; sends no SMS."""
        data = self._qq_request(qq.IMAGE_PATH, qq.image_body(phone))
        if not isinstance(data, dict) or not isinstance(data.get("imageBase64"), str) or not data["imageBase64"]:
            raise ProtocolError("QQ response did not contain an image challenge")
        return data["imageBase64"]

    def send_qq_sms(self, phone, image_code):
        """Send one SMS using the caller's manually supplied image answer."""
        self._qq_request(qq.SMS_PATH, qq.sms_body(phone, image_code))

    def login_qq_sms(self, phone, code):
        """QQ login; QQ refresh tokens are not sent to the Chery refresh API."""
        data = self._qq_request(qq.LOGIN_PATH, qq.login_body(phone, code))
        if not isinstance(data, dict) or not isinstance(data.get("token"), str) or not data["token"].strip() or any(ord(c) < 32 or ord(c) == 127 for c in data["token"]):
            raise ProtocolError("QQ login did not return a usable account token")
        app = {"accessToken": data["token"]}
        if data.get("tokenExpireTime") is not None:
            app["expireAt"] = data["tokenExpireTime"]
        previous = (self.session.phone, self.session.app, self.session.sdk, self._control_credential)
        self.session.phone, self.session.app, self.session.sdk = phone, app, {}
        self._control_credential = ""
        try:
            self._save()
        except Exception:
            self.session.phone, self.session.app, self.session.sdk, self._control_credential = previous
            raise

    def refresh_app_token(self):
        refresh = self.session.app.get("refreshToken")
        if not refresh:
            raise AuthenticationError("No refreshToken; log in again")
        value = self._app("api/v1/uaa/oauth/refresh-token", {"client_id": "bigapp", "grant_type": "refresh_token",
                          "refresh_token": refresh}, auth=False, auth_service=True)
        if not isinstance(value, dict) or not value.get("accessToken"):
            raise ProtocolError("Refresh did not return accessToken")
        # Old expiry is no longer meaningful if a refresh response omits a new expiry.
        self.session.app.pop("expireAt", None)
        self.session.app.update({k: v for k, v in value.items() if v is not None})
        self._save()

    def vehicles(self):
        value = self._app("web/chery/car-service/v2/car-manage/list", method="GET", query={"mergeAuthFlag": 1}, retry=True)
        if not isinstance(value, list) or any(not isinstance(car, dict) for car in value):
            raise ProtocolError("Vehicle list has unexpected structure")
        return value

    def vehicle(self, vin=None):
        cars = self.vehicles()
        matches = [car for car in cars if vin is None or car.get("vin") == vin]
        if len(matches) != 1:
            raise ValueError("Choose one bound vehicle by VIN; automatic selection requires exactly one")
        car = matches[0]
        if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", str(car.get("vin", ""))):
            raise ProtocolError("Vehicle has invalid VIN")
        if str(car.get("platform")) not in ("0", "1", "2"):
            raise UnsupportedFeature("Supported vehicle platforms: NTSP=0, DTSP=1, STSP=2")
        return car

    def refresh_sdk_token(self):
        if not self.session.phone:
            raise AuthenticationError("Session has no phone for SDK token exchange")
        value = self._app("web/chery/car-service/v2/car-appsdk/getTspSdkToken", {"phone": self.session.phone}, retry=True)
        if not isinstance(value, dict) or not value.get("sdk_token") or not value.get("userId"):
            raise ProtocolError("SDK exchange requires further verification or did not return a usable token")
        self.session.sdk = value
        self._save()

    def _ensure_sdk(self):
        if not self.session.sdk.get("sdk_token") or is_expired(self.session.sdk.get("sdk_token_expire")):
            self.refresh_sdk_token()
        if not self.session.sdk.get("userId"):
            raise AuthenticationError("SDK session has no userId")

    def _native(self, path, body, *, accepted_codes=("000000",), timeout=None):
        self._ensure_sdk()
        timestamp = str(int(time.time() * 1000))
        nonce = random_nonce()
        headers = {"userId": str(self.session.sdk["userId"]), "Authorization": self.session.sdk["sdk_token"],
                   "x-App-Id": self.config.brand, "x-App-Sys": "Android", "x-App-Sys-Version": "33",
                   "x-Mobile-Model": "Pixel 5", "timestamp": timestamp, "nonce": nonce,
                   "sign": ntsp_sign(body, self.config.ntsp_app_secret, nonce, timestamp, self.config.brand)}
        if self._control_credential:
            headers["x-Rc-Pwd"] = self._control_credential
        value = self._http("POST", self.config.ntsp_base.rstrip("/") + path, json=body, headers=headers,
                           timeout=self.timeout if timeout is None else timeout)
        if str(value.get("code")) not in accepted_codes:
            raise BusinessError(value.get("code", "missing"), path, server_message=value.get("message") or value.get("msg") or value.get("description"))
        return value.get("body")

    def _dtsp(self, path, body, *, timeout=None):
        self._ensure_sdk()
        user_id = self.session.sdk.get("dtspUserId")
        if not user_id:
            raise AuthenticationError("SDK session has no dtspUserId")
        headers = {"userId": str(user_id), "access_token": self.session.sdk["sdk_token"],
                   "timestamp": str(int(time.time() * 1000)), "nonce": dtsp.random_id()}
        value = self._http("POST", self.config.dtsp_base.rstrip("/") + path,
                           json=dtsp.envelope(body, self.config.dtsp_app_id, self.config.dtsp_app_secret),
                           headers=headers, timeout=self.timeout if timeout is None else timeout)
        if str(value.get("resultCode")) != "200":
            raise BusinessError(value.get("resultCode", "missing"), path, server_message=value.get("resultMessage"))
        return self._decode_body(value.get("data"))

    @staticmethod
    def _decode_body(body):
        if isinstance(body, str):
            if not body.strip():
                return None
            try:
                return json.loads(body)
            except ValueError:
                raise ProtocolError("Native body was not valid JSON") from None
        return body

    def state(self, vin=None):
        car = self.vehicle(vin)
        if str(car['platform']) == '2':
            body = stsp.normalize_state(stsp.read(self, stsp.STATE, car['vin']))
            if body.get('vin') != car['vin']:
                raise ProtocolError('STSP state response VIN mismatch')
            return VehicleState(body)
        body = (self._dtsp(dtsp.STATE_PATH, {"vin": car["vin"]}) if str(car["platform"]) == "1"
                else self._decode_body(self._native("/asd/v1/rt/data", {"vin": car["vin"]})))
        if not isinstance(body, dict) or body.get("vin") != car["vin"]:
            raise ProtocolError("State response did not match the selected VIN")
        return VehicleState(body)

    def _trip_record(self, kind, vin=None):
        car = self.vehicle(vin)
        if str(car['platform']) != '1':
            raise UnsupportedFeature('Trip helpers currently require DTSP platform=1')
        body = {'vin': car['vin']}
        if kind == 'switchData':
            self._ensure_sdk()
            user = self.session.sdk.get('dtspUserId')
            if not user:
                raise AuthenticationError('SDK session has no dtspUserId')
            body['userId'] = str(user)
        return self._dtsp('/cheryAppData/vehicleTripRecord/' + kind, body)

    def trip_record_state(self, vin=None):
        """Read recording settings without changing either switch."""
        return self._trip_record('switchData', vin)

    def last_trip(self, vin=None):
        return self._trip_record('lastTime', vin)

    def last_trip_detail(self, vin=None):
        """Raw latest trip detail, including sensitive coordinate points."""
        return self._trip_record('lastTimeDetailed', vin)

    def permissions(self, vin=None):
        car = self.vehicle(vin)
        if str(car['platform']) == '2':
            return stsp.read(self, stsp.PERMISSIONS, car['vin'])
        try:
            methods = [int(x) for x in str(car.get("autMethod", "")).split(",") if x]
        except ValueError:
            raise ProtocolError("Unknown authType format") from None
        if str(car["platform"]) == "1":
            return self._dtsp(dtsp.PERMISSIONS_PATH, {"vin": car["vin"], "vehicleTypeId": car["vehicleTypeId"],
                                                    "appRoleTypeList": methods})
        return self._decode_body(self._native("/asd/v1/baseData/vehicle/permissions",
                                 {"vin": car["vin"], "vehicleTypeId": car["vehicleTypeId"], "authType": methods}))

    def query_ntsp(self, path, params=None, *, vin=None):
        """Low-level read route; schemas other than state/permissions are unverified."""
        if path not in READ_PATHS:
            raise UnsupportedFeature("Path is not in the read-only route allowlist")
        car = self.vehicle(vin)
        if str(car["platform"]) != "0":
            raise UnsupportedFeature("query_ntsp requires NTSP platform=0")
        body = dict(params or {})
        if "vin" in body and body["vin"] != car["vin"]:
            raise ValueError("Body VIN does not match selected vehicle")
        body["vin"] = car["vin"]
        return self._decode_body(self._native(path, body))

    def query_ntsp_vehicle(self, vin, path, params=None):
        """Read an explicit authorized VIN without relying on the app vehicle list.

        Requires an existing NTSP session. This does not discover vehicles,
        grant permissions, or enable vehicle commands.
        """
        if not isinstance(vin, str) or not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin):
            raise ValueError("A valid explicit VIN is required")
        if path not in READ_PATHS:
            raise UnsupportedFeature("Path is not in the read-only route allowlist")
        body = dict(params or {})
        if "vin" in body and body["vin"] != vin:
            raise ValueError("Body VIN does not match explicit vehicle")
        body["vin"] = vin
        return self._decode_body(self._native(path, body))

    def read_ntsp_state(self, vin):
        """Read and validate state for an explicit authorized NTSP vehicle."""
        value = self.query_ntsp_vehicle(vin, "/asd/v1/rt/data")
        if not isinstance(value, dict) or value.get("vin") != vin:
            raise ProtocolError("State response did not match the selected VIN")
        return VehicleState(value)

    def qq_control(self, vin, action):
        """Submit a tested QQ3 NTSP action for an explicit authorized VIN.

        air_on uses 25 C for 5 minutes. Query the returned ticket for execution.
        This does not discover vehicles or grant permissions.
        """
        if not isinstance(vin, str) or not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin):
            raise ValueError("A valid explicit VIN is required")
        actions = {
            "lock": ("lockControl", {"lockType": "0"}),
            "unlock": ("lockControl", {"lockType": "1"}),
            "window_open": ("windowControl", {"controlType": "1"}),
            "window_close": ("windowControl", {"controlType": "0"}),
            "window_vent": ("windowControl", {"controlType": "2"}),
            "air_on": ("airControl", {"airType": "0", "airControlType": "1", "temperature": "25", "times": "5"}),
            "air_off": ("airControl", {"airType": "0", "airControlType": "0"}),
        }
        if action not in actions:
            raise UnsupportedFeature("Unsupported QQ control action")
        path, params = actions[action]
        return self._submit({"vin": vin, "platform": 0}, action, "/asc/v1/vc/" + path, params)

    def qq_charge_schedule(self, vin):
        """Read raw QQ NTSP charging schedule; sends no vehicle command."""
        return self.query_ntsp_vehicle(vin, "/asd/v1/vehicle/charge")

    def set_qq_charge_schedule(self, vin, start, end, weekdays, *, enabled=True, plan_enabled=True):
        """Replace with one recurring plan. HH:mm, weekday wire values 1..7.

        Both switches are explicit; empty plans/deletion are not supported.
        """
        if not isinstance(vin, str) or not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin):
            raise ValueError("Invalid explicit VIN")
        def minute(value):
            if not isinstance(value, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
                raise ValueError("Expected HH:mm")
            return int(value[:2]) * 60 + int(value[3:])
        start_minute, end_minute = minute(start), minute(end)
        duration = (end_minute - start_minute) % 1440
        if not duration or type(enabled) is not bool or type(plan_enabled) is not bool:
            raise ValueError("Invalid duration or switches")
        if not isinstance(weekdays, (list, tuple)) or not weekdays or any(type(x) is not int or not 1 <= x <= 7 for x in weekdays) or len(set(weekdays)) != len(weekdays):
            raise ValueError("Expected unique weekday values 1..7")
        params = {"mainSwitch": int(enabled), "chargeAppointPlans": [{"switchStatus": int(plan_enabled), "startTime": start_minute, "timeConsuming": duration, "cycleData": list(weekdays)}]}
        return self._submit({"vin": vin, "platform": 0}, "charge_appoint_control", "/asc/v1/vc/chargeAppointControl", params)

    def control_qq_charging(self, vin, enabled, *, allow_unverified=False):
        """Immediate charge start/stop; unverified on QQ3, explicit opt-in."""
        if not isinstance(vin, str) or not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin) or type(enabled) is not bool:
            raise ValueError("Invalid VIN or charging switch")
        if not allow_unverified:
            raise UnsupportedFeature("QQ charging start/stop requires allow_unverified=True")
        return self._submit({"vin": vin, "platform": 0}, "charge_start_stop_control", "/asc/v1/vc/chargeStartStopControl", {"controlType": "1" if enabled else "0"})

    def _submit(self, car, action, path, params):
        if str(car['platform']) == '2':
            return self._submit_stsp(car, action, stsp.command(action, params))
        if str(car["platform"]) == "1":
            wire_path, wire_params = dtsp.translate(action, params)
            self._ensure_sdk()
            user_id = self.session.sdk.get("dtspUserId")
            if not user_id:
                raise AuthenticationError("SDK session has no dtspUserId")
            try:
                result = self._dtsp(wire_path, {"userId": str(user_id), "vin": car["vin"], **wire_params})
                if not isinstance(result, dict) or not isinstance(result.get("seq"), str) or not result["seq"].strip():
                    raise ProtocolError("DTSP command acknowledgement has no server sequence")
            except (TransportError, ProtocolError):
                raise CommandUncertain(CommandTicket(car["vin"], "", action, accepted=False, platform=1)) from None
            return CommandTicket(car["vin"], result["seq"], action, platform=1)
        # Resolve/refresh credentials BEFORE the command may be sent.
        self._ensure_sdk()
        now_ms = max(int(time.time() * 1000), self._last_seq_ms + 1)
        self._last_seq_ms = now_ms
        seq = car["vin"] + "-" + str(now_ms)
        ticket = CommandTicket(car["vin"], seq, action)
        body = {"clientType": 1, "seq": seq, "vin": car["vin"], **params}
        try:
            self._native(path, body, accepted_codes=("A00079",))
        except (TransportError, ProtocolError):
            raise CommandUncertain(CommandTicket(car["vin"], seq, action, accepted=False)) from None
        return ticket

    def _submit_stsp(self, car, action, command, model_code='KX65EV', pcode=''):
        command = stsp.validate_command(command)
        if not isinstance(model_code, str) or not model_code or len(model_code) > 128 or not isinstance(pcode, str) or len(pcode) > 256:
            raise ValueError('Invalid STSP control configuration')
        dispatched = False
        def mark_sent():
            nonlocal dispatched
            dispatched = True
        try:
            result = stsp.read(self, stsp.CONTROL, car['vin'],
                {'modelCode': model_code, 'pcode': pcode, 'command': command}, mark_sent)
            seq = result.get('sendId')
            if not isinstance(seq, str) or not seq.strip() or seq == '0' or any(ord(x) < 32 or ord(x) == 127 for x in seq):
                raise ProtocolError('STSP acknowledgement has no server sendId')
        except (TransportError, ProtocolError):
            if dispatched:
                raise CommandUncertain(CommandTicket(car['vin'], '', action, accepted=False, platform=2)) from None
            raise
        return CommandTicket(car['vin'], seq, action, platform=2)

    def submit_stsp_feature(self, vin, feature, params=None, *, model_code='KX65EV', pcode=''):
        from .stsp_features import stsp_feature_command
        command = stsp_feature_command(feature, params)
        return self.submit_stsp_experimental(vin, command, model_code=model_code, pcode=pcode)

    def submit_stsp_experimental(self, vin, command, *, model_code='KX65EV', pcode=''):
        """Send one explicit STSP command. Most codes have no live verification."""
        if not isinstance(vin, str) or not re.fullmatch(r'[A-HJ-NPR-Z0-9]{17}', vin):
            raise ValueError('Explicit STSP control requires a VIN')
        command = stsp.validate_command(command)
        car = self.vehicle(vin)
        if str(car['platform']) != '2':
            raise UnsupportedFeature('Explicit STSP commands require platform 2')
        return self._submit_stsp(car, 'stsp:' + command['code'], command, model_code, pcode)

    def lock(self, vin=None):
        """Submit one lock request. A returned ticket means accepted, not executed."""
        return self._submit(self.vehicle(vin), "lock", "/asc/v1/vc/lockControl", {"lockType": "0"})

    def unlock(self, vin=None, *, allow_unverified=False):
        if not allow_unverified:
            raise UnsupportedFeature("Unlock is not live-tested; explicitly set allow_unverified=True")
        return self._submit(self.vehicle(vin), "unlock", "/asc/v1/vc/lockControl", {"lockType": "1"})

    def submit_unverified(self, action, params, *, vin=None, allow_unverified=False):
        if not allow_unverified or action not in UNVERIFIED_CONTROLS:
            raise UnsupportedFeature("Specify a supported raw action and allow_unverified=True")
        prepared = prepare_control(action, params)
        self._validate_raw_control(action, prepared)
        return self._submit(self.vehicle(vin), action, UNVERIFIED_CONTROLS[action], prepared)

    @property
    def controls(self):
        from .controls import ControlAPI
        return ControlAPI(self)

    @staticmethod
    def control_catalog():
        return control_catalog()

    @staticmethod
    def _validate_raw_control(action, params):
        return validate_control_semantics(action, params)

    @staticmethod
    def _minutes(minutes):
        if type(minutes) is not int or minutes <= 0:
            raise ValueError("minutes must be a positive integer; supported durations depend on vehicle")
        return minutes

    def start_engine(self, *, minutes=15, vin=None):
        """Submit engine start with explicit runtime (minutes), then query its ticket."""
        minutes = self._minutes(minutes)
        return self._submit(self.vehicle(vin), "engine_start", UNVERIFIED_CONTROLS["engine"],
                            {"controlType": "1", "times": minutes})

    def stop_engine(self, *, vin=None, allow_unverified=False):
        if not allow_unverified:
            raise UnsupportedFeature("Engine stop is not live-tested; set allow_unverified=True")
        return self._submit(self.vehicle(vin), "engine_stop", UNVERIFIED_CONTROLS["engine"], {"controlType": "0", "times": 15})

    def control_windows(self, mode, *, vin=None):
        """mode: open, close, vent. Vehicle may reject based on power/engine state."""
        modes = {"close": "0", "open": "1", "vent": "2"}
        if not isinstance(mode, str) or mode not in modes:
            raise ValueError("window mode must be open, close or vent")
        return self._submit(self.vehicle(vin), "window_" + mode, UNVERIFIED_CONTROLS["window"], {"controlType": modes[mode]})

    def control_tailgate(self, mode, *, vin=None, allow_unverified=False):
        if not allow_unverified:
            raise UnsupportedFeature("Tailgate is not live-tested; set allow_unverified=True")
        if mode not in ("open", "close"):
            raise ValueError("tailgate mode must be open or close")
        return self._submit(self.vehicle(vin), "tailgate_" + mode, UNVERIFIED_CONTROLS["tailgate"],
                            {"controlType": "1" if mode == "open" else "0"})

    def command_result(self, ticket, *, timeout=None):
        if ticket.platform == 2:
            if not ticket.seq:
                raise ProtocolError('STSP server sendId unavailable; do not resubmit automatically')
            return stsp.receipt(stsp.read(self, stsp.RESULT, ticket.vin, {'sendId': ticket.seq}, timeout=timeout), ticket)
        if ticket.platform == 1:
            if not ticket.seq:
                raise ProtocolError("DTSP server sequence unavailable; automatic receipt lookup is impossible")
            return dtsp.receipt(self._dtsp(dtsp.RESULT_PATH, {"vin": ticket.vin, "seq": ticket.seq}, timeout=timeout), ticket)
        if ticket.platform != 0:
            raise UnsupportedFeature("Unsupported receipt platform")
        body = self._decode_body(self._native("/asd/v1/vehicle/control/result", {"vin": ticket.vin, "seq": ticket.seq}, timeout=timeout))
        if body is None or body == "":
            return CommandResult("pending")
        if not isinstance(body, dict):
            raise ProtocolError("Command receipt was not an object")
        content = body.get("content")
        if not isinstance(content, dict) or content.get("serviceType") == "5A02":
            return CommandResult("pending")
        data = content.get("data")
        if not isinstance(data, dict) or data.get("seq") != ticket.seq:
            return CommandResult("pending")
        if content.get("vin") and content["vin"] != ticket.vin:
            return CommandResult("pending")
        result = str(data.get("result", ""))
        if result in ("1", "3", "4", "6"):
            return CommandResult("failed", result, str(data.get("resultTime", "")), tuple(data.get("reason") or ()))
        if result == "5" or (result == "2" and str(data.get("hasAsy", "")) != "1"):
            return CommandResult("success", result, str(data.get("resultTime", "")))
        return CommandResult("intermediate" if result == "2" else "pending", result)

    def wait_for_command(self, ticket, *, timeout=50, interval=3):
        if timeout <= 0 or interval <= 0:
            raise ValueError("timeout and interval must be positive")
        end = time.monotonic() + timeout
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise CommandTimeout(ticket)
            result = self.command_result(ticket, timeout=min(self.timeout, remaining))
            if result.status in ("success", "failed"):
                return result
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise CommandTimeout(ticket)
            time.sleep(min(interval, remaining))
