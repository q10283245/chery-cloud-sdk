import { CaptchaSolver } from './CaptchaSolver';
import { SliderSession } from './SliderSession';
import { STSPFeatures } from './STSPFeatures';
import { StspConfig, StspCrypto } from './STSP';
import { QQLoginProtocol, QQLoginError } from './QQLogin';
import { util } from '@kit.ArkTS';
import { systemDateTime } from '@kit.BasicServicesKit';
import { Config, Session, JsonObject, CheryError, CommandTicket, CommandResult, ProtocolCrypto, HTTPTransport, NativeHTTPTransport, str, object } from './Protocol';
import { Routes } from './Routes';
import { ControlCatalog } from './ControlCatalog';
import { NTSPControlValidation } from './NTSPControlValidation';
import { ControlAPI } from './Controls';

export class CheryClient {
  private stspConfig?: StspConfig;
  private stspBinding: string = '';
  private stspAuth: JsonObject = {};
  private config: Config;
  private transport: HTTPTransport;
  private timeout: number;
  private key: Uint8Array;
  private session: Session = new Session();
  private active: boolean = false;
  private lastSeq: number = 0;
  private controlCredential: string = '';
  private beforeSubmit?: (ticket: CommandTicket) => void;
  constructor(config: Config, transport: HTTPTransport = new NativeHTTPTransport(), timeout: number = 20000, beforeSubmitOrStsp?: ((ticket: CommandTicket) => void) | StspConfig, stspConfig?: StspConfig) {
    const settings = typeof beforeSubmitOrStsp === 'function' ? stspConfig : (beforeSubmitOrStsp ?? stspConfig);
    this.stspConfig = settings ? StspConfig.fromJson(JSON.stringify(settings)) : undefined;
    this.beforeSubmit = typeof beforeSubmitOrStsp === 'function' ? beforeSubmitOrStsp : undefined;
    this.config = Config.fromJson(JSON.stringify(config)); this.transport = transport; this.timeout = timeout; this.key = ProtocolCrypto.decode(config.app_body_key_base64);
    if (timeout <= 0 || ![16, 24, 32].includes(this.key.length) || ![config.auth_base, config.bff_base, config.ntsp_base].every((v: string) => /^https:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(v))) { throw new CheryError('invalidInput'); }
  }
  private begin(): void { if (this.active) { throw new CheryError('busy'); } this.active = true; }
  importSession(v: Session): void { this.begin(); try { this.stspAuth = {}; this.stspBinding = ''; this.session = Session.fromJson(v.toJson()); this.controlCredential = ''; } finally { this.active = false; } }
  exportSession(): Session { return Session.fromJson(this.session.toJson()); }
  clearSession(): void { this.begin(); try { this.stspAuth = {}; this.stspBinding = ''; this.session = new Session(); this.controlCredential = ''; } finally { this.active = false; } }
  private expired(v: Object | null | undefined): boolean {
    if (v === undefined || v === null || !str(v)) { return false; } let n = Number(v); if (!Number.isFinite(n)) { n = Date.parse(str(v)) / 1000; }
    if (!Number.isFinite(n)) { return false; } if (n > 1e12) { n /= 1000; } return n <= Date.now() / 1000 + 30;
  }
  private async http(method: string, url: string, headers: Record<string, string>, body?: string, timeout: number = this.timeout): Promise<JsonObject> {
    let r = await this.transport.request(method, url, headers, body, timeout);
    if (r.status === 401) { throw new CheryError('authentication'); } if (r.status < 200 || r.status >= 300) { throw new CheryError('http', r.status.toString()); }
    try { return object(JSON.parse(r.body) as Object); } catch (_) { throw new CheryError('protocol'); }
  }
  private async app(path: string, body: JsonObject | null = null, auth: boolean = true, authService: boolean = false, method: string = 'POST', query: Record<string, string> = {}, retry: boolean = false): Promise<Object | null> {
    if (auth) { if (!str(this.session.app['accessToken'])) { throw new CheryError('authentication'); } if (this.expired(this.session.app['expireAt'])) { await this.refreshApp(); } }
    if (Object.keys(query).some((k: string) => k === 'access_token' || k === 'terminal')) { throw new CheryError('invalidInput'); }
    let q = auth ? 'access_token=' + str(this.session.app['accessToken']) + '&terminal=3' : 'terminal=3'; Object.keys(query).forEach((k: string) => { q += '&' + k + '=' + query[k]; });
    let url = (authService ? this.config.auth_base : this.config.bff_base).replace(/\/+$/, '') + '/' + path.replace(/^\/+/, '') + '?encryptParam=' + encodeURIComponent(await ProtocolCrypto.appEncrypt(q, this.key));
    let h: Record<string, string> = { 'Accept': 'application/json, text/plain, */*', 'Content-Type': 'application/json; charset=UTF-8', 'Accept-Language': 'zh-CN,zh;q=0.9', 'agent': 'android', 'request-channel': 'app', 'appVersion': this.config.app_version, 'appVersionCode': this.config.app_version_code, 'encryptFlag': 'true' };
    try {
      let payload: string | undefined = body ? await ProtocolCrypto.appEncrypt(JSON.stringify(body), this.key) : undefined;
      let v = await this.http(method, url, h, payload); if (str(v['status']) === '401') { throw new CheryError('authentication'); }
      if (str(v['status']) !== '200') { throw new CheryError('business', str(v['status'])); } return v['data'] === undefined ? null : v['data'];
    } catch (e) { let error = e as CheryError; if (auth && retry && error.kind === 'authentication') { await this.refreshApp(); return await this.app(path, body, auth, authService, method, query, false); } throw error; }
  }
  async login(phone: string, password: string): Promise<void> {
    this.begin(); try {
      if (!/^[0-9]{11}$/.test(phone)) { throw new CheryError('invalidInput'); }
      let info = object(await this.app('api/v1/common/secret', { 'algorithm': 'aes', 'username': phone }, false, true));
      let encrypted = await ProtocolCrypto.password(password, str(info['random']), str(info['iv']));
      let p: JsonObject = { 'username': phone, 'password': encrypted, 'client_id': 'bigapp', 'source': 20, 'deviceCode': 'Google', 'deviceType': 'android', 'deviceId': this.session.device_id };
      let v = object(await this.app('api/v1/uaa/mobile/token/secret/app', p, false, true)); if (!str(v['accessToken'])) { throw new CheryError('protocol'); }
      this.session.phone = phone; this.session.app = v; this.session.sdk = {}; this.controlCredential = '';
    } finally { this.active = false; }
  }
  async sendSmsCodeWithSolver(phone:string,solver:CaptchaSolver):Promise<Object|null> {const t=await solver.solve(phone);return this.sendSmsCode(phone,t.consume(phone));}
  async sendSmsCodeWithSlider(phone:string,slider:SliderSession):Promise<Object|null> {
    const proof=slider.consume(phone);
    return this.sendSmsCode(phone,proof);
  }
  async sendSmsCode(phone: string, slideVerifyParam: JsonObject | null = null): Promise<Object | null> {
    this.begin(); try {
      if (!/^[0-9]{11}$/.test(phone)) { throw new CheryError('invalidInput'); }
      return await this.app('api/v1/common/mobile/sms', { 'mobile': phone, 'template': 'register_verification_code', 'slideVerifyParam': slideVerifyParam, 'version': this.config.app_version }, false, true);
    } finally { this.active = false; }
  }
  async loginSms(phone: string, code: string, deviceModel: string = 'Google'): Promise<void> {
    this.begin(); try {
      if (!/^[0-9]{11}$/.test(phone) || (code.length < 4 || !code.trim()) || !deviceModel.trim()) { throw new CheryError('invalidInput'); }
      let v = object(await this.app('api/v1/uaa/mobile/mobile-code-login', { 'mobile': phone, 'verificationCode': code, 'source': 20, 'deviceModel': deviceModel, 'deviceType': 'android', 'deviceId': this.session.device_id }, false, true));
      if (!str(v['accessToken'])) { throw new CheryError('protocol'); }
      this.session.phone = phone; this.session.app = v; this.session.sdk = {}; this.controlCredential = '';
    } finally { this.active = false; }
  }
  private async qqRequest(path: string, body: JsonObject, accountGet: boolean = false): Promise<Object | null> {
    let headers = await QQLoginProtocol.headers(path, body, this.session.device_id);
    if (accountGet) {
      let token = this.session.app['accessToken'];
      if (typeof token !== 'string' || str(token).trim().length === 0 || /[\x00-\x1f\x7f]/.test(str(token))) { throw new CheryError('authentication'); }
      headers['Authorization2'] = str(token);
    }
    let value = await this.http(accountGet ? 'GET' : 'POST', QQLoginProtocol.BASE + path, headers, accountGet ? undefined : JSON.stringify(body));
    if (str(value['code']) !== '0') { throw new QQLoginError(value['code'] === undefined ? 'missing' : str(value['code']), typeof value['msg'] === 'string' ? str(value['msg']) : ''); }
    return value['data'] === undefined ? null : value['data'];
  }
  /** QQ account records with vinCode. Shared accounts may return an empty list. */
  async qqVehicles(): Promise<JsonObject[]> {
    this.begin(); try {
      let value = await this.qqRequest('/iapp/appUserCar/v2/myCarList', {}, true);
      if (!Array.isArray(value)) { throw new CheryError('protocol'); }
      let rows = value as Object[]; let result: JsonObject[] = [];
      rows.forEach((entry: Object) => {
        if (entry === null || Array.isArray(entry) || typeof entry !== 'object') { throw new CheryError('protocol'); }
        let row = object(entry); let vin = row['vinCode'];
        if (typeof vin !== 'string' || str(vin).length !== 17 || !/^[A-HJ-NPR-Z0-9]{17}$/.test(str(vin))) { throw new CheryError('protocol'); }
        result.push(row);
      });
      return result;
    } finally { this.active = false; }
  }
  async qqImageChallenge(phone: string): Promise<string> {
    this.begin(); try {
      let data = object(await this.qqRequest(QQLoginProtocol.IMAGE_PATH, await QQLoginProtocol.imageBody(phone)));
      if (typeof data['imageBase64'] !== 'string' || !String(data['imageBase64'])) { throw new CheryError('protocol'); }
      return String(data['imageBase64']);
    } finally { this.active = false; }
  }
  async sendQQSMS(phone: string, imageCode: string): Promise<void> {
    this.begin(); try { await this.qqRequest(QQLoginProtocol.SMS_PATH, await QQLoginProtocol.smsBody(phone, imageCode)); } finally { this.active = false; }
  }
  async loginQQSMS(phone: string, code: string): Promise<void> {
    this.begin(); try {
      let data = object(await this.qqRequest(QQLoginProtocol.LOGIN_PATH, await QQLoginProtocol.loginBody(phone, code)));
      if (typeof data['token'] !== 'string' || !String(data['token']) || QQLoginProtocol.hasControl(String(data['token']))) { throw new CheryError('protocol'); }
      let replacement = new Session(); replacement.phone = phone; replacement.device_id = this.session.device_id;
      replacement.app = { 'accessToken': data['token'] };
      if (data['tokenExpireTime'] !== undefined && data['tokenExpireTime'] !== null) { replacement.app['expireAt'] = data['tokenExpireTime']; }
      replacement.sdk = {}; this.session = replacement; this.controlCredential = '';
    } finally { this.active = false; }
  }
  private async refreshApp(): Promise<void> {
    let refresh = str(this.session.app['refreshToken']); if (!refresh) { throw new CheryError('authentication'); }
    let v = object(await this.app('api/v1/uaa/oauth/refresh-token', { 'client_id': 'bigapp', 'grant_type': 'refresh_token', 'refresh_token': refresh }, false, true)); if (!str(v['accessToken'])) { throw new CheryError('protocol'); }
    let previous: JsonObject = {}; Object.keys(this.session.app).forEach((k: string) => { if (k !== 'expireAt') { previous[k] = this.session.app[k]; } }); this.session.app = previous; Object.keys(v).forEach((k: string) => { if (v[k] !== null) { this.session.app[k] = v[k]; } });
  }
  async refreshAppToken(): Promise<void> { this.begin(); try { await this.refreshApp(); } finally { this.active = false; } }
  private async listVehicles(): Promise<JsonObject[]> {
    let v = await this.app('web/chery/car-service/v2/car-manage/list', null, true, false, 'GET', { 'mergeAuthFlag': '1' }, true);
    if (!Array.isArray(v)) { throw new CheryError('protocol'); } return (v as Object[]).map((item: Object) => object(item));
  }
  async vehicles(): Promise<JsonObject[]> { this.begin(); try { return await this.listVehicles(); } finally { this.active = false; } }
  private async vehicle(vin?: string): Promise<JsonObject> {
    let cars = (await this.listVehicles()).filter((c: JsonObject) => vin === undefined || str(c['vin']) === vin); if (cars.length !== 1) { throw new CheryError('invalidInput'); } let c = cars[0];
    if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(str(c['vin']))) { throw new CheryError('protocol'); } if (!['0', '1', '2'].includes(str(c['platform']))) { throw new CheryError('unsupported'); } return c;
  }
  private async exchangeSDK(): Promise<void> {
    if (!this.session.phone) { throw new CheryError('authentication'); }
    let v = object(await this.app('web/chery/car-service/v2/car-appsdk/getTspSdkToken', { 'phone': this.session.phone }, true, false, 'POST', {}, true));
    if (!str(v['sdk_token']) || !str(v['userId'])) { throw new CheryError('protocol'); } this.session.sdk = v;
  }
  async refreshSDKToken(): Promise<void> { this.begin(); try { await this.exchangeSDK(); } finally { this.active = false; } }
  private async ensureSDK(): Promise<void> { if (!str(this.session.sdk['sdk_token']) || this.expired(this.session.sdk['sdk_token_expire'])) { await this.exchangeSDK(); } if (!str(this.session.sdk['userId'])) { throw new CheryError('authentication'); } }
  private async native(path: string, body: JsonObject, accepted: string = '000000', timeout: number = this.timeout): Promise<Object | null> {
    await this.ensureSDK(); let stamp = Date.now().toString(); let nonce = util.generateRandomUUID(true).replace(/-/g, '');
    let h: Record<string, string> = { 'Content-Type': 'application/json', 'userId': str(this.session.sdk['userId']), 'Authorization': str(this.session.sdk['sdk_token']), 'x-App-Id': this.config.brand, 'x-App-Sys': 'Android', 'x-App-Sys-Version': '33', 'x-Mobile-Model': 'Pixel 5', 'timestamp': stamp, 'nonce': nonce, 'sign': await ProtocolCrypto.sign(body, this.config.ntsp_app_secret, nonce, stamp, this.config.brand) };
    if (this.controlCredential) { h['x-Rc-Pwd'] = this.controlCredential; }
    let v = await this.http('POST', this.config.ntsp_base.replace(/\/+$/, '') + path, h, JSON.stringify(body), timeout); if (str(v['code']) !== accepted) { throw new CheryError('business', str(v['code'])); }
    let b = v['body']; if (typeof b === 'string') { if (!b.trim()) { return null; } try { return JSON.parse(b) as Object; } catch (_) { throw new CheryError('protocol'); } } return b === undefined ? null : b;
  }
  private async dtsp(path: string, body: JsonObject, timeout: number = this.timeout): Promise<Object | null> {
    await this.ensureSDK(); let user = str(this.session.sdk['dtspUserId']); if (!user) { throw new CheryError('authentication'); }
    let envelope: JsonObject = { 'appId': '356309228802482809', 'data': JSON.stringify(body), 'requestId': util.generateRandomUUID(true).replace(/-/g, ''), 'version': '0100' };
    envelope['sign'] = await ProtocolCrypto.dtspSign(envelope, 'Zm4LAgCQ1ArUG0lJD1RGxDSj1Q4x3ZiRYUaxgCypOCtt4dV48ruIgXJfZQSi3AKk');
    let h: Record<string, string> = { 'Content-Type': 'application/json', 'userId': user, 'access_token': str(this.session.sdk['sdk_token']), 'timestamp': Date.now().toString(), 'nonce': util.generateRandomUUID(true).replace(/-/g, '') };
    let v = await this.http('POST', 'https://cloudrivechery.mychery.com:443' + path, h, JSON.stringify(envelope), timeout);
    if (str(v['resultCode']) !== '200') { throw new CheryError('business', str(v['resultCode'])); }
    let d = v['data']; if (d === null || d === undefined) { throw new CheryError('protocol'); }
    if (typeof d === 'string') { try { return JSON.parse(d) as Object; } catch (_) { throw new CheryError('protocol'); } } return d;
  }
  private async stspRequest(path: string, body: JsonObject, aesKey?: string, timeout: number = this.timeout): Promise<JsonObject> {
    const config = this.stspConfig; if (!config) { throw new CheryError('unsupported', 'stspConfigurationRequired'); }
    const headers: Record<string, string> = { 'Content-Type': 'application/json', 'Access_token': str(this.session.sdk['sdk_token']), 'channelCode': config.brand, 'channel_code': config.brand, 'X-BIZ-BRAND': config.brand };
    const envelope = await StspCrypto.envelope(path, body, config, aesKey);
    return await StspCrypto.response(await this.http('POST', config.base_url.replace(/\/+$/, '') + path, headers, JSON.stringify(envelope), timeout), config, aesKey);
  }
  private async ensureStsp(): Promise<void> {
    if (!this.stspConfig) { throw new CheryError('unsupported', 'stspConfigurationRequired'); }
    await this.ensureSDK(); const user = str(this.session.sdk['stspUserId']); if (!user) { throw new CheryError('authentication'); }
    const binding = JSON.stringify([this.session.sdk['sdk_token'], user, this.session.device_id]);
    if (binding !== this.stspBinding) {
      this.stspBinding = ''; this.stspAuth = {};
      const auth = await this.stspRequest('/app-vehicle/v1/appKey/sdkAuth', { 'userId': user, 'phoneSn': this.session.device_id, 'osType': 'ANDROID', 'osVersion': '33', 'deviceToken': '' });
      if (!str(auth['aesKey']) || !str(auth['userId'])) { throw new CheryError('protocol'); }
      this.stspAuth = auth; this.stspBinding = binding;
    }
  }
  private async stsp(path: string, vin: string, extra: JsonObject = {}, timeout: number = this.timeout): Promise<JsonObject> {
    await this.ensureStsp();
    const body: JsonObject = {}; Object.keys(extra).forEach((key: string) => { body[key] = extra[key]; }); body['userId'] = this.stspAuth['userId']; body['vin'] = vin;
    return await this.stspRequest(path, body, str(this.stspAuth['aesKey']), timeout);
  }
  private dtspTranslate(action: string, p: JsonObject): DtspCommand {
    let b: JsonObject = {}; let allowed: string[] = []; let suffix = '';
    let integer = (k: string): string => { let value = str(p[k]); if (!/^-?[0-9]+$/.test(value) || !Number.isSafeInteger(Number(value))) { throw new CheryError('invalidInput'); } return Number(value).toString(); };
    if (['lock', 'unlock'].includes(action)) { allowed = ['lockType']; suffix = 'doorState'; b['doorState'] = p['lockType']; }
    else if (action === 'engine' || action.startsWith('engine_')) { allowed = ['controlType', 'times']; suffix = 'engineState'; b['engineState'] = p['controlType']; if (p['times'] !== undefined) { b['engineTime'] = p['times']; } }
    else if (action === 'window' || action.startsWith('window_')) { allowed = ['controlType']; suffix = 'windowState'; let modes: Record<string, string> = { '0': '0', '1': '3', '2': '1', '3': '2' }; let mode = modes[str(p['controlType'])]; if (mode === undefined) { throw new CheryError('unsupported'); } b['windowState'] = mode; }
    else if (action === 'tailgate' || action.startsWith('tailgate_')) { allowed = ['controlType']; suffix = 'liftgateOperateState'; b['liftgateOperateState'] = p['controlType']; }
    else if (action === 'find_car') { allowed = ['controlType']; suffix = 'findCar'; if (str(p['controlType']) !== '3') { throw new CheryError('unsupported'); } }
    else if (action === 'seat') {
      let fields: Record<string, string> = { 'mSeatHeating':'dSeatHeatingState','pSeatHeating':'pSeatHeatingState','mSeatAiry':'dSeatVentilateState','pSeatAiry':'pSeatVentilateState','blSeatHeating':'lSeatHeatingState2','brSeatHeating':'rSeatHeatingState2','bmSeatHeating':'mSeatHeatingState2','blSeatAiry':'lSeatVentilateState2','brSeatAiry':'rSeatVentilateState2','bmSeatAiry':'mSeatVentilateState2','times':'airTime' };
      allowed = Object.keys(fields); suffix = 'airState';
      if (!Object.keys(p).some((k: string) => k !== 'times')) { throw new CheryError('unsupported'); }
      Object.keys(p).forEach((k: string) => { if (!fields[k]) { throw new CheryError('unsupported'); } b[fields[k]] = integer(k); });
    }
    else if (action === 'air') {
      let fields: Record<string, string> = { 'airType': 'airType', 'airControlType': 'airState', 'temperature': 'airTemperature', 'times': 'airTime', 'airPurControlType': 'airPurification', 'frontDefrosting': 'fWinHeatingState', 'backDefrosting': 'rWinHeatingState', 'mSeatHeating': 'dSeatHeatingState', 'pSeatHeating': 'pSeatHeatingState', 'mSeatAiry': 'dSeatVentilateState', 'pSeatAiry': 'pSeatVentilateState', 'blSeatHeating': 'lSeatHeatingState2', 'brSeatHeating': 'rSeatHeatingState2', 'bmSeatHeating': 'mSeatHeatingState2', 'blSeatAiry': 'lSeatVentilateState2', 'brSeatAiry': 'rSeatVentilateState2', 'bmSeatAiry': 'mSeatVentilateState2' };
      allowed = Object.keys(fields); suffix = 'airState'; Object.keys(p).forEach((k: string) => { if (!fields[k]) { throw new CheryError('unsupported'); } b[fields[k]] = k === 'temperature' ? p[k] : ['airType', 'airControlType'].includes(k) ? Number(integer(k)) : integer(k); });
    } else { throw new CheryError('unsupported'); }
    if (Object.keys(p).some((k: string) => !allowed.includes(k))) { throw new CheryError('unsupported'); }
    return new DtspCommand('/cheryAppControl/vehicleRemoteControl/vehicleCommand/' + suffix, b);
  }
  async state(vin?: string): Promise<JsonObject> { this.begin(); try { let c = await this.vehicle(vin); let v = object(str(c['platform']) === '2' ? await this.stsp('/app-vehicle/v2/appVehicle/queryVehStatusEV', str(c['vin'])) : str(c['platform']) === '1' ? await this.dtsp('/cheryAppData/vehicleRealtimeData/getVehicleConditionData', { 'vin': c['vin'] }) : await this.native('/asd/v1/rt/data', { 'vin': c['vin'] })); if (str(v['vin']) !== str(c['vin'])) { throw new CheryError('protocol'); } if (str(c['platform']) === '2') { let cleaned: JsonObject = {}; Object.keys(v).forEach((key: string) => { if (key !== 'latitude' && key !== 'longitude') { cleaned[key] = v[key]; } }); if (v['latitude'] !== undefined) { cleaned['lat'] = v['latitude']; } if (v['longitude'] !== undefined) { cleaned['lon'] = v['longitude']; } v = cleaned;  if (v['soc'] !== undefined) { v['electricitySurplus'] = v['soc']; } if (v['electricEnduranceMileage'] !== undefined) { v['electricitymileage'] = v['electricEnduranceMileage']; } if (v['doorLock'] !== undefined) { v['stspRawDoorLock'] = v['doorLock']; } if (v['trunkDoor'] !== undefined) { v['stspRawTrunkDoor'] = v['trunkDoor']; } v['doorLock'] = str(v['doorLock']) === '1' ? '0' : str(v['doorLock']) === '2' ? '1' : '0xFFFF'; v['trunkDoor'] = str(v['trunkDoor']) === '2' ? '0' : str(v['trunkDoor']) === '1' ? '1' : '0xFFFF'; } return v; } finally { this.active = false; } }
  private async tripRecord(kind: string, vin?: string): Promise<Object | null> {
    this.begin(); try {
      const car = await this.vehicle(vin);
      if (str(car['platform']) !== '1') { throw new CheryError('unsupported'); }
      const body: JsonObject = { 'vin': car['vin'] };
      if (kind === 'switchData') {
        await this.ensureSDK(); const user = str(this.session.sdk['dtspUserId']);
        if (!user) { throw new CheryError('authentication'); }
        body['userId'] = user;
      }
      return await this.dtsp('/cheryAppData/vehicleTripRecord/' + kind, body);
    } finally { this.active = false; }
  }
  async tripRecordState(vin?: string): Promise<Object | null> { return this.tripRecord('switchData', vin); }
  async lastTrip(vin?: string): Promise<Object | null> { return this.tripRecord('lastTime', vin); }
  async lastTripDetail(vin?: string): Promise<Object | null> { return this.tripRecord('lastTimeDetailed', vin); }
  async permissions(vin?: string): Promise<Object | null> {
    this.begin(); try { let c = await this.vehicle(vin); if (str(c['platform']) === '2') { return await this.stsp('/app-vehicle/v1/appVehicle/getVehFuns', str(c['vin'])); } let parts = str(c['autMethod']).split(',').filter((v: string) => v.length > 0);
      if (!parts.every((v: string) => /^-?[0-9]+$/.test(v)) || c['vehicleTypeId'] === undefined) { throw new CheryError('protocol'); }
      if (str(c['platform']) === '1') { return await this.dtsp('/cheryAppData/baseData/vehicle/permissionList', { 'vin': c['vin'], 'vehicleTypeId': c['vehicleTypeId'], 'appRoleTypeList': parts.map((v: string) => Number(v)) }); }
      return await this.native('/asd/v1/baseData/vehicle/permissions', { 'vin': c['vin'], 'vehicleTypeId': c['vehicleTypeId'], 'authType': parts.map((v: string) => Number(v)) });
    } finally { this.active = false; }
  }
  async query(path: string, params: JsonObject = {}, vin?: string): Promise<Object | null> {
    this.begin(); try { if (!Routes.read.includes(path)) { throw new CheryError('unsupported'); } let copy = object(JSON.parse(JSON.stringify(params)) as Object); let c = await this.vehicle(vin); if (str(c['platform']) !== '0') { throw new CheryError('unsupported'); } if (copy['vin'] !== undefined && str(copy['vin']) !== str(c['vin'])) { throw new CheryError('invalidInput'); } let body = copy; body['vin'] = c['vin']; return await this.native(path, body); } finally { this.active = false; }
  }
  private async explicitNtspRead(vin: string, path: string, params: JsonObject): Promise<Object | null> {
    if (vin.length !== 17 || !/^[A-HJ-NPR-Z0-9]{17}$/.test(vin)) { throw new CheryError('invalidInput'); }
    if (!Routes.read.includes(path)) { throw new CheryError('unsupported'); }
    let copy = object(JSON.parse(JSON.stringify(params)) as Object);
    if (Object.keys(copy).includes('vin') && copy['vin'] !== vin) { throw new CheryError('invalidInput'); }
    copy['vin'] = vin;
    return await this.native(path, copy);
  }
  /** Explicit-VIN read-only bridge, without vehicle-list lookup or platform changes. */
  async queryNtspVehicle(vin: string, path: string, params: JsonObject = {}): Promise<Object | null> {
    this.begin(); try { return await this.explicitNtspRead(vin, path, params); } finally { this.active = false; }
  }
  async readNtspState(vin: string): Promise<JsonObject> {
    this.begin(); try {
      let value = object(await this.explicitNtspRead(vin, '/asd/v1/rt/data', {}));
      if (value['vin'] !== vin) { throw new CheryError('protocol'); }
      return value;
    } finally { this.active = false; }
  }
  private async submit(action: string, path: string, params: JsonObject, vin?: string): Promise<CommandTicket> {
    let car = await this.vehicle(vin);
    if (str(car['platform']) === '2') { return await this.submitStsp(action, params, str(car['vin'])); }
    if (str(car['platform']) === '1') {
      let mapped = this.dtspTranslate(action, params); await this.ensureSDK(); let user = str(this.session.sdk['dtspUserId']); if (!user) { throw new CheryError('authentication'); }
      let body: JsonObject = { 'userId': user, 'vin': car['vin'] }; Object.keys(mapped.body).forEach((k: string) => { body[k] = mapped.body[k]; }); let unknown = new CommandTicket(str(car['vin']), '', action, false, 1);
      try { let ack = object(await this.dtsp(mapped.path, body)); let seq = str(ack['seq']); if (typeof ack['seq'] !== 'string' || !seq.trim()) { throw new CheryError('protocol'); } return new CommandTicket(unknown.vin, seq, action, true, 1); }
      catch (e) { let error = e as CheryError; if (error.kind === 'business' || error.kind === 'authentication' || (error.kind === 'http' && Number(error.code) < 500)) { throw error; } throw new CheryError('uncertain', '', unknown); }
    }
    return await this.submitNtsp(action, path, params, str(car['vin']));
  }
  private async submitStsp(action: string, params: JsonObject, vin: string): Promise<CommandTicket> {
    return await this.sendStspCommand(action, vin, StspCrypto.controlCommand(action, params));
  }
  private async sendStspCommand(action: string, vin: string, command: JsonObject, modelCode: string = 'KX65EV', pcode: string = ''): Promise<CommandTicket> {
    await this.ensureStsp();
    const body: JsonObject = { 'userId': this.stspAuth['userId'], 'vin': vin, 'modelCode': modelCode, 'pcode': pcode, 'command': command };
    const unknown = new CommandTicket(vin, '', action, false, 2);
    try {
      const ack = await this.stspRequest('/app-vehicle/v1/appVehicle/remoteControl', body, str(this.stspAuth['aesKey']));
      if (typeof ack['sendId'] !== 'string' || !str(ack['sendId']).trim() || str(ack['sendId']).trim() === '0') { throw new CheryError('protocol'); }
      return new CommandTicket(vin, str(ack['sendId']), action, true, 2);
    } catch (e) {
      const error = e as CheryError;
      if (error.kind === 'business' || error.kind === 'authentication' || (error.kind === 'http' && Number(error.code) < 500)) { throw error; }
      throw new CheryError('uncertain', '', unknown);
    }
  }
  /** Experimental STSP command; caller explicitly selects an authorized platform-2 VIN. */
  async stspFeature(vin:string,feature:string,params:JsonObject={},modelCode:string='KX65EV',pcode:string=''):Promise<CommandTicket> {
    const command=STSPFeatures.command(feature,params);
    return this.stspCommand(vin,command,modelCode,pcode);
  }
  async stspCommand(vin: string, command: JsonObject, modelCode: string = 'KX65EV', pcode: string = ''): Promise<CommandTicket> {
    this.begin(); try {
      if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(vin) || typeof modelCode !== 'string' || !modelCode.trim() || modelCode.length > 64 || typeof pcode !== 'string' || pcode.length > 256) { throw new CheryError('invalidInput'); }
      const copy = StspCrypto.validateCommand(object(command)); if (JSON.stringify(copy).length > 16384) { throw new CheryError('invalidInput'); }
      const car = await this.vehicle(vin); if (str(car['platform']) !== '2') { throw new CheryError('unsupported'); }
      return await this.sendStspCommand('stsp_raw', vin, copy, modelCode, pcode);
    } finally { this.active = false; }
  }
  /** Explicit authorized QQ3 NTSP VIN; air_on uses 25 C for 5 minutes. */
  async qqControl(vin: string, action: string): Promise<CommandTicket> {
    this.begin(); try {
      if (vin.length !== 17 || !/^[A-HJ-NPR-Z0-9]{17}$/.test(vin)) { throw new CheryError('invalidInput'); }
      let path: string = '';
      let params: JsonObject = {};
      switch (action) {
        case 'lock': path = 'lockControl'; params = { 'lockType': '0' }; break;
        case 'unlock': path = 'lockControl'; params = { 'lockType': '1' }; break;
        case 'window_open': path = 'windowControl'; params = { 'controlType': '1' }; break;
        case 'window_close': path = 'windowControl'; params = { 'controlType': '0' }; break;
        case 'window_vent': path = 'windowControl'; params = { 'controlType': '2' }; break;
        case 'air_on': path = 'airControl'; params = { 'airType': '0', 'airControlType': '1', 'temperature': '25', 'times': '5' }; break;
        case 'air_off': path = 'airControl'; params = { 'airType': '0', 'airControlType': '0' }; break;
        default: throw new CheryError('unsupported');
      }
      return await this.submitNtsp(action, '/asc/v1/vc/' + path, params, vin);
    } finally { this.active = false; }
  }
  async qqChargeSchedule(vin: string): Promise<Object | null> {
    return await this.queryNtspVehicle(vin, '/asd/v1/vehicle/charge');
  }
  /** Replace with one recurring HH:mm plan; weekday protocol values 1..7. */
  async setQQChargeSchedule(vin: string, start: string, end: string, weekdays: number[], enabled: boolean = true, planEnabled: boolean = true): Promise<CommandTicket> {
    this.begin(); try {
      if (vin.length !== 17 || !/^[A-HJ-NPR-Z0-9]{17}$/.test(vin) || typeof enabled !== 'boolean' || typeof planEnabled !== 'boolean') { throw new CheryError('invalidInput'); }
      let minute = (value: string): number => {
        if (value.length !== 5 || !/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(value)) { throw new CheryError('invalidInput'); }
        return Number(value.substring(0, 2)) * 60 + Number(value.substring(3));
      };
      let a = minute(start); let duration = (minute(end) - a + 1440) % 1440;
      if (duration === 0 || weekdays.length === 0 || new Set<number>(weekdays).size !== weekdays.length || !weekdays.every((d: number) => Number.isInteger(d) && d >= 1 && d <= 7)) { throw new CheryError('invalidInput'); }
      let plan: JsonObject = { 'switchStatus': planEnabled ? 1 : 0, 'startTime': a, 'timeConsuming': duration, 'cycleData': weekdays.slice() };
      return await this.submitNtsp('charge_appoint_control', '/asc/v1/vc/chargeAppointControl', { 'mainSwitch': enabled ? 1 : 0, 'chargeAppointPlans': [plan] }, vin);
    } finally { this.active = false; }
  }
  /** Immediate charging start/stop; QQ3 live verification is pending. */
  async controlQQCharging(vin: string, enabled: boolean, allowUnverified: boolean = false): Promise<CommandTicket> {
    this.begin(); try {
      if (vin.length !== 17 || !/^[A-HJ-NPR-Z0-9]{17}$/.test(vin) || typeof enabled !== 'boolean') { throw new CheryError('invalidInput'); }
      if (!allowUnverified) { throw new CheryError('unsupported'); }
      return await this.submitNtsp('charge_start_stop_control', '/asc/v1/vc/chargeStartStopControl', { 'controlType': enabled ? '1' : '0' }, vin);
    } finally { this.active = false; }
  }
  private async submitNtsp(action: string, path: string, params: JsonObject, vin: string): Promise<CommandTicket> {
    await this.ensureSDK(); this.lastSeq = Math.max(Date.now(), this.lastSeq + 1);
    let ticket = new CommandTicket(vin, vin + '-' + this.lastSeq.toString(), action); let body = object(JSON.parse(JSON.stringify(params)) as Object); body['vin'] = ticket.vin; body['seq'] = ticket.seq; body['clientType'] = 1;
    // Journal the original seq before a physical control can reach the network.
    if (this.beforeSubmit) { this.beforeSubmit(ticket); }
    try { await this.native(path, body, 'A00079'); } catch (e) { let error = e as CheryError;
      if (error.kind === 'business' || error.kind === 'authentication' || (error.kind === 'http' && Number(error.code) < 500)) { throw error; }
      throw new CheryError('uncertain', '', new CommandTicket(ticket.vin, ticket.seq, action, false));
    } return ticket;
  }
  async lock(vin?: string): Promise<CommandTicket> { this.begin(); try { return await this.submit('lock', '/asc/v1/vc/lockControl', { 'lockType': '0' }, vin); } finally { this.active = false; } }
  async unlock(vin?: string, allowUnverified: boolean = false): Promise<CommandTicket> { this.begin(); try { if (!allowUnverified) { throw new CheryError('unsupported'); } return await this.submit('unlock', '/asc/v1/vc/lockControl', { 'lockType': '1' }, vin); } finally { this.active = false; } }
  async startEngine(minutes: number = 15, vin?: string): Promise<CommandTicket> { this.begin(); try { if (!Number.isInteger(minutes) || minutes <= 0) { throw new CheryError('invalidInput'); } return await this.submit('engine_start', Routes.controls['engine'], { 'controlType': '1', 'times': minutes }, vin); } finally { this.active = false; } }
  async controlWindows(mode: string, vin?: string): Promise<CommandTicket> { this.begin(); try { let modes: Record<string, string> = { 'close': '0', 'open': '1', 'vent': '2' }; if (modes[mode] === undefined) { throw new CheryError('invalidInput'); } return await this.submit('window_' + mode, Routes.controls['window'], { 'controlType': modes[mode] }, vin); } finally { this.active = false; } }
  async stopEngine(vin?: string, allowUnverified: boolean = false): Promise<CommandTicket> { return await this.submitUnverified('engine', { 'controlType': '0', 'times': 15 }, vin, allowUnverified); }
  async controlTailgate(mode: string, vin?: string, allowUnverified: boolean = false): Promise<CommandTicket> { if (!['open', 'close'].includes(mode)) { throw new CheryError('invalidInput'); } return await this.submitUnverified('tailgate', { 'controlType': mode === 'open' ? '1' : '0' }, vin, allowUnverified); }
  setControlCredential(value: string): void { this.begin(); try { if (value.includes('\r') || value.includes('\n')) { throw new CheryError('invalidInput'); } this.controlCredential = value; } finally { this.active = false; } }
  controls(): ControlAPI { return new ControlAPI(this); }
  async submitUnverified(action: string, params: JsonObject, vin?: string, allowUnverified: boolean = false): Promise<CommandTicket> { this.begin(); try { if (!allowUnverified || !Routes.controls[action]) { throw new CheryError('unsupported'); } let copy = ControlCatalog.prepare(action, params); CheryClient.validateControl(action, copy); return await this.submit(action, Routes.controls[action], copy, vin); } finally { this.active = false; } }
  static validateControl(action: string, p: JsonObject): void {
    NTSPControlValidation.validate(action, p);
  }
  private async receipt(ticket: CommandTicket, timeout: number = this.timeout): Promise<CommandResult> {
    if (!ticket.seq.trim()) { throw new CheryError('invalidInput'); }
    if (ticket.platform === 2) {
      if (!['lock', 'unlock', 'air', 'engine', 'engine_start', 'engine_stop', 'tailgate', 'window', 'window_open', 'window_close', 'window_vent', 'stsp_raw'].includes(ticket.action) || !/^[A-HJ-NPR-Z0-9]{17}$/.test(ticket.vin)) { throw new CheryError('unsupported'); }
      const body = await this.stsp('/app-vehicle/v1/appVehicle/remote/result', ticket.vin, { 'sendId': ticket.seq }, timeout);
      if (typeof body['sendId'] !== 'string' || str(body['sendId']) !== ticket.seq || (body['vin'] !== undefined && str(body['vin']) !== ticket.vin)) { return new CommandResult('pending'); }
      const status = str(body['status']); const reason = str(body['failedReason']);
      if (['CMD_SUCCEED', 'CMD_START_SUCCEED'].includes(status)) { return new CommandResult('success', status, [], reason); }
      if (status === 'CMD_PROCESSING') { return new CommandResult('pending', status, [], reason); }
      return new CommandResult('failed', status, reason ? [reason] : [], reason);
    }
    if (ticket.platform === 0) { return CommandResult.parse(await this.native('/asd/v1/vehicle/control/result', { 'vin': ticket.vin, 'seq': ticket.seq }, '000000', timeout), ticket); }
    if (ticket.platform !== 1) { throw new CheryError('unsupported'); }
    let b = object(await this.dtsp('/cheryAppControl/remoteResult/find', { 'vin': ticket.vin, 'seq': ticket.seq }, timeout));
    if (str(b['seq']) !== ticket.seq || str(b['vin']) !== ticket.vin) { return new CommandResult('pending'); }
    let r = str(b['result']); if (!/^-?[0-9]+$/.test(r) || !Number.isSafeInteger(Number(r))) { return new CommandResult('pending'); }
    const message = typeof b['codeMsg'] === 'string' ? b['codeMsg'] as string : '';
    if (Number(r) === 0) { return new CommandResult(str(b['asyncLater']) === '1' || str(b['num']) === '0' ? 'intermediate' : 'success', r, [], message); }
    return new CommandResult('failed', r, Array.isArray(b['codeList']) ? b['codeList'] as Object[] : [], message);
  }
  async commandResult(ticket: CommandTicket): Promise<CommandResult> { this.begin(); try { return await this.receipt(ticket); } finally { this.active = false; } }
  async waitForCommand(ticket: CommandTicket, timeout: number = 50000, interval: number = 3000): Promise<CommandResult> {
    this.begin(); try { if (timeout <= 0 || interval <= 0) { throw new CheryError('invalidInput'); } let start = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false);
      while (true) { let remaining = timeout - (systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false) - start); if (remaining <= 0) { throw new CheryError('timeout', '', ticket); }
        let r = await this.receipt(ticket, Math.min(this.timeout, remaining)); if (r.status === 'success' || r.status === 'failed') { return r; }
        let rest = timeout - (systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false) - start); if (rest <= 0) { throw new CheryError('timeout', '', ticket); }
        await new Promise<void>((resolve: () => void) => { setTimeout(resolve, Math.min(interval, rest)); });
      }
    } finally { this.active = false; }
  }
}

class DtspCommand { path: string; body: JsonObject; constructor(path: string, body: JsonObject) { this.path = path; this.body = body; } }
