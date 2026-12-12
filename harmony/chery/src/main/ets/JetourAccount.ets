import { JsonObject, CheryError, HTTPTransport, NativeHTTPTransport, str, object } from './Protocol';
import { StspError } from './STSP';

/** Explicit account operations. Session credentials must be stored securely by the host. */
export class JetourAccountClient {
  private deviceId: string;
  private transport: HTTPTransport;
  private timeout: number;
  private active: boolean = false;
  constructor(deviceId: string, transport: HTTPTransport = new NativeHTTPTransport(), timeout: number = 20000) {
    if (!/^[\x21-\x7e]{1,256}$/.test(deviceId) || !Number.isFinite(timeout) || timeout <= 0 || timeout > 120000) { throw new CheryError('invalidInput'); }
    this.deviceId = deviceId; this.transport = transport; this.timeout = timeout;
  }
  toString(): string { return 'JetourAccountClient(<redacted>)'; }
  private static phone(phone: string): void { if (!/^1[3-9][0-9]{9}$/.test(phone)) { throw new CheryError('invalidInput'); } }
  private async post(path: string, body: JsonObject): Promise<JsonObject> {
    if (this.active) { throw new CheryError('busy'); } this.active = true;
    try {
      const headers: Record<string,string> = { 'Content-Type': 'application/json; charset=UTF-8', 'User-Agent': 'okhttp/4.12.0',
        'agent': 'android', 'request-channel': 'app', 'appVersion': '3.2.92', 'appVersionCode': '30292' };
      if (path !== '/api/v1/common/mobile/sms') { headers['tenantId'] = 'jetour'; headers['channelCode'] = 'jetour'; headers['X-BIZ-BRAND'] = 'jetour'; }
      const response = await this.transport.request('POST', 'https://uaa-consumer.jetour.com.cn' + path, headers, JSON.stringify(body), this.timeout);
      if (response.status !== 200) { throw new CheryError('http', response.status.toString()); }
      if (response.body.length > 1048576) { throw new CheryError('protocol'); }
      let result: JsonObject;
      try { result = object(JSON.parse(response.body) as Object); } catch (_) { throw new CheryError('protocol'); }
      if (!['200','SUCCEED'].includes(str(result['status']))) { throw new StspError(str(result['error'] ?? result['code'] ?? result['status']), str(result['message'] ?? result['msg']), ''); }
      return result;
    } finally { this.active = false; }
  }
  async sendSMS(phone: string, slideVerifyParam: Object | null = null): Promise<void> {
    JetourAccountClient.phone(phone);
    if (slideVerifyParam !== null && typeof slideVerifyParam !== 'string' && (typeof slideVerifyParam !== 'object' || Array.isArray(slideVerifyParam))) { throw new CheryError('invalidInput'); }
    await this.post('/api/v1/common/mobile/sms', { 'mobile': phone, 'template': 'register_verification_code', 'slideVerifyParam': slideVerifyParam, 'version': '3.2.92' });
  }
  private session(response: JsonObject): JsonObject {
    const data = object(response['data']); const sdk = object(data['externalToken'])['sdkToken']; const access = data['accessToken'];
    if (typeof sdk !== 'string' || typeof access !== 'string' || !/^[\x21-\x7e]{1,8192}$/.test(sdk) || !/^[\x21-\x7e]{1,8192}$/.test(access)) { throw new CheryError('protocol'); }
    let pwd = data['pwdToken'] ?? data['pcodeToken'] ?? object(data['externalToken'])['pwdToken'];
    if (typeof pwd !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(pwd)) { pwd = ''; }
    return { 'version': 1, 'provider': 'jetour', 'device_id': this.deviceId, 'sdk_token': sdk, 'access_token': access, 'pwd_token': pwd };
  }
  async login(phone: string, password: string): Promise<JsonObject> {
    JetourAccountClient.phone(phone); if (!password || password.length > 4096) { throw new CheryError('invalidInput'); }
    return this.session(await this.post('/api/v1/uaa/mobile/token', { 'username': phone, 'password': password }));
  }
  async loginSMS(phone: string, code: string): Promise<JsonObject> {
    JetourAccountClient.phone(phone); if (!/^[0-9]{4,8}$/.test(code)) { throw new CheryError('invalidInput'); }
    return this.session(await this.post('/api/v1/uaa/mobile/mobile-code-login', { 'mobile': phone, 'verificationCode': code,
      'source': 20, 'deviceModel': 'Google', 'deviceType': 'android', 'deviceId': this.deviceId }));
  }
}
