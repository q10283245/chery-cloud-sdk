import { JsonObject, CheryError, HTTPTransport, NativeHTTPTransport, ProtocolCrypto as C, str, object } from './Protocol';
import { StspError } from './STSP';

/** App login by default; host encrypts explicit session credentials. */
export class JetourAccountClient {
  private deviceId: string;
  private transport: HTTPTransport;
  private timeout: number;
  private profile: string;
  private active: boolean = false;
  private static BODY_KEY: string = 'vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=';
  constructor(deviceId: string, transport: HTTPTransport = new NativeHTTPTransport(), timeout: number = 20000, profile: string = 'app') {
    if (!/^[\x21-\x7e]{1,256}$/.test(deviceId) || !Number.isFinite(timeout) || timeout <= 0 || timeout > 120000 || !['app','java'].includes(profile)) { throw new CheryError('invalidInput'); }
    this.deviceId = deviceId; this.transport = transport; this.timeout = timeout; this.profile = profile;
  }
  toString(): string { return 'JetourAccountClient(<redacted>)'; }
  private begin(): void { if (this.active) { throw new CheryError('busy'); } this.active = true; }
  private static phone(phone: string): void { if (!/^1[3-9][0-9]{9}$/.test(phone)) { throw new CheryError('invalidInput'); } }
  private verification(proof: Object | null, login: boolean = false): Object | null {
    if (proof !== null && (typeof proof !== 'object' || Array.isArray(proof)) && !(this.profile === 'java' && !login && typeof proof === 'string')) { throw new CheryError('invalidInput'); }
    if (this.profile === 'java' && login && proof !== null) { throw new CheryError('invalidInput'); }
    return proof === null ? null : JSON.parse(JSON.stringify(proof)) as Object;
  }
  private async post(path: string, body: JsonObject): Promise<JsonObject> {
    const headers: Record<string,string> = { 'Content-Type':'application/json; charset=UTF-8', 'Accept':'application/json, text/plain, */*', 'agent':'android' };
    let endpoint = 'https://uaa-consumer.jetour.com.cn' + path; let wire: string;
    if (this.profile === 'java') {
      headers['User-Agent'] = 'okhttp/4.12.0'; headers['request-channel'] = 'app'; headers['appVersion'] = '3.2.92'; headers['appVersionCode'] = '30292';
      if (path !== '/api/v1/common/mobile/sms') { headers['tenantId'] = 'jetour'; headers['channelCode'] = 'jetour'; headers['X-BIZ-BRAND'] = 'jetour'; }
      wire = JSON.stringify(body);
    } else {
      headers['Accept-Language'] = 'zh-CN,zh;q=0.9'; headers['encryptFlag'] = 'true'; headers['App-Version'] = '3.2.93'; headers['App-Bundle-Id'] = 'com.jetour.traveller';
      headers['App-Build-Number'] = '26113001'; headers['App-OS'] = 'Android'; headers['App-OS-Version'] = '33'; headers['App-Device-Model'] = 'generic';
      const fields: JsonObject = {}; Object.keys(body).forEach((key: string) => { fields[key] = body[key]; }); fields['terminal'] = 3;
      const key = C.decode(JetourAccountClient.BODY_KEY);
      wire = await C.appEncrypt(JSON.stringify(fields),key);
      endpoint += '?encryptParam=' + encodeURIComponent(await C.appEncrypt('access_token=&terminal=3',key));
    }
    const response = await this.transport.request('POST',endpoint,headers,wire,this.timeout);
    if (response.status !== 200) { throw new CheryError('http',response.status.toString()); }
    if (response.body.length > 1048576) { throw new CheryError('protocol'); }
    let result: JsonObject; try { result = object(JSON.parse(response.body) as Object); } catch (_) { throw new CheryError('protocol'); }
    const status = str(result['status']);
    if (status !== '200' && !(this.profile === 'java' && status === 'SUCCEED')) {
      const messages: string[] = []; ['message','msg','error'].forEach((key: string) => { const value = result[key]; if (typeof value === 'string' && value && !messages.includes(value)) { messages.push(value); } });
      throw new StspError(status || str(result['code']) || 'missing',messages.join('；'),'');
    } return result;
  }
  async sendSMS(phone: string, slideVerifyParam: Object | null = null): Promise<void> {
    JetourAccountClient.phone(phone); const proof = this.verification(slideVerifyParam);
    const body: JsonObject = { 'mobile':phone };
    if (this.profile === 'java') { body['template'] = 'register_verification_code'; body['slideVerifyParam'] = proof; body['version'] = '3.2.92'; }
    else if (proof !== null) { body['slideVerifyParam'] = proof; }
    this.begin(); try { await this.post('/api/v1/common/mobile/sms',body); } finally { this.active = false; }
  }
  private session(response: JsonObject): JsonObject {
    const data = object(response['data']); const sdk = object(data['externalToken'])['sdkToken']; const access = data['accessToken'];
    if (typeof sdk !== 'string' || typeof access !== 'string' || !/^[\x21-\x7e]{1,8192}$/.test(sdk) || !/^[\x21-\x7e]{1,8192}$/.test(access)) { throw new CheryError('protocol'); }
    let pwd = data['pwdToken'] ?? data['pcodeToken'] ?? object(data['externalToken'])['pwdToken'];
    if (typeof pwd !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(pwd)) { pwd = ''; }
    return { 'version':1, 'provider':'jetour', 'device_id':this.deviceId, 'sdk_token':sdk, 'access_token':access, 'pwd_token':pwd };
  }
  private async appLogin(phone: string, secret: string, password: boolean, proof: Object | null): Promise<JsonObject> {
    const response = await this.post('/api/v1/common/secret',{ 'algorithm':'aes', 'username':phone }); const material = object(response['data']);
    const random = material['random']; const iv = material['iv'];
    if (typeof random !== 'string' || typeof iv !== 'string' || ![16,24,32].includes(C.bytes(random).length) || C.bytes(iv).length !== 16) { throw new CheryError('protocol'); }
    const encoded = await C.password(secret,random,iv);
    const body: JsonObject = { 'slideVerifyParam':proof, 'source':2, 'deviceModel':'generic', 'version':'3.2.93', 'devicePlatform':'android', 'deviceBrand':'generic', 'osVersion':'33', 'devToken':'', 'deviceId':this.deviceId };
    if (password) { body['username'] = phone; body['password'] = encoded; body['client_id'] = 'bigapp'; }
    else { body['mobile'] = phone; body['verificationCode'] = encoded; body['isCreatePassword'] = false; }
    return this.session(await this.post(password ? '/api/v1/uaa/mobile/token/secret' : '/api/v1/uaa/mobile/mobile-code-login',body));
  }
  async login(phone: string, password: string, slideVerifyParam: Object | null = null): Promise<JsonObject> {
    JetourAccountClient.phone(phone); if (!password || C.bytes(password).length > 4096) { throw new CheryError('invalidInput'); } const proof = this.verification(slideVerifyParam,true);
    this.begin(); try {
      if (this.profile === 'java') { return this.session(await this.post('/api/v1/uaa/mobile/token',{ 'username':phone, 'password':password })); }
      return await this.appLogin(phone,password,true,proof);
    } finally { this.active = false; }
  }
  async loginSMS(phone: string, code: string, slideVerifyParam: Object | null = null): Promise<JsonObject> {
    JetourAccountClient.phone(phone); if (!/^[0-9]{4,8}$/.test(code)) { throw new CheryError('invalidInput'); } const proof = this.verification(slideVerifyParam,true);
    this.begin(); try {
      if (this.profile === 'java') { return this.session(await this.post('/api/v1/uaa/mobile/mobile-code-login',{ 'mobile':phone, 'verificationCode':code, 'source':20, 'deviceModel':'Google', 'deviceType':'android', 'deviceId':this.deviceId })); }
      return await this.appLogin(phone,code,false,proof);
    } finally { this.active = false; }
  }
}
