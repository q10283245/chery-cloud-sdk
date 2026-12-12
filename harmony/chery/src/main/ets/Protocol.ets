import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';
import { http } from '@kit.NetworkKit';

export type JsonObject = Record<string, Object | null>;
export class Config {
  app_version: string = '';
  app_version_code: string = '';
  auth_base: string = '';
  bff_base: string = '';
  ntsp_base: string = '';
  brand: string = 'chery';
  app_body_key_base64: string = '';
  ntsp_app_secret: string = '';
  static fromJson(text: string): Config {
    let d = JSON.parse(text) as JsonObject;
    let c = new Config();
    c.app_version = str(d['app_version']); c.app_version_code = str(d['app_version_code']);
    c.auth_base = str(d['auth_base']); c.bff_base = str(d['bff_base']); c.ntsp_base = str(d['ntsp_base']);
    c.brand = str(d['brand']); c.app_body_key_base64 = str(d['app_body_key_base64']); c.ntsp_app_secret = str(d['ntsp_app_secret']);
    return c;
  }
}
export function str(v: Object | null | undefined): string { return v === undefined || v === null ? '' : String(v); }
export function object(v: Object | null | undefined): JsonObject {
  if (v === null || v === undefined || typeof v !== 'object' || Array.isArray(v)) { throw new CheryError('protocol'); }
  return v as JsonObject;
}
export class Session {
  phone: string = '';
  device_id: string = util.generateRandomUUID(true);
  app: JsonObject = {};
  sdk: JsonObject = {};
  private filtered(value: JsonObject, fields: string[]): JsonObject { let out: JsonObject = {}; fields.forEach((key: string) => { if (value[key] !== undefined && value[key] !== null) { out[key] = value[key]; } }); return out; }
  toString(): string { return 'Session(<redacted>)'; }
  toJson(): string { let d: JsonObject = { 'version': 1, 'phone': this.phone, 'device_id': this.device_id, 'app': this.filtered(this.app, ["accessToken", "refreshToken", "expireAt", "refreshExpireAt"]), 'sdk': this.filtered(this.sdk, ["sdk_token", "sdk_token_expire", "sdk_refresh_token", "sdk_refresh_token_expire", "userId", "dtspUserId", "stspUserId", "appSecret"]) }; return JSON.stringify(d); }
  static fromJson(text: string): Session {
    let d = object(JSON.parse(text) as Object); let s = new Session();
    s.phone = str(d['phone']); s.device_id = str(d['device_id']) || s.device_id;
    s.app = d['app'] ? object(d['app']) : {}; s.sdk = d['sdk'] ? object(d['sdk']) : {}; return s;
  }
}
export class CommandTicket {
  vin: string; seq: string; action: string; accepted: boolean; platform: number;
  constructor(vin: string, seq: string, action: string, accepted: boolean = true, platform: number = 0) { this.platform = platform; this.vin = vin; this.seq = seq; this.action = action; this.accepted = accepted; }
}
export class CheryError extends Error {
  kind: string; code: string; ticket?: CommandTicket;
  constructor(kind: string, code: string = '', ticket?: CommandTicket) { super('Chery SDK: ' + kind + (code ? ' (' + code + ')' : '')); this.kind = kind; this.code = code; this.ticket = ticket; }
}
export class CommandResult {
  status: string; result: string; reasons: Object[]; message: string;
  result_code?: string; result_time?: string;
  constructor(status: string, result: string = '', reasons: Object[] = [], message: string = '') { this.message = message; this.status = status; this.result = result; this.reasons = reasons; }
  static parse(body: Object | null, ticket: CommandTicket): CommandResult {
    if (!body || typeof body !== 'object' || Array.isArray(body)) { return new CommandResult('pending'); }
    let b = body as JsonObject;
    if (!b['content'] || typeof b['content'] !== 'object') { return new CommandResult('pending'); }
    let c = object(b['content']);
    if (str(c['serviceType']) === '5A02' || !c['data'] || typeof c['data'] !== 'object') { return new CommandResult('pending'); }
    let d = object(c['data']);
    if (str(d['seq']) !== ticket.seq || (str(c['vin']) && str(c['vin']) !== ticket.vin)) { return new CommandResult('pending'); }
    let r = str(d['result']);
    if (['1', '3', '4', '6'].includes(r)) { return new CommandResult('failed', r, Array.isArray(d['reason']) ? d['reason'] as Object[] : []); }
    if (r === '5' || (r === '2' && str(d['hasAsy']) !== '1')) { return new CommandResult('success', r); }
    return new CommandResult(r === '2' ? 'intermediate' : 'pending', r);
  }
}
export class ProtocolCrypto {
  static bytes(text: string): Uint8Array { return new util.TextEncoder().encodeInto(text); }
  static base64(data: Uint8Array): string { return new util.Base64Helper().encodeToStringSync(data); }
  static decode(text: string): Uint8Array { return new util.Base64Helper().decodeSync(text); }
  static async aes(text: string, key: Uint8Array, iv: Uint8Array): Promise<Uint8Array> {
    if (![16, 24, 32].includes(key.length) || iv.length !== 16) { throw new CheryError('invalidInput'); }
    let alg = 'AES' + (key.length * 8).toString();
    let k = await cryptoFramework.createSymKeyGenerator(alg).convertKey({ data: key });
    let c = cryptoFramework.createCipher(alg + '|CBC|PKCS7');
    let params: cryptoFramework.IvParamsSpec = { algName: 'IvParamsSpec', iv: { data: iv } };
    await c.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, k, params);
    return (await c.doFinal({ data: ProtocolCrypto.bytes(text) })).data;
  }
  static async appEncrypt(text: string, key: Uint8Array, iv?: Uint8Array): Promise<string> {
    let v = iv ? iv : (await cryptoFramework.createRandom().generateRandom(16)).data;
    let encrypted = await ProtocolCrypto.aes(text, key, v); let out = new Uint8Array(v.length + encrypted.length); out.set(v); out.set(encrypted, v.length);
    return ProtocolCrypto.base64(out).replace(/\+/g, '-');
  }
  static async password(text: string, random: string, iv: string): Promise<string> { return ProtocolCrypto.base64(await ProtocolCrypto.aes(text + '|' + random, ProtocolCrypto.bytes(random), ProtocolCrypto.bytes(iv))); }
  static canonical(body: JsonObject): string {
    let out = '';
    Object.keys(body).sort().forEach((key: string) => {
      let v = body[key]; let value = '';
      if (Array.isArray(v)) {
        (v as Object[]).forEach((item: Object) => {
          if (Array.isArray(item)) { throw new CheryError('invalidInput'); }
          if (item !== null && typeof item === 'object') { value += ProtocolCrypto.canonical(item as JsonObject); value = value.replace(/&$/, ''); } else { value += typeof item === 'string' ? item : JSON.stringify(item); }
        });
      } else if (v !== null && typeof v === 'object') { value = ProtocolCrypto.canonical(v as JsonObject); }
      else { value = typeof v === 'string' ? v : JSON.stringify(v); }
      out += key + '=' + value + '&';
    });
    return out;
  }
  static async dtspSign(body: JsonObject, secret: string): Promise<string> {
    let text = ''; Object.keys(body).sort().forEach((k: string) => { text += k + '=' + str(body[k]) + '&'; });
    let digest = cryptoFramework.createMd('SHA256'); await digest.update({ data: ProtocolCrypto.bytes(text + 'secretKey=' + secret) });
    return ProtocolCrypto.base64((await digest.digest()).data).toUpperCase();
  }
  static async sign(body: JsonObject, secret: string, nonce: string, timestamp: string, brand: string = 'chery'): Promise<string> {
    let mac = cryptoFramework.createMac('SHA256');
    let key = await cryptoFramework.createSymKeyGenerator('HMAC|SHA256').convertKey({ data: ProtocolCrypto.bytes(secret) });
    await mac.init(key);
    await mac.update({ data: ProtocolCrypto.bytes(ProtocolCrypto.canonical(body) + 'secretKey=' + secret + '&nonce=' + nonce + '&timestamp=' + timestamp + '&x-App-Id=' + brand) });
    return ProtocolCrypto.base64((await mac.doFinal()).data).toUpperCase();
  }
}
export class HTTPResponse {
  status: number; body: string;
  constructor(status: number, body: string) { this.status = status; this.body = body; }
}
export interface HTTPTransport {
  request(method: string, url: string, headers: Record<string, string>, body: string | undefined, timeout: number): Promise<HTTPResponse>;
}
export class NativeHTTPTransport implements HTTPTransport {
  async request(method: string, url: string, headers: Record<string, string>, body: string | undefined, timeout: number): Promise<HTTPResponse> {
    let req = http.createHttp();
    try {
      let options: http.HttpRequestOptions = { method: method === 'GET' ? http.RequestMethod.GET : http.RequestMethod.POST, header: headers, expectDataType: http.HttpDataType.STRING, usingCache: false, usingProxy: false, maxRedirects: 0, connectTimeout: timeout, readTimeout: timeout };
      if (body !== undefined) { options.extraData = body; }
      let response = await req.request(url, options);
      return new HTTPResponse(response.responseCode, response.result as string);
    } catch (_) { throw new CheryError('transport'); }
    finally { req.destroy(); }
  }
}
