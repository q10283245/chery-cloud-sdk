import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';
import { JsonObject, ProtocolCrypto as C, CheryError, str, object } from './Protocol';

/** Separate Jetour NTSP credentials; the STSP app secret must not be reused. */
export class JetourNTSPConfig {
  base_url: string = ''; brand: string = ''; app_secret: string = '';
  static fromJson(text: string): JetourNTSPConfig {
    const value = object(JSON.parse(text) as Object); const config = new JetourNTSPConfig();
    config.base_url = typeof value['base_url'] === 'string' ? value['base_url'] as string : '';
    config.brand = typeof value['brand'] === 'string' ? value['brand'] as string : '';
    config.app_secret = typeof value['app_secret'] === 'string' ? value['app_secret'] as string : '';
    return config;
  }
  validate(): void {
    if (!/^https:\/\/[^/?#@\s]+(?:\/[^?#\s]*)?$/.test(this.base_url) || this.brand !== 'jetour' || !this.app_secret.trim()) {
      throw new CheryError('unsupported', 'jetourNTSPConfigurationRequired');
    }
  }
}
export class StspConfig {
  base_url: string = ''; app_id: string = ''; app_secret: string = ''; public_key_base64: string = ''; brand: string = '';
  jetour_ntsp?: JetourNTSPConfig;
  static fromJson(text: string): StspConfig {
    const v = object(JSON.parse(text) as Object); const c = new StspConfig();
    c.base_url = str(v['base_url']); c.app_id = str(v['app_id']); c.app_secret = str(v['app_secret']); c.public_key_base64 = str(v['public_key_base64']); c.brand = str(v['brand']);
    if (v['jetour_ntsp'] !== undefined && v['jetour_ntsp'] !== null) { c.jetour_ntsp = JetourNTSPConfig.fromJson(JSON.stringify(v['jetour_ntsp'])); }
    if (!/^https:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(c.base_url) || !c.app_id || !c.app_secret || !c.public_key_base64 || !c.brand) { throw new CheryError('invalidInput'); }
    return c;
  }
}
export class StspError extends CheryError {
  serverMessage: string; extMessage: string;
  constructor(code: string, serverMessage: string, extMessage: string) {
    super('business', code); this.serverMessage = serverMessage; this.extMessage = extMessage;
  }
}
export class StspCrypto {
  static controlCommand(action: string, params: JsonObject): JsonObject {
    const command: JsonObject = {};
    if(action==='air' && params['frontDefrosting']!==undefined){
      const value=params['frontDefrosting'];if(Object.keys(params).length!==1||!['0','1'].includes(str(value))||typeof value!=='string'){throw new CheryError('unsupported');}command['code']='DEFROSTING';command['value']=value==='0'?2:1;
    } else if (['lock', 'unlock'].includes(action) && str(params['lockType']) === (action === 'lock' ? '0' : '1') && Object.keys(params).every((key: string) => key === 'lockType')) {
      command['code'] = 'Fortification'; command['value'] = action === 'lock' ? '0' : '1';
    } else if (['engine', 'engine_start', 'engine_stop'].includes(action)) {
      if (Object.keys(params).some((key: string) => !['controlType', 'times'].includes(key)) || !['0', '1'].includes(str(params['controlType']))) { throw new CheryError('unsupported'); }
      command['code'] = 'StartVehicle'; command['value'] = str(params['controlType']) === '1' ? 1 : 2;
    } else if (action === 'tailgate') {
      if (Object.keys(params).some((key: string) => key !== 'controlType') || !['0', '1'].includes(str(params['controlType']))) { throw new CheryError('unsupported'); }
      command['code'] = 'TRUNK_DOOR'; command['value'] = str(params['controlType']) === '1' ? 1 : 2;
    } else if (action === 'window' || ['window_open', 'window_close', 'window_vent'].includes(action)) {
      if (Object.keys(params).some((key: string) => key !== 'controlType') || !['0', '1', '2'].includes(str(params['controlType']))) { throw new CheryError('unsupported'); }
      if (str(params['controlType']) === '1') { command['code'] = 'WinSkylight'; command['extCmd'] = ['leftBackWindow', 'rightBackWindow', 'leftFrontWindow', 'rightFrontWindow'].map((code: string): JsonObject => { return { 'code': code, 'value': 2 }; }); }
      else { command['code'] = 'WINDOW_ALL'; command['value'] = str(params['controlType']) === '0' ? 2 : 1; }
    } else if (action === 'find_car') {
      if (Object.keys(params).some((key: string) => !['controlType'].includes(key))) { throw new CheryError('unsupported'); }
      const mode=params['controlType']; if (typeof mode !== 'number') { throw new CheryError('invalidInput'); }
      const values: JsonObject = {'1':0,'2':1,'3':2}; const value=values[str(mode)]; if (value === undefined) {throw new CheryError('invalidInput');} command['code']='FindCar'; command['value']=value;
    } else if (action === 'sunroof') {
      if (Object.keys(params).some((key: string) => !['controlType', 'skylightType'].includes(key)) || params['skylightType'] !== '0') { throw new CheryError('unsupported'); }
      const mode=params['controlType']; if (typeof mode !== 'string') { throw new CheryError('invalidInput'); }
      const values: JsonObject = {'0':1,'1':0,'2':3}; const value=values[str(mode)]; if (value === undefined) {throw new CheryError('invalidInput');} command['code']='SkyWindow'; command['value']=value;
    } else if (action === 'charge_start_stop_control') {
      if (Object.keys(params).some((key: string) => !['controlType'].includes(key))) { throw new CheryError('unsupported'); }
      const mode=params['controlType']; if (typeof mode !== 'string') { throw new CheryError('invalidInput'); }
      const values: JsonObject = {'0':0,'1':2}; const value=values[str(mode)]; if (value === undefined) {throw new CheryError('invalidInput');} command['code']='CHARGE_TYPE'; command['value']=value;
    } else if (action === 'steering_wheel_control') {
      if (Object.keys(params).some((key: string) => !['controlType', 'level'].includes(key))) { throw new CheryError('unsupported'); }
      const mode=params['controlType']; if (typeof mode !== 'string') { throw new CheryError('invalidInput'); }
      const values: JsonObject = {'0':2,'1':1}; const value=values[str(mode)]; if (value === undefined) {throw new CheryError('invalidInput');} command['code']='STEERING_WHEEL_HEATING'; command['value']=value;
      const level=params['level'] ?? 0; if (typeof level !== 'number' || !Number.isInteger(level) || level<0 || level>2147483647) {throw new CheryError('invalidInput');} const extensions:JsonObject[]=[{'code':'STEERING_WHEEL_HEATING_TEMPT','value':0},{'code':'HEATING_GEAR_TEMPT','value':level}];command['extCmd']=extensions;
    } else if (action === 'seat') {
      const heat: Record<string,string> = {'mSeatHeating':'LEFTHEAT','pSeatHeating':'RIGHTHEAT','blSeatHeating':'BACKLEFTHEAT','bmSeatHeating':'BACKMIDDLEHEAT','brSeatHeating':'BACKRIGHTHEAT'};
      const vent: Record<string,string> = {'mSeatAiry':'LEFTBLOW','pSeatAiry':'RIGHTBLOW'};
      const keys = Object.keys(params);
      if (keys.length === 0 || keys.some((k:string) => !heat[k] && !vent[k])) { throw new CheryError('unsupported'); }
      const heating = keys.every((k:string) => heat[k] !== undefined);
      if (!heating && !keys.every((k:string) => vent[k] !== undefined)) { throw new CheryError('unsupported'); }
      keys.forEach((k:string) => { if (typeof params[k] !== 'string' || String(params[k]).length !== 1 || !/^[0-3]$/.test(String(params[k]))) { throw new CheryError('invalidInput'); } });
      command['code'] = heating ? 'SEAT_HEATING' : 'SEAT_VEN';
      if (heating && Object.keys(heat).every((k:string) => params[k] === '0')) { command['value'] = 2; }
      else {command['value'] = 1; const fields = heating ? heat : vent; command['extCmd'] = Object.keys(fields).filter((k:string) => params[k] !== undefined).map((k:string):JsonObject => { return {'code':fields[k],'value':params[k] === '0' ? 8 : Number(params[k])}; });}
    } else if (action === 'air') {
      if (Object.keys(params).some((key: string) => !['airType', 'airControlType', 'temperature', 'times'].includes(key)) || (params['airType'] !== undefined && str(params['airType']) !== '0') || !['0', '1'].includes(str(params['airControlType']))) { throw new CheryError('unsupported'); }
      command['code'] = 'AutoAirConditioner'; command['value'] = Number(params['airControlType']);
      if (str(params['airControlType']) === '1') {
        const temperature = Number(params['temperature']); if (!str(params['temperature']).trim() || !Number.isFinite(temperature) || temperature < 16 || temperature > 32) { throw new CheryError('invalidInput'); }
        command['extCmd'] = [{ 'code': 'mainAcTemperature', 'value': temperature }, { 'code': 'viceAcTemperature', 'value': temperature }] as JsonObject[];
      }
    } else { throw new CheryError('unsupported'); }
    return command;
  }
  static validateCommand(command: JsonObject, depth: number = 0, count: number[] = [0]): JsonObject {
    count[0]++; if (depth > 4 || count[0] > 128 || Object.keys(command).some((key: string) => !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(key) || ['userId', 'vin', 'path', 'constructor', 'prototype', '__proto__'].includes(key)) || typeof command['code'] !== 'string' || !str(command['code']).trim() || str(command['code']).length > 128) { throw new CheryError('invalidInput'); }
    const out: JsonObject = { 'code': command['code'] };
    Object.keys(command).forEach((key: string) => {
      if (key === 'code' || key === 'extCmd') { return; }
      const value = command[key];
      if (value === undefined || (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) || (typeof value === 'number' && !Number.isFinite(value as number)) || (typeof value === 'string' && str(value).length > 4096)) { throw new CheryError('invalidInput'); }
      out[key] = value;
    });
    if (command['extCmd'] !== undefined) {
      if (!Array.isArray(command['extCmd']) || (command['extCmd'] as Object[]).length > 32) { throw new CheryError('invalidInput'); }
      out['extCmd'] = (command['extCmd'] as Object[]).map((item: Object): JsonObject => StspCrypto.validateCommand(object(item), depth + 1, count));
    }
    return out;
  }

  static async digest(algorithm: string, text: string): Promise<Uint8Array> { const d = cryptoFramework.createMd(algorithm); await d.update({ data: C.bytes(text) }); return (await d.digest()).data; }
  static async aesKey(secret: string): Promise<Uint8Array> { const d = await StspCrypto.digest('MD5', secret); let hex = ''; d.forEach((b: number) => { hex += b.toString(16).padStart(2, '0'); }); return C.bytes(hex.substring(8, 24)); }
  static async aes(data: Uint8Array, secret: string, decrypt: boolean): Promise<Uint8Array> {
    const key = await cryptoFramework.createSymKeyGenerator('AES128').convertKey({ data: await StspCrypto.aesKey(secret) });
    const cipher = cryptoFramework.createCipher('AES128|ECB|PKCS7');
    await cipher.init(decrypt ? cryptoFramework.CryptoMode.DECRYPT_MODE : cryptoFramework.CryptoMode.ENCRYPT_MODE, key, null);
    return (await cipher.doFinal({ data })).data;
  }
  static unpad(block: Uint8Array): Uint8Array {
    if (block.length !== 256 || block[0] !== 0 || block[1] !== 1) { throw new CheryError('protocol'); }
    let i = 2; while (i < block.length && block[i] === 255) { i++; }
    if (i < 10 || i >= block.length - 1 || block[i] !== 0) { throw new CheryError('protocol'); }
    return block.slice(i + 1);
  }
  static async rsa(data: Uint8Array, publicKey: string, recover: boolean): Promise<Uint8Array> {
    const pair = await cryptoFramework.createAsyKeyGenerator('RSA2048').convertKey({ data: C.decode(publicKey) }, null);
    const cipher = cryptoFramework.createCipher(recover ? 'RSA2048|NoPadding' : 'RSA2048|PKCS1');
    await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, pair.pubKey, null);
    if (!recover) { if (data.length > 245) { throw new CheryError('invalidInput'); } return (await cipher.doFinal({ data })).data; }
    if (!data.length || data.length % 256 !== 0) { throw new CheryError('protocol'); }
    let chunks: Uint8Array[] = []; let size = 0;
    for (let i = 0; i < data.length; i += 256) {
      await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, pair.pubKey, null);
      const chunk = StspCrypto.unpad((await cipher.doFinal({ data: data.slice(i, i + 256) })).data); chunks.push(chunk); size += chunk.length;
    }
    const out = new Uint8Array(size); let offset = 0; chunks.forEach((chunk: Uint8Array) => { out.set(chunk, offset); offset += chunk.length; }); return out;
  }
  static async envelope(path: string, body: JsonObject, config: StspConfig, aesKey?: string): Promise<JsonObject> {
    const now = new Date(); const p = (n: number): string => n.toString().padStart(2, '0');
    const time = now.getFullYear().toString() + p(now.getMonth() + 1) + p(now.getDate()) + p(now.getHours()) + p(now.getMinutes()) + p(now.getSeconds());
    const random = (await cryptoFramework.createRandom().generateRandom(40)).data;
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'; let nonce = ''; let suffix = '';
    for (let i = 0; i < 32; i++) { nonce += alphabet.charAt(random[i] % alphabet.length); }
    for (let i = 32; i < 40; i++) { suffix += (random[i] % 10).toString(); }
    const plain = JSON.stringify(body);
    const out: JsonObject = { 'apiCode': path, 'appId': config.app_id, 'body': plain, 'randomstr': nonce, 'transationid': config.app_id + time + suffix, 'timestamp': Date.now().toString() };
    let canonical = ''; Object.keys(out).sort().forEach((key: string) => { canonical += key + '=' + str(out[key]).trim() + '&'; });
    out['sign'] = C.base64(await StspCrypto.digest('SHA256', canonical + 'secretKey=' + config.app_secret)).toUpperCase();
    out['body'] = C.base64(aesKey === undefined ? await StspCrypto.rsa(C.bytes(plain), config.public_key_base64, false) : await StspCrypto.aes(C.bytes(plain), aesKey, false));
    return out;
  }
  static async response(value: JsonObject, config: StspConfig, aesKey?: string): Promise<JsonObject> {
    if (str(value['status']) !== 'SUCCEED' || str(value['errorCode']) !== '200') { throw new StspError(str(value['errorCode']), str(value['errorMessage']), str(value['extMessage'])); }
    if (typeof value['body'] !== 'string' || !str(value['body'])) { throw new CheryError('protocol'); }
    const encoded = str(value['body']).replace(/[\r\n\t ]/g, '');
    if (!encoded || encoded.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) { throw new CheryError('protocol'); }
    const encrypted = C.decode(encoded);
    const bytes = aesKey === undefined ? await StspCrypto.rsa(encrypted, config.public_key_base64, true) : await StspCrypto.aes(encrypted, aesKey, true);
    try { return object(JSON.parse(new util.TextDecoder().decodeWithStream(bytes)) as Object); } catch (_) { throw new CheryError('protocol'); }
  }
}
