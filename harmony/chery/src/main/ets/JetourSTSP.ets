import { systemDateTime } from '@kit.BasicServicesKit';
import { util } from '@kit.ArkTS';
import { STSPFeatures } from './STSPFeatures';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { ProtocolCrypto as C, JsonObject, CheryError, HTTPTransport, NativeHTTPTransport, CommandTicket, CommandResult, str, object } from './Protocol';
import { StspConfig, StspCrypto } from './STSP';
import { ControlCatalog } from './ControlCatalog';
import { NTSPControlValidation } from './NTSPControlValidation';

/** A business rejection from the separate Jetour NTSP service. */
export class JetourNTSPError extends CheryError {
  serverMessage: string;
  constructor(code: string, serverMessage: string) { super('business', code); this.serverMessage = serverMessage; }
}

/** Jetour account adapter with platform-dispatched reads and STSP controls. */
export class JetourSTSPClient {
  private config: StspConfig;
  private sdkToken: string;
  private deviceId: string;
  private transport: HTTPTransport;
  private timeout: number;
  private auth: JsonObject = {};
  private active: boolean = false;
  private pcodeToken: string = '';
  private ntspCredential: string = '';
  private ntspCredentialUntil: number = 0;
  private ntspCredentialReusable: boolean = false;
  private ntspCredentialRevision: number = 0;
  private ntspSequence: number = 0;
  private statePaths: Map<string, string> = new Map();
  private static SCENES: string = '/app-vehicle/v1/appVehicle/getSceneControlTask';
  private static CONTROL: string = '/app-vehicle/v1/appVehicle/remoteControl';
  private static RESULT: string = '/app-vehicle/v1/appVehicle/remote/result';
  private static AUTH: string = '/app-vehicle/v1/appKey/sdkAuth';
  private static VEHICLES: string = '/app-btkey/v1/btKey/queryBindList';
  private static STATE: string = '/app-vehicle/v2/appVehicle/queryVehStatus';
  private static STATE_EV: string = '/app-vehicle/v2/appVehicle/queryVehStatusEV';
  private static STATE_SIGNALS: string[] = ['vehStatus','mileage','drivMileage','fuelLevel','soc','batteryCapacity',
    'electricEnduranceMileage','electricitySurplus','lfbfDoor','rhbfDoor','lrbfDoor','rrbfDoor','doorLock',
    'lockParameter','fortification','airCondSwitch','batteryVoltage'];
  private static stateHasData(raw: JsonObject): boolean {
    return JetourSTSPClient.STATE_SIGNALS.some((key: string) => {
      const v = raw[key];
      return typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v)) ||
        (typeof v === 'string' && v !== '' && v !== '0xFFFF');
    });
  }
  private static PERMISSIONS: string = '/app-vehicle/v1/appVehicle/getVehFuns';
  private static NTSP_STATE: string = '/asd/v1/rt/data';
  private static NTSP_FIND: string = '/asc/v1/vc/findCar';
  private static NTSP_LOCK: string = '/asc/v1/vc/lockControl';
  private static NTSP_RESULT: string = '/asd/v1/vehicle/control/result';
  private static NTSP_PUBLIC_KEY: string = '/asd/v1/password/getPublicKey';
  private static NTSP_PASSWORD: string = '/asd/v1/password/valid';
  private static NTSP_MAX_TTL: number = 604800000;

  constructor(config: StspConfig, sdkToken: string, deviceId: string,
    transport: HTTPTransport = new NativeHTTPTransport(), timeout: number = 20000, pcodeToken: string = '') {
    JetourSTSPClient.credentials(sdkToken, deviceId);
    if (!Number.isFinite(timeout) || timeout <= 0 || timeout > 120000) { throw new CheryError('invalidInput'); }
    if (pcodeToken && !/^[\x21-\x7e]{1,4096}$/.test(pcodeToken)) { throw new CheryError('invalidInput'); }
    this.config = StspConfig.fromJson(JSON.stringify(config));
    this.sdkToken = sdkToken; this.deviceId = deviceId; this.transport = transport; this.timeout = timeout;
    this.pcodeToken = pcodeToken;
  }
  /** Sets the login response pwdToken (BFG JWT) sent as the pcode_token header on controls. */
  setControlCredential(value: string): void {
    this.begin(); try {
    if (value && !/^[\x21-\x7e]{1,4096}$/.test(value)) { throw new CheryError('invalidInput'); }
    this.pcodeToken = value;
    } finally { this.active = false; }
  }
  private clearNTSPCredential(): void {
    this.ntspCredential = ''; this.ntspCredentialUntil = 0; this.ntspCredentialReusable = false; this.ntspCredentialRevision++;
  }
  private storeNTSPCredential(value: string, expiresInMs: number): void {
    if (typeof value !== 'string' || (value !== '' && !/^[\x21-\x7e]{1,4096}$/.test(value)) ||
      !Number.isInteger(expiresInMs) || expiresInMs < 0 || expiresInMs > JetourSTSPClient.NTSP_MAX_TTL) { throw new CheryError('invalidInput'); }
    this.clearNTSPCredential();
    if (value !== '') {
      this.ntspCredential = value; this.ntspCredentialReusable = expiresInMs > 0;
      this.ntspCredentialUntil = expiresInMs > 0 ? systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false) + expiresInMs : 0;
    }
  }
  /** Imports a normally verified opaque NTSP token. Zero TTL permits one dispatch only. */
  setNTSPControlCredential(value: string, expiresInMs: number = 0): void {
    this.begin(); try { this.storeNTSPCredential(value, expiresInMs); } finally { this.active = false; }
  }
  /** Retires derived secrets while leaving this client's credentials reusable. */
  close(): void {
    this.begin(); try { this.clearNTSPCredential(); this.auth = {}; this.pcodeToken = ''; this.statePaths.clear(); }
    finally { this.active = false; }
  }
  toString(): string { return 'JetourSTSPClient(<redacted>)'; }
  private static credentials(sdkToken: string, deviceId: string): void {
    if (!/^[\x21-\x7e]{1,8192}$/.test(sdkToken) || !/^[\x21-\x7e]{1,256}$/.test(deviceId)) { throw new CheryError('invalidInput'); }
  }
  private static vin(vin: string): void {
    if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(vin)) { throw new CheryError('invalidInput'); }
  }
  private static identifier(value: Object | null | undefined): string {
    if (typeof value === 'string' && value.length > 0 && value.length <= 256 && !/[\u0000-\u0020\u007f]/.test(value)) { return value; }
    if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) { return value.toString(); }
    throw new CheryError('protocol');
  }
  private begin(): void { if (this.active) { throw new CheryError('busy'); } this.active = true; }
  /** Updating either identity component retires all derived session state. No HTTP is sent. */
  updateCredentials(sdkToken: string, deviceId: string): void {
    this.begin(); try {
      JetourSTSPClient.credentials(sdkToken, deviceId);
      if (sdkToken !== this.sdkToken || deviceId !== this.deviceId) { this.auth = {}; this.statePaths.clear(); this.pcodeToken = ''; this.clearNTSPCredential(); }
      this.sdkToken = sdkToken; this.deviceId = deviceId;
    } finally { this.active = false; }
  }
  private async envelope(path: string, body: JsonObject, aesKey?: string): Promise<JsonObject> {
    const date = new Date(); const p = (n: number): string => n.toString().padStart(2, '0');
    const time = date.getFullYear().toString() + p(date.getMonth() + 1) + p(date.getDate()) + p(date.getHours()) + p(date.getMinutes()) + p(date.getSeconds());
    const bytes = (await cryptoFramework.createRandom().generateRandom(24)).data;
    let nonce = ''; let suffix = '';
    for (let i = 0; i < 16; i++) { nonce += bytes[i].toString(16).padStart(2, '0'); }
    for (let i = 16; i < 24; i++) { suffix += (bytes[i] % 10).toString(); }
    const plain = JSON.stringify(body);
    const result: JsonObject = { 'apiCode': path, 'appId': this.config.app_id, 'body': plain,
      'randomstr': nonce, 'transationid': this.config.app_id + time + suffix, 'timestamp': Date.now().toString() };
    let canonical = '';
    Object.keys(result).sort().forEach((key: string) => { canonical += key + '=' + str(result[key]).trim() + '&'; });
    result['sign'] = C.base64(await StspCrypto.digest('SHA256', canonical + 'secretKey=' + this.config.app_secret)).toUpperCase();
    result['body'] = C.base64(aesKey === undefined ? await StspCrypto.rsa(C.bytes(plain), this.config.public_key_base64, false) : await StspCrypto.aes(C.bytes(plain), aesKey, false));
    return result;
  }
  private async request(path: string, body: JsonObject, aesKey?: string, beforeSend?: () => void, timeout: number = this.timeout): Promise<JsonObject> {
    if (![JetourSTSPClient.AUTH, JetourSTSPClient.VEHICLES, JetourSTSPClient.STATE, JetourSTSPClient.STATE_EV, JetourSTSPClient.PERMISSIONS, JetourSTSPClient.SCENES, JetourSTSPClient.CONTROL, JetourSTSPClient.RESULT].includes(path)) { throw new CheryError('unsupported'); }
    if ([JetourSTSPClient.SCENES, JetourSTSPClient.CONTROL, JetourSTSPClient.RESULT].includes(path) && aesKey === undefined) { throw new CheryError('authentication'); }
    const headers: Record<string, string> = { 'Content-Type': 'application/json; charset=utf-8',
      'User-Agent': 'okhttp/4.12.0', 'Access_token': this.sdkToken, 'tenantId': 'jetour',
      'channelCode': 'jetour', 'channel_code': 'jetour', 'X-BIZ-BRAND': 'jetour' };
    if (path === JetourSTSPClient.CONTROL && this.pcodeToken !== '') { headers['pcode_token'] = this.pcodeToken; }
    const wire = await this.envelope(path, body, aesKey);
    if (beforeSend !== undefined) { beforeSend(); }
    const response = await this.transport.request('POST', this.config.base_url.replace(/\/+$/, '') + path, headers, JSON.stringify(wire), Math.min(this.timeout, timeout));
    if (response.status === 401) { this.clearNTSPCredential(); }
    if (response.status !== 200) { throw new CheryError(response.status === 401 ? 'authentication' : 'http', response.status.toString()); }
    if (response.body.length > 2 * 1024 * 1024) { throw new CheryError('protocol'); }
    let value: JsonObject;
    try { value = object(JSON.parse(response.body) as Object); } catch (_) { throw new CheryError('protocol'); }
    const apiCode = value['apiCode'];
    if (apiCode !== undefined && (typeof apiCode !== 'string' || (apiCode !== path && apiCode !== '/jetour.mychery.com:86' + path))) { throw new CheryError('protocol'); }
    try { return await StspCrypto.response(value, this.config, aesKey); }
    catch (error) { if (error instanceof CheryError) { throw error; } throw new CheryError('protocol'); }
  }
  static fromSession(config: StspConfig, session: JsonObject, transport: HTTPTransport = new NativeHTTPTransport(), timeout: number = 20000): JetourSTSPClient {
    if (session['version'] !== 1 || session['provider'] !== 'jetour' || typeof session['sdk_token'] !== 'string' || typeof session['device_id'] !== 'string') { throw new CheryError('invalidInput'); }
    const pwd = typeof session['pwd_token'] === 'string' ? session['pwd_token'] as string
      : (typeof session['pcode_token'] === 'string' ? session['pcode_token'] as string : '');
    return new JetourSTSPClient(config, session['sdk_token'] as string, session['device_id'] as string, transport, timeout, pwd);
  }
  private async readVehicle(path: string, vin: string, extra: JsonObject = {}, timeout: number = this.timeout): Promise<JsonObject> {
    await this.requireSTSPVehicle(vin);
    const body: JsonObject = { 'userId': this.auth['userId'], 'vin': vin };
    Object.keys(extra).forEach((key: string) => { body[key] = extra[key]; });
    const result = await this.request(path, body, str(this.auth['aesKey']), undefined, timeout);
    this.checkReturnedUser(result);
    if (result['vin'] !== undefined && result['vin'] !== vin) { throw new CheryError('protocol'); } return result;
  }
  async scenes(vin: string): Promise<JsonObject> {
    this.begin(); try { return await this.readVehicle(JetourSTSPClient.SCENES, vin); } finally { this.active = false; }
  }
  async submitControl(vin: string, action: string, params: JsonObject, modelCode: string, pcode: string = '', beforeSubmit?: (ticket: CommandTicket) => void): Promise<CommandTicket> {
    return this.submitCommand(vin, StspCrypto.controlCommand(action, params), modelCode, pcode, action, beforeSubmit);
  }
  async submitFeature(vin: string, feature: string, params: JsonObject, modelCode: string, pcode: string = '', beforeSubmit?: (ticket: CommandTicket) => void): Promise<CommandTicket> {
    return this.submitCommand(vin, STSPFeatures.command(feature, params), modelCode, pcode, feature, beforeSubmit);
  }
  async submitCommand(vin: string, command: JsonObject, modelCode: string, pcode: string = '', action: string = 'command', beforeSubmit?: (ticket: CommandTicket) => void): Promise<CommandTicket> {
    JetourSTSPClient.vin(vin);
    if (!/^[\x21-\x7e]{1,128}$/.test(modelCode) || typeof pcode !== 'string' || pcode.length > 256 || !/^[\x21-\x7e]{1,128}$/.test(action)) { throw new CheryError('invalidInput'); }
    const copy = StspCrypto.validateCommand(command); if (JSON.stringify(copy).length > 16384) { throw new CheryError('invalidInput'); }
    this.begin(); try {
      await this.requireSTSPVehicle(vin);
      const pending = new CommandTicket(vin, '', 'jetour:' + action, false, 2); let sent = false;
      const mark = (): void => { if (beforeSubmit !== undefined) { beforeSubmit(new CommandTicket(vin, '', 'jetour:' + action, false, 2)); } sent = true; };
      try {
        const result = await this.request(JetourSTSPClient.CONTROL, { 'userId': this.auth['userId'], 'vin': vin, 'modelCode': modelCode, 'pcode': pcode, 'command': copy }, str(this.auth['aesKey']), mark);
        this.checkReturnedUser(result);
        if (typeof result['sendId'] !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(result['sendId'] as string) || result['sendId'] === '0') { throw new CheryError('protocol'); }
        return new CommandTicket(vin, result['sendId'] as string, pending.action, true, 2);
      } catch (e) { const error = e as CheryError; if (sent && error.kind !== 'business') { throw new CheryError('uncertain', '', pending); } throw error; }
    } finally { this.active = false; }
  }
  private async receipt(ticket: CommandTicket, timeout: number = this.timeout): Promise<CommandResult> {
    if (ticket.platform === 0) { return await this.ntspReceipt(ticket, timeout); }
    if (ticket.platform !== 2 || !ticket.action.startsWith('jetour:') || !/^[\x21-\x7e]{1,256}$/.test(ticket.seq) || ticket.seq === '0') { throw new CheryError('invalidInput'); }
    const result = await this.readVehicle(JetourSTSPClient.RESULT, ticket.vin, { 'sendId': ticket.seq }, timeout);
    if (result['sendId'] !== ticket.seq || typeof result['status'] !== 'string' || !str(result['status'])) { throw new CheryError('protocol'); }
    const status = str(result['status']); const message = str(result['failedReason']);
    if (['CMD_SUCCEED','CMD_START_SUCCEED'].includes(status)) { return new CommandResult('success', status, [], message); }
    if (status === 'CMD_PROCESSING') { return new CommandResult('pending', status, [], message); }
    return new CommandResult('failed', status, message ? [message] : [], message);
  }
  async commandResult(ticket: CommandTicket): Promise<CommandResult> { this.begin(); try { return await this.receipt(ticket); } finally { this.active = false; } }
  async waitForCommand(ticket: CommandTicket, timeout: number = 50000, interval: number = 3000): Promise<CommandResult> {
    if (!Number.isFinite(timeout) || timeout <= 0 || timeout > 600000 || !Number.isFinite(interval) || interval <= 0 || interval > 60000) { throw new CheryError('invalidInput'); }
    this.begin(); try {
      const deadline = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false) + timeout;
      while (true) {
        let remaining = deadline - systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false);
        if (remaining <= 0) { throw new CheryError('timeout', '', ticket); }
        const result = await this.receipt(ticket, remaining); remaining = deadline - systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false);
        if (remaining <= 0) { throw new CheryError('timeout', '', ticket); }
        if (result.status === 'success' || result.status === 'failed') { return result; }
        await new Promise<void>((resolve: () => void) => { setTimeout(resolve, Math.min(interval, remaining)); });
      }
    } finally { this.active = false; }
  }
  private async ensureAuth(): Promise<void> {
    if (Object.keys(this.auth).length !== 0) { return; }
    const hash = await StspCrypto.digest('MD5', this.deviceId); let phoneSn = '';
    hash.forEach((b: number) => { phoneSn += b.toString(16).padStart(2, '0'); });
    const auth = await this.request(JetourSTSPClient.AUTH, { 'userId': '', 'phoneSn': phoneSn,
      'osType': 'ANDROID', 'osVersion': '33', 'deviceToken': '' });
    const user = JetourSTSPClient.identifier(auth['userId']); const key = auth['aesKey'];
    if (typeof key !== 'string' || key.length === 0 || key.length > 4096 || /[\u0000-\u001f\u007f]/.test(key)) { throw new CheryError('protocol'); }
    this.auth = { 'userId': user, 'aesKey': key };
  }
  /** Returns only the authenticated user ID; session keys are not exported. */
  async authenticate(): Promise<string> {
    this.begin(); try { await this.ensureAuth(); return str(this.auth['userId']); }
    finally { this.active = false; }
  }
  private checkReturnedUser(value: JsonObject): void {
    if (value['userId'] !== undefined && JetourSTSPClient.identifier(value['userId']) !== str(this.auth['userId'])) { throw new CheryError('protocol'); }
  }
  private async loadVehicles(): Promise<JsonObject[]> {
    await this.ensureAuth();
    const payload = await this.request(JetourSTSPClient.VEHICLES,
      { 'brandCode': 'JETOUR', 'userId': this.auth['userId'] }, str(this.auth['aesKey']));
    this.checkReturnedUser(payload);
    return JetourSTSPClient.mergeVehicles(payload);
  }
  static mergeVehicles(payload: JsonObject): JsonObject[] {
    const groups: string[] = ['bindDtos', 'grantDtos']; const labels: string[] = ['bound', 'granted'];
    const out: JsonObject[] = []; const indexes: Record<string, number> = {}; let count = 0;
    groups.forEach((group: string, groupIndex: number) => {
      const rows = payload[group]; if (!Array.isArray(rows)) { throw new CheryError('protocol'); }
      const seen: string[] = [];
      (rows as Object[]).forEach((item: Object) => {
        count++; if (count > 4096) { throw new CheryError('protocol'); }
        const row = object(item); const vin = row['vin'];
        if (typeof vin !== 'string') { throw new CheryError('protocol'); }
        try { JetourSTSPClient.vin(vin); } catch (_) { throw new CheryError('protocol'); }
        if (seen.includes(vin)) { throw new CheryError('protocol'); } seen.push(vin);
        const index = indexes[vin];
        if (index !== undefined) {
          const sources = out[index]['jetourListSources'] as string[]; sources.push(labels[groupIndex]);
        } else {
          const copy = object(JSON.parse(JSON.stringify(row)) as Object);
          copy['jetourListSources'] = [labels[groupIndex]]; indexes[vin] = out.length; out.push(copy);
        }
      });
    });
    return out;
  }
  async vehicles(): Promise<JsonObject[]> {
    this.begin(); try { return await this.loadVehicles(); } finally { this.active = false; }
  }
  private async requireVehicle(vin: string): Promise<JsonObject> {
    JetourSTSPClient.vin(vin);
    const rows = await this.loadVehicles();
    for (let i = 0; i < rows.length; i++) { if (rows[i]['vin'] === vin) { return rows[i]; } }
    throw new CheryError('authentication', 'vehicleNotAuthorized');
  }
  private static platform(vehicle: JsonObject): number {
    const platform = vehicle['platform'];
    if (platform === 0 || platform === '0') { return 0; }
    if (platform === 2 || platform === '2' || platform === undefined || platform === null) { return 2; }
    throw new CheryError('unsupported', 'jetourPlatformUnsupported');
  }
  private async requireSTSPVehicle(vin: string): Promise<void> {
    if (JetourSTSPClient.platform(await this.requireVehicle(vin)) !== 2) { throw new CheryError('unsupported', 'jetourNTSPControlUnsupported'); }
  }
  private async requireNTSPVehicle(vin: string): Promise<void> {
    if (JetourSTSPClient.platform(await this.requireVehicle(vin)) !== 0) { throw new CheryError('unsupported', 'jetourNTSPVehicleRequired'); }
  }
  private async ntspRequest(path: string, body: JsonObject, accepted: string[] = ['000000'], credential: string = '', beforeSend?: () => void,
    timeout: number = this.timeout): Promise<Object | null> {
    const paths = ControlCatalog.paths(); const controls: string[] = Object.keys(paths).map((action: string): string => paths[action]);
    if (![JetourSTSPClient.NTSP_STATE, JetourSTSPClient.NTSP_RESULT, JetourSTSPClient.NTSP_PUBLIC_KEY,
      JetourSTSPClient.NTSP_PASSWORD, ...controls].includes(path) || (credential !== '' && !controls.includes(path))) { throw new CheryError('unsupported'); }
    const profile = this.config.jetour_ntsp;
    if (profile === undefined) { throw new CheryError('unsupported', 'jetourNTSPConfigurationRequired'); }
    profile.validate();
    const timestamp = Date.now().toString();
    const nonce = util.generateRandomUUID(true).replace(/-/g, '');
    const headers: Record<string, string> = { 'Content-Type': 'application/json', 'userId': str(this.auth['userId']),
      'Authorization': this.sdkToken, 'x-App-Id': profile.brand, 'x-App-Sys': 'Android', 'x-App-Sys-Version': '33',
      'x-Mobile-Model': 'CheryVehicleSDK', 'timestamp': timestamp, 'nonce': nonce,
      'sign': await C.sign(body, profile.app_secret, nonce, timestamp, profile.brand) };
    if (credential !== '') { headers['x-Rc-Pwd'] = credential; }
    const wire = JSON.stringify(body);
    if (beforeSend !== undefined) { beforeSend(); }
    const response = await this.transport.request('POST', profile.base_url.replace(/\/+$/, '') + path,
      headers, wire, Math.min(this.timeout, timeout));
    if (response.status === 401) { this.clearNTSPCredential(); }
    if (response.status !== 200) { throw new CheryError(response.status === 401 ? 'authentication' : 'http', response.status.toString()); }
    if (C.bytes(response.body).length > 1024 * 1024) { throw new CheryError('protocol'); }
    let value: JsonObject;
    try { value = object(JSON.parse(response.body) as Object); } catch (_) { throw new CheryError('protocol'); }
    if (value['code'] === undefined || value['code'] === null || value['code'] === '' ||
      (typeof value['code'] !== 'string' && typeof value['code'] !== 'number')) { throw new CheryError('protocol'); }
    if (!accepted.some((code: string) => value['code'] === code)) {
      const fields: string[] = ['message', 'msg', 'description']; let serverMessage = '';
      for (let i = 0; i < fields.length; i++) {
        const field = value[fields[i]];
        if (typeof field === 'string' && field.length > 0) { serverMessage = field; break; }
      }
      throw new JetourNTSPError(str(value['code']), serverMessage);
    }
    return value['body'] ?? null;
  }
  private static ntspObject(value: Object | null): JsonObject {
    try { return typeof value === 'string' ? object(JSON.parse(value) as Object) : object(value); }
    catch (_) { throw new CheryError('protocol'); }
  }
  private async ntspState(vin: string): Promise<JsonObject> {
    const state = JetourSTSPClient.ntspObject(await this.ntspRequest(JetourSTSPClient.NTSP_STATE, { 'vin': vin }));
    if (state['vin'] !== vin) { throw new CheryError('protocol'); }
    return state;
  }
  private requireNTSPCredential(): string {
    if (this.ntspCredentialReusable && systemDateTime.getUptime(systemDateTime.TimeType.STARTUP, false) >= this.ntspCredentialUntil) {
      this.clearNTSPCredential();
    }
    if (this.ntspCredential === '') { throw new CheryError('authentication', 'ntspControlCredentialRequired'); }
    return this.ntspCredential;
  }
  private static ntspTTL(value: Object | null | undefined): number {
    let ttl = 0;
    if (typeof value === 'number') { ttl = value; }
    else if (typeof value === 'string' && /^[0-9]+$/.test(value)) { ttl = Number(value); }
    return Number.isInteger(ttl) && ttl > 0 && ttl <= JetourSTSPClient.NTSP_MAX_TTL ? ttl : 0;
  }
  private static derPart(data: Uint8Array, offset: number, tag: number): number[] {
    if (offset < 0 || offset + 2 > data.length || data[offset] !== tag) { throw new CheryError('protocol'); }
    let start = offset + 2; let size = data[offset + 1];
    if (size >= 128) {
      const count = size & 127;
      if (count === 0 || count > 3 || start + count > data.length || data[start] === 0) { throw new CheryError('protocol'); }
      size = 0;
      for (let i = 0; i < count; i++) { size = size * 256 + data[start + i]; }
      if (size < 128) { throw new CheryError('protocol'); }
      start += count;
    }
    if (start + size > data.length) { throw new CheryError('protocol'); }
    return [start, start + size];
  }
  /** Validates RSA SubjectPublicKeyInfo and chooses the native cipher from its actual modulus. */
  private static async encryptNTSPPassword(password: string, encoded: string): Promise<string> {
    try {
      if (!encoded || encoded.length > 4096 || encoded.length % 4 !== 0 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) { throw new CheryError('protocol'); }
      const data = C.decode(encoded);
      if (C.base64(data) !== encoded) { throw new CheryError('protocol'); }
      const outer = JetourSTSPClient.derPart(data, 0, 48);
      const algorithm = JetourSTSPClient.derPart(data, outer[0], 48);
      const oid: number[] = [6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1];
      const algorithmSize = algorithm[1] - algorithm[0];
      if (outer[1] !== data.length || (algorithmSize !== 11 && algorithmSize !== 13) ||
        oid.some((value: number, index: number) => data[algorithm[0] + index] !== value) ||
        (algorithmSize === 13 && (data[algorithm[0] + 11] !== 5 || data[algorithm[0] + 12] !== 0))) { throw new CheryError('protocol'); }
      const bits = JetourSTSPClient.derPart(data, algorithm[1], 3);
      if (bits[1] !== outer[1] || data[bits[0]] !== 0) { throw new CheryError('protocol'); }
      const rsa = JetourSTSPClient.derPart(data, bits[0] + 1, 48);
      const modulus = JetourSTSPClient.derPart(data, rsa[0], 2);
      const exponent = JetourSTSPClient.derPart(data, modulus[1], 2);
      if (rsa[1] !== bits[1] || exponent[1] !== rsa[1]) { throw new CheryError('protocol'); }
      let start = modulus[0];
      if (data[start] === 0) { start++; if (data[start] < 128) { throw new CheryError('protocol'); } }
      else if (data[start] >= 128) { throw new CheryError('protocol'); }
      const keyBits = (modulus[1] - start - 1) * 8 + data[start].toString(2).length;
      if (keyBits < 2048 || keyBits > 4096) { throw new CheryError('protocol'); }
      const pair = await cryptoFramework.createAsyKeyGenerator('RSA' + keyBits.toString()).convertKey({ data }, null);
      const cipher = cryptoFramework.createCipher('RSA' + keyBits.toString() + '|PKCS1');
      await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, pair.pubKey, null);
      return C.base64((await cipher.doFinal({ data: C.bytes(password) })).data);
    } catch (_) { throw new CheryError('protocol'); }
  }
  /** Normal RSA PIN verification; neither the PIN nor the returned opaque token is exported. */
  async verifyNTSPControlPassword(vin: string, password: string): Promise<JsonObject> {
    JetourSTSPClient.vin(vin);
    if (typeof password !== 'string' || !/^[\x21-\x7e]{1,64}$/.test(password)) { throw new CheryError('invalidInput'); }
    this.begin(); try {
      this.clearNTSPCredential();
      await this.requireNTSPVehicle(vin);
      const key = JetourSTSPClient.ntspObject(await this.ntspRequest(JetourSTSPClient.NTSP_PUBLIC_KEY, { 'channelCode': 'jetour' }));
      if (typeof key['publicKey'] !== 'string') { throw new CheryError('protocol'); }
      const encrypted = await JetourSTSPClient.encryptNTSPPassword(password, key['publicKey'] as string);
      const result = JetourSTSPClient.ntspObject(await this.ntspRequest(JetourSTSPClient.NTSP_PASSWORD,
        { 'tid': this.auth['userId'], 'channelCode': 'jetour', 'password': encrypted, 'type': 0 }));
      if (typeof result['jtwToken'] !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(result['jtwToken'] as string)) { throw new CheryError('protocol'); }
      const ttl = JetourSTSPClient.ntspTTL(result['expiresIn']);
      this.storeNTSPCredential(result['jtwToken'] as string, ttl);
      return { 'cache_expires_in_ms': ttl, 'reusable': ttl > 0 };
    } finally { this.active = false; }
  }
  /** Sends only the three evidenced NTSP actions. No arbitrary request body is accepted. */
  async submitNTSPControl(vin: string, action: string, beforeSubmit?: (ticket: CommandTicket) => void): Promise<CommandTicket> {
    JetourSTSPClient.vin(vin);
    if (!['find_car', 'lock', 'unlock'].includes(action)) { throw new CheryError('unsupported'); }
    const params: JsonObject = action === 'find_car' ? { 'controlType': 1 } : { 'lockType': action === 'lock' ? '0' : '1' };
    return this.sendNTSPCommand(vin, action, action === 'find_car' ? JetourSTSPClient.NTSP_FIND : JetourSTSPClient.NTSP_LOCK, params, beforeSubmit);
  }
  /** Prepares any known catalog action without inferring vehicle capability or permissions. */
  async submitNTSPCommand(vin: string, action: string, params: JsonObject, beforeSubmit?: (ticket: CommandTicket) => void): Promise<CommandTicket> {
    JetourSTSPClient.vin(vin);
    const paths = ControlCatalog.paths();
    if (!Object.keys(paths).includes(action)) { throw new CheryError('unsupported'); }
    if (params === null || typeof params !== 'object' || Array.isArray(params)) { throw new CheryError('invalidInput'); }
    const copy = ControlCatalog.prepare(action, params); NTSPControlValidation.validate(action, copy);
    return this.sendNTSPCommand(vin, action, paths[action], copy, beforeSubmit);
  }
  private async sendNTSPCommand(vin: string, action: string, path: string, params: JsonObject,
    beforeSubmit?: (ticket: CommandTicket) => void): Promise<CommandTicket> {
    this.begin(); try {
      await this.requireNTSPVehicle(vin);
      const credential = this.requireNTSPCredential(); const revision = this.ntspCredentialRevision;
      const token = this.sdkToken; const device = this.deviceId; const user = this.auth['userId'];
      this.ntspSequence = Math.max(Date.now(), this.ntspSequence + 1);
      const seq = vin + '-' + this.ntspSequence.toString();
      const pending = new CommandTicket(vin, seq, 'jetour-ntsp:' + action, false, 0);
      const body: JsonObject = { 'vin': vin, 'clientType': 1, 'seq': seq };
      Object.keys(params).forEach((key: string) => { body[key] = params[key]; });
      let sent = false;
      const mark = (): void => {
        if (beforeSubmit !== undefined) { beforeSubmit(new CommandTicket(vin, seq, pending.action, false, 0)); }
        if (this.sdkToken !== token || this.deviceId !== device || this.auth['userId'] !== user ||
          this.ntspCredentialRevision !== revision || this.requireNTSPCredential() !== credential) { throw new CheryError('authentication', 'ntspControlCredentialChanged'); }
        if (!this.ntspCredentialReusable) { this.clearNTSPCredential(); }
        sent = true;
      };
      try {
        await this.ntspRequest(path, body, ['A00079', '000000'], credential, mark);
        return new CommandTicket(vin, seq, pending.action, true, 0);
      } catch (error) {
        if (sent && (!(error instanceof CheryError) || error.kind === 'transport' || error.kind === 'protocol')) { throw new CheryError('uncertain', '', pending); }
        if (error instanceof Error) { throw error; }
        throw new CheryError('protocol');
      }
    } finally { this.active = false; }
  }
  private async ntspReceipt(ticket: CommandTicket, timeout: number): Promise<CommandResult> {
    JetourSTSPClient.vin(ticket.vin);
    const prefix = 'jetour-ntsp:';
    const action = typeof ticket.action === 'string' && ticket.action.startsWith(prefix) ? ticket.action.substring(prefix.length) : '';
    if ((!['find_car', 'lock', 'unlock'].includes(action) && !Object.keys(ControlCatalog.paths()).includes(action)) ||
      typeof ticket.seq !== 'string' || ticket.seq.length > 64 || !ticket.seq.startsWith(ticket.vin + '-') ||
      !/^[0-9]+$/.test(ticket.seq.substring(ticket.vin.length + 1))) { throw new CheryError('unsupported', 'invalidNTSPTicket'); }
    await this.requireNTSPVehicle(ticket.vin);
    const raw = await this.ntspRequest(JetourSTSPClient.NTSP_RESULT, { 'vin': ticket.vin, 'seq': ticket.seq }, ['000000'], '', undefined, timeout);
    if (raw === null || raw === '') { return new CommandResult('pending'); }
    const body = JetourSTSPClient.ntspObject(raw);
    if (body['content'] === undefined || body['content'] === null) { return new CommandResult('pending'); }
    const content = object(body['content']);
    if (content['vin'] !== undefined && content['vin'] !== ticket.vin) { throw new CheryError('protocol'); }
    const data: JsonObject | undefined = content['data'] === undefined || content['data'] === null ? undefined : object(content['data']);
    if (data !== undefined && data['seq'] !== undefined && data['seq'] !== ticket.seq) { throw new CheryError('protocol'); }
    if (str(content['serviceType']) === '5A02') { return new CommandResult('pending'); }
    if (data === undefined || data['seq'] === undefined) { return new CommandResult('pending'); }
    const result = str(data['result']); const reasons: Object[] = Array.isArray(data['reason']) ? data['reason'] as Object[] : [];
    const status = ['1', '3', '4', '6'].includes(result) ? 'failed' : result === '5' || (result === '2' && str(data['hasAsy']) === '1') ? 'intermediate'
      : result === '2' ? 'success' : 'pending';
    const parsed = new CommandResult(status, result, reasons);
    parsed.result_code = result; parsed.result_time = str(data['resultTime']);
    return parsed;
  }
  /** ev: undefined=auto (fuel first, EV fallback, cached per VIN), true=EV, false=fuel. */
  async state(vin: string, ev?: boolean): Promise<JsonObject> {
    this.begin(); try {
      const vehicle = await this.requireVehicle(vin);
      if (JetourSTSPClient.platform(vehicle) === 0) { return await this.ntspState(vin); }
      const paths: string[] = ev === true ? [JetourSTSPClient.STATE_EV]
        : ev === false ? [JetourSTSPClient.STATE]
        : this.statePaths.has(vin) ? [this.statePaths.get(vin)!, this.statePaths.get(vin) === JetourSTSPClient.STATE ? JetourSTSPClient.STATE_EV : JetourSTSPClient.STATE]
        : [JetourSTSPClient.STATE, JetourSTSPClient.STATE_EV];
      let empty: JsonObject | undefined = undefined;
      let raw: JsonObject = {};
      for (let i = 0; i < paths.length; i++) {
        const path = paths[i];
        const value = await this.request(path, { 'userId': this.auth['userId'], 'vin': vin }, str(this.auth['aesKey']));
        this.checkReturnedUser(value);
        if (Object.keys(value).includes('vin') && value['vin'] !== vin) { throw new CheryError('protocol'); }
        if (ev === undefined && !JetourSTSPClient.stateHasData(value)) { this.statePaths.delete(vin); empty = value; continue; }
        raw = value;
        if (ev === undefined) { this.statePaths.set(vin, path); }
        break;
      }
      if (Object.keys(raw).length === 0) { raw = empty ?? {}; }
      return normalizeJetourSTSPState(raw);
    } finally { this.active = false; }
  }
  async permissions(vin: string): Promise<JsonObject> {
    this.begin(); try {
      await this.requireSTSPVehicle(vin);
      const raw = await this.request(JetourSTSPClient.PERMISSIONS, { 'userId': this.auth['userId'], 'vin': vin }, str(this.auth['aesKey']));
      this.checkReturnedUser(raw);
      if (raw['vin'] !== undefined && raw['vin'] !== vin) { throw new CheryError('protocol'); }
      return raw;
    } finally { this.active = false; }
  }
}

/** Pure snapshot interpretation from the Jetour contract, not Chery doorLock enums. */
export function normalizeJetourSTSPState(raw: JsonObject): JsonObject {
  const copy = object(JSON.parse(JSON.stringify(raw)) as Object); const out: JsonObject = {};
  Object.keys(copy).forEach((key: string) => { if (key !== 'latitude' && key !== 'longitude') { out[key] = copy[key]; } });
  if (copy['doorLock'] !== undefined) { out['stspRawDoorLock'] = copy['doorLock']; }
  const fort = copy['fortification'];
  if (copy['lockParameter'] !== true && copy['lockParameter'] !== false && (fort === '0' || fort === 0 || fort === '1' || fort === 1)) {
    out['stspRawFortification'] = fort;
  }
  out['doorLock'] = copy['lockParameter'] === true ? '0' : copy['lockParameter'] === false ? '1'
    : fort === '0' || fort === 0 ? '0' : fort === '1' || fort === 1 ? '1' : '0xFFFF';
  const doors: Record<string, string> = { 'lfbfDoor': 'frontLeftDoor', 'rhbfDoor': 'frontRightDoor', 'lrbfDoor': 'backLeftDoor', 'rrbfDoor': 'backRightDoor' };
  Object.keys(doors).forEach((key: string) => {
    const value = copy[key];
    out[doors[key]] = value === '0' || value === '1' || (typeof value === 'number' && (value === 0 || value === 1)) ? value : '0xFFFF';
  });
  if (copy['trunkDoor'] !== undefined) {
    out['stspRawTrunkDoor'] = copy['trunkDoor'];
    out['trunkDoor'] = copy['trunkDoor'] === '1' || copy['trunkDoor'] === 1 ? '1' : copy['trunkDoor'] === '2' || copy['trunkDoor'] === 2 ? '0'
      : copy['trunkDoor'] === '0' || copy['trunkDoor'] === 0 ? '0' : '0xFFFF';
  }
  if (copy['soc'] !== undefined) { out['electricitySurplus'] = copy['soc']; }
  if (copy['electricEnduranceMileage'] !== undefined) { out['electricitymileage'] = copy['electricEnduranceMileage']; }
  if (copy['latitude'] !== undefined) { out['lat'] = copy['latitude']; }
  if (copy['longitude'] !== undefined) { out['lon'] = copy['longitude']; }
  return out;
}
