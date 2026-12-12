// Runs actual ArkTS source after TS transpilation with a local crypto provider shim.
// No native HarmonyOS provider, live network, real account or vehicle is used.
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, createHash, createHmac, privateDecrypt, privateEncrypt, generateKeyPairSync, constants } from 'node:crypto';

const require = createRequire(import.meta.url);
const ts = require(process.env.CHERY_TYPESCRIPT_PATH || 'typescript');
const sourceRoot = new URL('../chery/src/main/ets/', import.meta.url);
const dir = mkdtempSync(join(tmpdir(), 'jetour-arkts-readonly-'));
const vector = JSON.parse(readFileSync(new URL('../../protocol/jetour_stsp_vectors.json', import.meta.url), 'utf8'));
const ntspVector = JSON.parse(readFileSync(new URL('./jetour_ntsp_vectors.json', import.meta.url), 'utf8'));
let scenarios = 0;

try {
  // Reuse the established platform shim text without executing the broader suite.
  const prior = readFileSync(new URL('./contract.mjs', import.meta.url), 'utf8');
  const start = prior.indexOf('const adapter=`') + 'const adapter=`'.length;
  const end = prior.indexOf('\n`;', start);
  assert(start > 0 && end > start);
  writeFileSync(join(dir, 'adapter.mjs'), prior.slice(start, end));
  for (const name of ['Protocol', 'STSP', 'STSPFeatures', 'ControlCatalogData', 'ControlCatalog', 'NTSPControlValidation', 'JetourAccount', 'JetourSTSP']) {
    const source = readFileSync(new URL(name + '.ets', sourceRoot), 'utf8')
      .replace(/from '@kit\.[^']+'/g, "from './adapter.mjs'")
      .replace(/from '\.\/(Protocol|STSP|STSPFeatures|ControlCatalogData|ControlCatalog|NTSPControlValidation)'/g, "from './$1.mjs'");
    const result = ts.transpileModule(source, { reportDiagnostics: true,
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
    assert.equal((result.diagnostics || []).filter(d => d.category === ts.DiagnosticCategory.Error).length, 0, name);
    writeFileSync(join(dir, name + '.mjs'), result.outputText);
  }
  const { JetourSTSPClient, JetourNTSPError, normalizeJetourSTSPState } = await import('file://' + join(dir, 'JetourSTSP.mjs'));
  const { ProtocolCrypto: C, CommandTicket } = await import('file://' + join(dir, 'Protocol.mjs'));
  const { JetourAccountClient } = await import('file://' + join(dir, 'JetourAccount.mjs'));
  const { StspConfig, StspCrypto } = await import('file://' + join(dir, 'STSP.mjs'));
  const { ControlCatalog } = await import('file://' + join(dir, 'ControlCatalog.mjs'));

  for (const row of vector.crypto) {
    assert.equal(Buffer.from(await StspCrypto.digest('SHA256', row.canonical)).toString('base64').toUpperCase(), row.signature);
    assert.equal(Buffer.from(await StspCrypto.aesKey(row.aesKeyInput)).toString('hex'), row.sessionKeyHex);
    assert.equal(Buffer.from(await StspCrypto.aes(Buffer.from(row.plainJson), row.aesKeyInput, false)).toString('base64'), row.encryptedBody);
    assert.equal(Buffer.from(await StspCrypto.aes(Buffer.from(row.encryptedBody, 'base64'), row.aesKeyInput, true)).toString(), row.plainJson);
    scenarios++;
  }

  const beforeList = JSON.stringify(vector.vehicles.input);
  const merged = JetourSTSPClient.mergeVehicles(vector.vehicles.input);
  assert.deepEqual(merged.map(v => v.vin), vector.vehicles.expectedVINs);
  assert.deepEqual(merged.map(v => v.jetourListSources), vector.vehicles.sources);
  assert.equal(merged[0].modelCode, 'fixture-model');
  assert(!('nickname' in merged[0]));
  assert.equal(JSON.stringify(vector.vehicles.input), beforeList);
  for (const bad of [{ bindDtos: [], grantDtos: null }, { bindDtos: [{ vin: 'invalid' }], grantDtos: [] },
    { bindDtos: [vector.vehicles.input.bindDtos[0], vector.vehicles.input.bindDtos[0]], grantDtos: [] }]) {
    assert.throws(() => JetourSTSPClient.mergeVehicles(bad));
  }
  scenarios++;
  const beforeState = JSON.stringify(vector.state.input);
  for (const row of vector.normalizationCases) {
    const value=normalizeJetourSTSPState(row.input);
    for(const [key,expected] of Object.entries(row.expected))assert.deepEqual(value[key],expected,row.name+' '+key);
  }
  const normalized = normalizeJetourSTSPState(vector.state.input);
  for (const [key, value] of Object.entries(vector.state.expected)) assert.deepEqual(normalized[key], value, key);
  assert.equal(JSON.stringify(vector.state.input), beforeState);
  for (const value of [null, '1', 1, {}, true]) {
    assert.equal(normalizeJetourSTSPState({ lockParameter: value }).doorLock, value === true ? '0' : '0xFFFF');
  }
  assert.equal(normalizeJetourSTSPState({ lockParameter: false }).doorLock, '1');
  const emptyRaw = {};
  const emptyNormalized = normalizeJetourSTSPState(emptyRaw);
  for (const key of ['frontLeftDoor', 'frontRightDoor', 'backLeftDoor', 'backRightDoor']) assert.equal(emptyNormalized[key], '0xFFFF');
  assert(!('stspRawTrunkDoor' in emptyNormalized)); assert.deepEqual(emptyRaw, {});
  scenarios++;

  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const config = StspConfig.fromJson(JSON.stringify({ base_url: 'https://fixture.example', app_id: 'fixture-app',
    app_secret: 'fixture-only-key', public_key_base64: rsa.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), brand: 'chery' }));
  const vin = vector.vehicles.expectedVINs[0];
  const AUTH = '/app-vehicle/v1/appKey/sdkAuth';
  const LIST = '/app-btkey/v1/btKey/queryBindList';
  const STATE = '/app-vehicle/v2/appVehicle/queryVehStatus';
  const STATE_EV = '/app-vehicle/v2/appVehicle/queryVehStatusEV';
  const CONTROL = '/app-vehicle/v1/appVehicle/remoteControl';
  const RESULT = '/app-vehicle/v1/appVehicle/remote/result';
  const SCENES = '/app-vehicle/v1/appVehicle/getSceneControlTask';
  const PERMISSIONS = '/app-vehicle/v1/appVehicle/getVehFuns';
  const secretFor = token => 'fixture-server-key-' + token;
  const keyFor = secret => Buffer.from(createHash('md5').update(secret).digest('hex').slice(8, 24));
  function decryptAES(base64, secret) {
    const cipher = createDecipheriv('aes-128-ecb', keyFor(secret), null);
    return Buffer.concat([cipher.update(Buffer.from(base64, 'base64')), cipher.final()]).toString();
  }
  function unwrapRequest(base64, privateKey = rsa.privateKey) {
    const raw = privateDecrypt({ key: privateKey, padding: constants.RSA_NO_PADDING }, Buffer.from(base64, 'base64'));
    assert.equal(raw[0], 0); assert.equal(raw[1], 2);
    const end = raw.indexOf(0, 2); assert(end >= 10);
    return raw.subarray(end + 1).toString();
  }
  function response(value, route, token, auth = false) {
    const plain = Buffer.from(JSON.stringify(value));
    let bytes;
    if (auth) bytes = privateEncrypt({ key: rsa.privateKey, padding: constants.RSA_PKCS1_PADDING }, plain);
    else {
      const cipher = createCipheriv('aes-128-ecb', keyFor(secretFor(token)), null);
      bytes = Buffer.concat([cipher.update(plain), cipher.final()]);
    }
    return { status: 200, body: JSON.stringify({ apiCode: '/jetour.mychery.com:86' + route,
      status: 'SUCCEED', errorCode: '200', body: bytes.toString('base64') }) };
  }
  function server() {
    return {
      calls: [], list: structuredClone(vector.vehicles.input), userId: '', wrongVin: false, wrongRoute: false, failedCode: false, wrongUser: false, controls: 0, commandMode: '',
      async request(method, url, headers, body) {
        const route = new URL(url).pathname;
        this.calls.push({ method, url, route, headers, body });
        assert.equal(method, 'POST'); assert.equal(new URL(url).origin, 'https://fixture.example');
        for (const key of ['tenantId', 'channelCode', 'channel_code', 'X-BIZ-BRAND']) assert.equal(headers[key], 'jetour');
        const token = headers.Access_token;
        const wire = JSON.parse(body);
        assert.equal(wire.apiCode, route); assert.match(wire.randomstr, /^[a-f0-9]{32}$/);
        const plain = route === AUTH ? unwrapRequest(wire.body) : decryptAES(wire.body, secretFor(token));
        let canonical = '';
        for (const key of Object.keys(wire).filter(key => key !== 'sign').sort()) canonical += key + '=' + String(key === 'body' ? plain : wire[key]).trim() + '&';
        assert.equal(wire.sign, createHash('sha256').update(canonical + 'secretKey=fixture-only-key').digest('base64').toUpperCase());
        const input = JSON.parse(plain);
        if (route === AUTH) {
          assert.equal(input.userId, ''); assert.equal(input.phoneSn, createHash('md5').update(this.device || 'fixture-device').digest('hex'));
          assert.equal(input.osType, 'ANDROID'); assert.equal(input.osVersion, '33');
          return response({ userId: this.userId || 'fixture-user-' + token, aesKey: secretFor(token) }, route, token, true);
        }
        assert.equal(input.userId, this.userId || 'fixture-user-' + token);
        if (route === LIST) { assert.equal(input.brandCode, 'JETOUR'); return response(this.list, route, token); }
        assert.equal(input.vin, vin);
        let value;
        if (route === STATE || route === STATE_EV) value = this.stateByPath?.[route] ?? { ...vector.state.input, vin: this.wrongVin ? vector.vehicles.expectedVINs[1] : vin };
        else if (route === CONTROL) {
          this.controls++; assert.equal(input.modelCode,'fixture-model');
          if(this.commandMode==='password'){assert.equal(input.pcode,'654321');return {status:200,body:JSON.stringify({status:'FAILED',errorCode:'508',errorMessage:'车控密码错误'})}}
          if (this.commandMode === 'lost') throw new Error('synthetic interruption');
          value = {sendId:this.commandMode === 'bad-ack' ? '' : 'fixture-command'};
        } else if (route === RESULT) {
          value = {vin,sendId:this.commandMode === 'mismatch' ? 'other' : input.sendId,status:this.commandMode === 'failed' ? 'CMD_FAILED' : 'CMD_SUCCEED',failedReason:'synthetic refusal'};
        } else if (route === SCENES) value = {vin,tasks:[]};
        else { assert.equal(route, PERMISSIONS); value = { vin, funs: [{ cmdCode: '00714' }] }; }
        if (this.wrongUser) value.userId = 'another-user';
        if (this.failedCode) return { status: 200, body: JSON.stringify({ status: 'SUCCEED', errorCode: '616', body: '' }) };
        const result = response(value, route, token);
        if (this.wrongRoute) { const envelope = JSON.parse(result.body); envelope.apiCode = 'https://other.example' + route; result.body = JSON.stringify(envelope); }
        return result;
      }
    };
  }
  for(const row of vector.stateRoutingCases){
    const routeServer=server();const routeClient=new JetourSTSPClient(config,'token-one','fixture-device',routeServer);
    for(const step of row.steps){
      routeServer.stateByPath={[STATE]:step.general,[STATE_EV]:step.ev};
      const before=routeServer.calls.length;const value=await routeClient.state(vin);
      const actual=routeServer.calls.slice(before).filter(call=>call.route===STATE||call.route===STATE_EV).map(call=>call.route===STATE?'general':'ev');
      assert.deepEqual(actual,step.expectedPaths,row.name+' routes');
      for(const [key,expected]of Object.entries(step.expected))assert.deepEqual(value[key],expected,row.name+' '+key);
    }
    scenarios++;
  }
  const credentialServer=server();
  const credentialClient=JetourSTSPClient.fromSession(config,{version:1,provider:'jetour',sdk_token:'token-one',device_id:'fixture-device',pwd_token:'synthetic-control-A'},credentialServer);
  await credentialClient.state(vin);assert(credentialServer.calls.every(call=>!('pcode_token'in call.headers)));
  const submitCredential=async expected=>{await credentialClient.submitControl(vin,'lock',{lockType:'0'},'fixture-model');assert.equal(credentialServer.calls.at(-1).headers.pcode_token,expected)};
  await submitCredential('synthetic-control-A');
  credentialClient.updateCredentials('token-one','fixture-device');await submitCredential('synthetic-control-A');
  credentialClient.updateCredentials('token-two','fixture-device');await submitCredential(undefined);
  credentialClient.setControlCredential('synthetic-control-B');credentialClient.setControlCredential('');await submitCredential(undefined);
  credentialClient.setControlCredential('synthetic-control-B');credentialClient.updateCredentials('token-two','fixture-device-2');credentialServer.device='fixture-device-2';await submitCredential(undefined);
  scenarios++;
  const fake = server(); const client = new JetourSTSPClient(config, 'token-one', 'fixture-device', fake);
  config.base_url = 'https://mutated.invalid'; config.brand = 'mutated';
  assert.equal(await client.authenticate(), 'fixture-user-token-one');
  const state = await client.state(vin); assert.equal(state.doorLock, '0'); assert.equal(state.electricitySurplus, null);
  assert.deepEqual(await client.permissions(vin), { vin, funs: [{ cmdCode: '00714' }] });
  assert.equal(fake.calls.filter(call => call.route === AUTH).length, 1);
  assert.equal(fake.calls.filter(call => call.route === LIST).length, 2);
  assert(!client.toString().includes('token-one')); scenarios++;

  fake.list = { bindDtos: [], grantDtos: [] };
  const stateCount = fake.calls.filter(call => call.route === STATE).length;
  await assert.rejects(client.state(vin), error => error.kind === 'authentication');
  assert.equal(fake.calls.filter(call => call.route === STATE).length, stateCount);
  const count = fake.calls.length; await assert.rejects(client.state('invalid'), error => error.kind === 'invalidInput');
  assert.equal(fake.calls.length, count); scenarios++;

  fake.list = { bindDtos: [], grantDtos: [{ vin }] };
  assert.equal((await client.vehicles())[0].jetourListSources[0], 'granted');
  client.updateCredentials('token-two', 'fixture-device');
  assert.equal((await client.state(vin)).vin, vin);
  assert.equal(fake.calls.filter(call => call.route === AUTH).length, 2);
  client.updateCredentials('token-two', 'fixture-device-2'); fake.device = 'fixture-device-2';
  await client.authenticate(); assert.equal(fake.calls.filter(call => call.route === AUTH).length, 3); scenarios++;

  fake.wrongVin = true; await assert.rejects(client.state(vin), error => error.kind === 'protocol'); fake.wrongVin = false;
  fake.wrongRoute = true; await assert.rejects(client.state(vin), error => error.kind === 'protocol'); fake.wrongRoute = false;
  fake.failedCode = true; await assert.rejects(client.permissions(vin), error => error.kind === 'business' && error.code === '616'); fake.failedCode = false;
  fake.wrongUser = true;
  await assert.rejects(client.state(vin), error => error.kind === 'protocol');
  await assert.rejects(client.permissions(vin), error => error.kind === 'protocol');
  fake.wrongUser = false;
  scenarios++;

  const freshConfig = StspConfig.fromJson(JSON.stringify({ ...config, base_url: 'https://fixture.example' }));
  let failures = 0;
  const noRetry = new JetourSTSPClient(freshConfig, 'fixture', 'fixture-device', { async request() { failures++; throw Error('local fake transport failure'); } });
  await assert.rejects(noRetry.authenticate()); assert.equal(failures, 1); scenarios++;

  const invalidPad = Buffer.alloc(256, 0xff); invalidPad[0] = 0; invalidPad[1] = 1; invalidPad[3] = 0x77; invalidPad[230] = 0;
  const invalidSignature = privateEncrypt({ key: rsa.privateKey, padding: constants.RSA_NO_PADDING }, invalidPad).toString('base64');
  const badRsa = new JetourSTSPClient(freshConfig, 'fixture', 'fixture-device', { async request() { return { status: 200,
    body: JSON.stringify({ status: 'SUCCEED', errorCode: '200', body: invalidSignature }) }; } });
  await assert.rejects(badRsa.authenticate(), error => error.kind === 'protocol'); scenarios++;

  let release;
  const held = new JetourSTSPClient(freshConfig, 'fixture', 'fixture-device', { async request() {
    await new Promise(resolve => { release = resolve; }); return response({ userId: 'fixture-user', aesKey: 'fixture-key' }, AUTH, 'fixture', true);
  } });
  const pending = held.authenticate(); while (!release) await new Promise(resolve => setTimeout(resolve, 1));
  await assert.rejects(held.authenticate(), error => error.kind === 'busy');
  assert.throws(() => held.updateCredentials('new-token', 'fixture-device'), error => error.kind === 'busy');
  release(); assert.equal(await pending, 'fixture-user'); scenarios++;

  const fullServer=server(); const fullClient=new JetourSTSPClient(StspConfig.fromJson(JSON.stringify({...config,base_url:'https://fixture.example'})),'fixture-token','fixture-device',fullServer);
  let journal=0;
  const ticket=await fullClient.submitControl(vin,'lock',{lockType:'0'},'fixture-model','',pending=>{assert.equal(pending.accepted,false);assert.equal(fullServer.controls,0);journal++});
  assert.equal(ticket.seq,'fixture-command');assert.equal(journal,1);assert.equal((await fullClient.waitForCommand(ticket,1000,10)).status,'success');assert.equal(fullServer.controls,1);scenarios++;
  fullServer.commandMode='failed';assert.equal((await fullClient.commandResult(ticket)).message,'synthetic refusal');
  fullServer.commandMode='mismatch';await assert.rejects(fullClient.commandResult(ticket),e=>e.kind==='protocol');
  for(const mode of ['lost','bad-ack']){fullServer.commandMode=mode;const before=fullServer.controls;await assert.rejects(fullClient.submitCommand(vin,{code:'FindCar',value:0},'fixture-model'),e=>e.kind==='uncertain'&&!e.ticket.accepted);assert.equal(fullServer.controls,before+1)}
  const before=fullServer.controls;await assert.rejects(fullClient.submitCommand(vin,{code:'FindCar'},'fixture-model','','command',()=>{throw new Error('journal unavailable')}));assert.equal(fullServer.controls,before);scenarios++;
  const accountCalls=[];const accountTransport={async request(method,url,headers,body){accountCalls.push({url,headers,body:JSON.parse(body)});return {status:200,body:JSON.stringify({status:200,data:{accessToken:'access',externalToken:{sdkToken:'sdk'}}})}}};
  const account=new JetourAccountClient('stable-device',accountTransport,20000,'java');const phone='1'+'3800000000';
  await account.sendSMS(phone,{verified:'manual'});const session=await account.loginSMS(phone,'123456');await account.login(phone,'synthetic-password');
  assert.equal(accountCalls[0].headers.tenantId,undefined);assert.deepEqual(accountCalls[0].body.slideVerifyParam,{verified:'manual'});assert.equal(accountCalls[1].headers.channelCode,'jetour');assert.equal(accountCalls[1].body.deviceId,'stable-device');assert.equal(session.sdk_token,'sdk');assert(!('password' in session));
  assert(JetourSTSPClient.fromSession(config,session,accountTransport) instanceof JetourSTSPClient);scenarios++;

  fullServer.commandMode='password';const pinBefore=fullServer.controls;
  await assert.rejects(fullClient.submitControl(vin,'lock',{lockType:'0'},'fixture-model','654321'),e=>e.kind==='business'&&e.code==='508'&&e.serverMessage==='车控密码错误');assert.equal(fullServer.controls,pinBefore+1);scenarios++;
  function appDecrypt(raw,key,iv){const d=createDecipheriv('aes-'+key.length*8+'-cbc',key,iv);return Buffer.concat([d.update(raw),d.final()]).toString()}
  function appOuter(value){const raw=Buffer.from(value.replaceAll('-','+'),'base64');const iv=raw.subarray(0,16);return [appDecrypt(raw.subarray(16),Buffer.from('vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=','base64'),iv),iv]}
  function appServer(mode='') {return {calls:[],async request(method,url,headers,body){
    const endpoint=new URL(url);this.calls.push(endpoint.pathname);assert.equal(method,'POST');assert.equal(endpoint.hostname,'uaa-consumer.jetour.com.cn');assert.equal(headers.encryptFlag,'true');
    for(const key of ['tenantId','channelCode','X-BIZ-BRAND'])assert.equal(headers[key],undefined);
    const [query,qiv]=appOuter(endpoint.searchParams.get('encryptParam'));const [plain,biv]=appOuter(body);assert.equal(query,'access_token=&terminal=3');assert.notDeepEqual(qiv,biv);
    const fields=JSON.parse(plain);assert.equal(fields.terminal,3);let status=200,data=null;
    if(endpoint.pathname==='/api/v1/common/mobile/sms'){assert.equal(Object.keys(fields).length,fields.slideVerifyParam?3:2)}
    else if(endpoint.pathname==='/api/v1/common/secret'){
      assert.equal(fields.algorithm,'aes');data={random:mode==='bad-material'?'bad':'0123456789abcdef',iv:'abcdef0123456789'};
      if(mode==='rejected'){status=400;data=null}if(mode==='lost')throw new Error('synthetic interruption');
    }else{
      const password=endpoint.pathname==='/api/v1/uaa/mobile/token/secret';assert(password||endpoint.pathname==='/api/v1/uaa/mobile/mobile-code-login');
      assert.equal(fields.source,2);assert.equal(fields.deviceId,'stable-app-device');assert.equal(fields.devicePlatform,'android');assert.equal(fields.deviceType,undefined);assert.deepEqual(fields.slideVerifyParam,{verified:'manual'});
      const encoded=fields[password?'password':'verificationCode'];assert.equal(appDecrypt(Buffer.from(encoded,'base64'),Buffer.from('0123456789abcdef'),Buffer.from('abcdef0123456789')),(password?'test-pass':'001234')+'|0123456789abcdef');
      if(password)assert.equal(fields.client_id,'bigapp');else assert.equal(fields.isCreatePassword,false);
      data={accessToken:'access',externalToken:{sdkToken:'sdk'}};
    }
    return {status:200,body:JSON.stringify({status,error:null,message:null,data})};
  }}}
  const appHTTP=appServer();const appAccount=new JetourAccountClient('stable-app-device',appHTTP);const manual={verified:'manual'};
  await appAccount.sendSMS(phone);await appAccount.sendSMS(phone,manual);const appSession=await appAccount.loginSMS(phone,'001234',manual);await appAccount.login(phone,'test-pass',manual);
  assert.equal(appSession.sdk_token,'sdk');assert(!('password' in appSession));assert.equal(appHTTP.calls.length,6);scenarios++;
  for(const mode of ['rejected','bad-material','lost']){
    const http=appServer(mode);const client=new JetourAccountClient('stable-app-device',http);
    await assert.rejects(client.loginSMS(phone,'001234'),e=>mode!=='rejected'||e.kind==='business'&&e.code==='400');assert.equal(http.calls.length,1);scenarios++;
  }

  // Separate Jetour NTSP wire profile: real ArkTS code, synthetic account and transport.
  assert.equal(await C.sign(ntspVector.request.body, ntspVector.profile.app_secret, ntspVector.request.nonce,
    ntspVector.request.timestamp, ntspVector.profile.brand), ntspVector.request.sign);
  scenarios++;
  const ntspRaw = { ...ntspVector.state, vin, latitude: 31, longitude: 120, lockParameter: false };
  const ntspConfig = profile => StspConfig.fromJson(JSON.stringify({ ...freshConfig, jetour_ntsp: profile }));
  const ntspCount = http => http.calls.filter(call => call.route === ntspVector.request.path).length;
  const stspStateCount = http => http.calls.filter(call => call.route === STATE).length;
  const NTSP_FIND = '/asc/v1/vc/findCar'; const NTSP_LOCK = '/asc/v1/vc/lockControl';
  const NTSP_RESULT = '/asd/v1/vehicle/control/result'; const NTSP_PUBLIC_KEY = '/asd/v1/password/getPublicKey';
  const NTSP_PASSWORD = '/asd/v1/password/valid';
  const NTSP_CONTROL_PATHS = Object.values(ControlCatalog.paths());
  const controlCount = http => http.calls.filter(call => NTSP_CONTROL_PATHS.includes(call.route)).length;
  function ntspServer() {
    const http = server(); http.userId = ntspVector.user_id;
    http.list = { bindDtos: [{ vin, platform: '0' }], grantDtos: [] };
    http.ntspReply = { status: 200, body: JSON.stringify({ code: '000000', body: ntspRaw }) };
    http.controlMode = ''; http.acceptedCode = 'A00079'; http.controlAckBody = null; http.resultBody = null;
    http.publicKey = rsa.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    http.pinPrivateKey = rsa.privateKey; http.pinToken = 'synthetic-ntsp-control-token'; http.pinTTL = 1000;
    http.expectedPIN = 'synthetic-pin'; http.expectedCredential = 'synthetic-ntsp-control-token';
    const stspRequest = http.request;
    http.request = async function(method, url, headers, body, timeout) {
      const route = new URL(url).pathname;
      if (![ntspVector.request.path, ...NTSP_CONTROL_PATHS, NTSP_RESULT, NTSP_PUBLIC_KEY, NTSP_PASSWORD].includes(route)) return stspRequest.call(this, method, url, headers, body, timeout);
      this.calls.push({ method, url, route, headers, body, timeout });
      assert.equal(method, 'POST'); assert.equal(new URL(url).origin, ntspVector.profile.base_url);
      const input = JSON.parse(body); const control = NTSP_CONTROL_PATHS.includes(route);
      if (route === ntspVector.request.path) assert.deepEqual(input, { vin });
      else if (route === NTSP_RESULT) assert.deepEqual(Object.keys(input).sort(), ['seq', 'vin']);
      else if (route === NTSP_PUBLIC_KEY) assert.deepEqual(input, { channelCode: 'jetour' });
      else if (route === NTSP_PASSWORD) {
        assert.deepEqual(Object.keys(input).sort(), ['channelCode', 'password', 'tid', 'type']);
        assert.equal(input.channelCode, 'jetour'); assert.equal(input.tid, String(this.userId)); assert.equal(input.type, 0);
        assert.equal(unwrapRequest(input.password, this.pinPrivateKey), this.expectedPIN);
        assert(!body.includes(this.expectedPIN));
      } else {
        const fields = this.expectedFields ?? (route === NTSP_FIND ? { controlType: 1 } : { lockType: input.lockType });
        assert.deepEqual(input, { vin, clientType: 1, seq: input.seq, ...fields });
        assert.match(input.seq, new RegExp('^' + vin + '-[0-9]+$'));
        if (route === NTSP_LOCK) assert(['0', '1'].includes(input.lockType));
      }
      assert.equal(headers['Content-Type'], 'application/json'); assert.equal(headers.userId, String(this.userId));
      assert.equal(headers.Authorization, ntspVector.sdk_token); assert.equal(headers['x-App-Id'], 'jetour');
      assert.equal(headers['x-App-Sys'], 'Android'); assert.equal(headers['x-App-Sys-Version'], '33');
      assert.equal(headers['x-Mobile-Model'], 'CheryVehicleSDK'); assert.match(headers.timestamp, /^\d+$/);
      assert.match(headers.nonce, /^[a-f0-9]{32}$/); assert(timeout > 0 && timeout <= 20000);
      for (const key of ['Access_token', 'tenantId', 'channelCode', 'channel_code', 'X-BIZ-BRAND', 'pcode_token', 'pwd_token']) assert.equal(headers[key], undefined);
      assert.equal(headers['x-Rc-Pwd'], control ? this.expectedCredential : undefined);
      const canonical = C.canonical(input) + 'secretKey=' + ntspVector.profile.app_secret + '&nonce=' + headers.nonce +
        '&timestamp=' + headers.timestamp + '&x-App-Id=jetour';
      assert.equal(headers.sign, createHmac('sha256', ntspVector.profile.app_secret).update(canonical).digest('base64').toUpperCase());
      if (control) {
        if (this.controlMode === 'lost') throw Error('synthetic network interruption');
        if (this.controlMode === 'bad-json') return { status: 200, body: 'invalid JSON' };
        if (this.controlMode === 'bad-envelope') return { status: 200, body: JSON.stringify({ body: null }) };
        if (this.controlMode === '401') return { status: 401, body: '' };
        if (this.controlMode === 'business') return { status: 200, body: JSON.stringify({ code: 'A08980', msg: 'synthetic explicit refusal' }) };
        return { status: 200, body: JSON.stringify({ code: this.acceptedCode, body: this.controlAckBody }) };
      }
      if (route === NTSP_PUBLIC_KEY) {
        const keyBody = { publicKey: this.publicKey, expiresIn: 86400 };
        return { status: 200, body: JSON.stringify({ code: '000000', body: this.passwordBodiesAsString ? JSON.stringify(keyBody) : keyBody }) };
      }
      if (route === NTSP_PASSWORD) {
        const passwordBody = { jtwToken: this.pinToken, expiresIn: this.pinTTL };
        return { status: 200, body: JSON.stringify({ code: '000000', body: this.passwordBodiesAsString ? JSON.stringify(passwordBody) : passwordBody }) };
      }
      if (route === NTSP_RESULT) {
        const resultBody = typeof this.resultBody === 'function' ? this.resultBody(input) : this.resultBody;
        return { status: 200, body: JSON.stringify({ code: '000000', body: resultBody }) };
      }
      return this.ntspReply;
    };
    return http;
  }
  const ntspHTTP = ntspServer(); const nc = ntspConfig(ntspVector.profile);
  assert.deepEqual(JSON.parse(JSON.stringify(nc.jetour_ntsp)), ntspVector.profile);
  const ntspClient = new JetourSTSPClient(nc, ntspVector.sdk_token, 'fixture-device', ntspHTTP);
  nc.jetour_ntsp.brand = 'mutated'; nc.jetour_ntsp.app_secret = 'mutated'; nc.jetour_ntsp.base_url = 'https://mutated.invalid';
  for (const platform of ['0', 0]) {
    ntspHTTP.list.bindDtos[0].platform = platform;
    assert.deepEqual(await ntspClient.state(vin), ntspRaw);
    assert.equal(stspStateCount(ntspHTTP), 0);
  }
  assert.equal(ntspCount(ntspHTTP), 2); assert.equal(ntspHTTP.calls.filter(call => call.route === AUTH).length, 1);
  assert.equal(ntspHTTP.calls.filter(call => call.route === LIST).length, 2); scenarios++;

  // Fresh list routing: no cached platform decision, and legacy rows remain STSP.
  for (const platform of [2, '2', null, undefined]) {
    ntspHTTP.list.bindDtos = [{ vin, ...(platform === undefined ? {} : { platform }) }];
    assert.equal((await ntspClient.state(vin)).doorLock, '0');
  }
  assert.equal(stspStateCount(ntspHTTP), 4); assert.equal(ntspCount(ntspHTTP), 2); scenarios++;
  for (const platform of [true, false, 1, 3, 'garbage', '00', ' 0', [], {}]) {
    ntspHTTP.list.bindDtos = [{ vin, platform }];
    const before = ntspHTTP.calls.length;
    await assert.rejects(ntspClient.state(vin), error => error.kind === 'unsupported');
    assert.equal(ntspHTTP.calls.length, before + 1); assert.equal(ntspCount(ntspHTTP), 2);
  }
  scenarios++;

  const ntspTicket = new CommandTicket(vin, 'synthetic-seq', 'jetour:lock', true, 0);
  await assert.rejects(ntspClient.commandResult(ntspTicket), error => error.kind === 'unsupported');
  const stspTicket = new CommandTicket(vin, 'synthetic-seq', 'jetour:lock', true, 2);
  for (const platform of [0, '0', true, 1, 'unexpected']) {
    ntspHTTP.list.bindDtos = [{ vin, platform }];
    for (const operation of [() => ntspClient.permissions(vin), () => ntspClient.scenes(vin),
      () => ntspClient.submitControl(vin, 'lock', { lockType: '0' }, 'fixture-model'),
      () => ntspClient.submitCommand(vin, { code: 'FindCar', value: 0 }, 'fixture-model'),
      () => ntspClient.commandResult(stspTicket), () => ntspClient.waitForCommand(stspTicket, 1000, 10)]) {
      const before = ntspHTTP.calls.length;
      await assert.rejects(operation(), error => error.kind === 'unsupported');
      assert.equal(ntspHTTP.calls.length, before + 1); assert.equal(ntspHTTP.calls.at(-1).route, LIST);
    }
  }
  scenarios++;
  for (const profile of [undefined, { ...ntspVector.profile, base_url: 'http://ntsp.example.invalid' },
    { ...ntspVector.profile, base_url: 'https://user@ntsp.example.invalid' },
    { ...ntspVector.profile, brand: 'chery' }, { ...ntspVector.profile, app_secret: '' }]) {
    const http = ntspServer(); const client = new JetourSTSPClient(ntspConfig(profile), ntspVector.sdk_token, 'fixture-device', http);
    await assert.rejects(client.state(vin), error => error.kind === 'unsupported' && error.code === 'jetourNTSPConfigurationRequired');
    assert.equal(ntspCount(http), 0); assert.deepEqual(http.calls.map(call => call.route), [AUTH, LIST]);
  }
  scenarios++;
  ntspHTTP.list = { bindDtos: [], grantDtos: [] };
  await assert.rejects(ntspClient.state(vin), error => error.kind === 'authentication' && error.code === 'vehicleNotAuthorized');
  assert.equal(ntspCount(ntspHTTP), 2); scenarios++;

  ntspHTTP.list.bindDtos = [{ vin, platform: 0 }];
  ntspHTTP.ntspReply = { status: 200, body: JSON.stringify({ code: '000000', body: JSON.stringify(ntspRaw) }) };
  assert.deepEqual(await ntspClient.state(vin), ntspRaw); scenarios++;
  ntspHTTP.ntspReply = { status: 200, body: JSON.stringify({ code: '510001', message: 'synthetic NTSP refusal' }) };
  await assert.rejects(ntspClient.state(vin), error => error instanceof JetourNTSPError && error.kind === 'business' &&
    error.code === '510001' && error.serverMessage === 'synthetic NTSP refusal' && !error.message.includes('synthetic NTSP refusal'));
  scenarios++;
  for (const [fields, expected] of [
    [{ msg: 'synthetic NTSP msg refusal' }, 'synthetic NTSP msg refusal'],
    [{ message: '', msg: 'synthetic fallback msg', description: 'ignored' }, 'synthetic fallback msg'],
    [{ message: 42, msg: false, description: 'synthetic description' }, 'synthetic description'],
    [{ message: 'synthetic primary', msg: 'ignored', description: 'ignored' }, 'synthetic primary'],
    [{ message: false, msg: 123, description: {} }, '']
  ]) {
    ntspHTTP.ntspReply = { status: 200, body: JSON.stringify({ code: '510002', ...fields }) };
    await assert.rejects(ntspClient.state(vin), error => error instanceof JetourNTSPError && error.kind === 'business' &&
      error.code === '510002' && error.serverMessage === expected && (!expected || !error.message.includes(expected)));
  }
  scenarios++;
  for (const status of [401, 403, 500]) {
    const before = ntspCount(ntspHTTP); const authCount = ntspHTTP.calls.filter(call => call.route === AUTH).length;
    ntspHTTP.ntspReply = { status, body: JSON.stringify({ code: '510001', message: 'synthetic HTTP failure' }) };
    await assert.rejects(ntspClient.state(vin), error => error.kind === (status === 401 ? 'authentication' : 'http') && error.code === String(status));
    assert.equal(ntspCount(ntspHTTP), before + 1); assert.equal(stspStateCount(ntspHTTP), 4);
    assert.equal(ntspHTTP.calls.filter(call => call.route === AUTH).length, authCount);
  }
  scenarios++;
  for (const raw of ['not JSON', '[]', 'null', ...[null, [], 1, 'broken', {}, { vin: vector.vehicles.expectedVINs[1] }]
    .map(body => JSON.stringify({ code: '000000', body }))]) {
    ntspHTTP.ntspReply = { status: 200, body: raw };
    await assert.rejects(ntspClient.state(vin), error => error.kind === 'protocol');
  }
  ntspHTTP.ntspReply = { status: 200, body: JSON.stringify({ code: 0, body: ntspRaw }) };
  await assert.rejects(ntspClient.state(vin), error => error.kind === 'business' && error.code === '0'); scenarios++;
  ntspHTTP.ntspReply = { status: 200, body: JSON.stringify({ code: '000000', body: { ...ntspRaw, large: '汉'.repeat(400000) } }) };
  assert(ntspHTTP.ntspReply.body.length < 1024 * 1024);
  await assert.rejects(ntspClient.state(vin), error => error.kind === 'protocol'); scenarios++;

  // Explicit NTSP actions have separate wire fields, tickets and credential lifetime.
  const ctlHTTP = ntspServer();
  const ctl = new JetourSTSPClient(ntspConfig(ntspVector.profile), ntspVector.sdk_token, 'fixture-device', ctlHTTP);
  for (const row of ntspVector.controls) assert.equal(await C.sign(row.body, ntspVector.profile.app_secret,
    ntspVector.request.nonce, ntspVector.request.timestamp, 'jetour'), row.sign);
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  ctl.setControlCredential('synthetic-stsp-credential');
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  const beforeUnsupported = ctlHTTP.calls.length;
  for (const action of ['engine', 'engine_stop', 'air', 'window', 'raw', 'FindCar', '']) {
    await assert.rejects(ctl.submitNTSPControl(vin, action), error => error.kind === 'unsupported');
  }
  assert.equal(ctlHTTP.calls.length, beforeUnsupported); assert.equal(controlCount(ctlHTTP), 0); scenarios++;
  for (const value of ['bad token', '\n', '汉', 'x'.repeat(4097), null, 123]) {
    assert.throws(() => ctl.setNTSPControlCredential(value), error => error.kind === 'invalidInput');
  }
  for (const ttl of [true, 1.5, -1, 604800001, Infinity]) {
    assert.throws(() => ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, ttl), error => error.kind === 'invalidInput');
  }
  scenarios++;
  ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 10000);
  const tickets = []; let lastSequence = 0;
  const nativeNow = Date.now;
  try {
    Date.now = () => 1797114900560;
    for (const row of ntspVector.controls) {
      const before = controlCount(ctlHTTP);
      const ticket = await ctl.submitNTSPControl(vin, row.action, pending => {
        assert.equal(pending.accepted, false); assert.equal(pending.platform, 0);
        assert.equal(pending.action, 'jetour-ntsp:' + row.action); assert.equal(controlCount(ctlHTTP), before);
        pending.seq = 'synthetic callback mutation';
      });
      assert(ticket.accepted); assert.equal(ticket.platform, 0); assert.equal(ticket.action, 'jetour-ntsp:' + row.action);
      const input = JSON.parse(ctlHTTP.calls.at(-1).body); assert.equal(input.seq, ticket.seq);
      assert.deepEqual(input, { vin, seq: ticket.seq, clientType: 1, ...row.fields });
      assert.equal(ctlHTTP.calls.at(-1).route, row.path);
      const sequence = Number(ticket.seq.slice(vin.length + 1)); assert(sequence > lastSequence); lastSequence = sequence;
      tickets.push(ticket); Date.now = () => 1797114900000; ctlHTTP.acceptedCode = '000000';
    }
  } finally { Date.now = nativeNow; }
  scenarios++;
  for (const body of [null, 123, 'synthetic non-JSON acknowledgment', [], {}]) {
    ctlHTTP.controlAckBody = body;
    for (const code of ['000000', 'A00079']) {
      ctlHTTP.acceptedCode = code;
      assert.equal((await ctl.submitNTSPControl(vin, 'lock')).accepted, true);
    }
  }
  ctlHTTP.controlAckBody = null; scenarios++;

  ctl.setNTSPControlCredential(ctlHTTP.expectedCredential);
  let beforeControl = controlCount(ctlHTTP);
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock', () => { throw Error('synthetic journal failure'); }));
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock', () => ctl.updateCredentials('changed-in-callback', 'fixture-device')), error => error.kind === 'busy');
  assert.equal(controlCount(ctlHTTP), beforeControl);
  await ctl.submitNTSPControl(vin, 'lock');
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  assert.equal(controlCount(ctlHTTP), beforeControl + 1); scenarios++;

  const { systemDateTime } = await import('file://' + join(dir, 'adapter.mjs'));
  const nativeUptime = systemDateTime.getUptime; let fakeUptime = 1000;
  try {
    systemDateTime.getUptime = () => fakeUptime;
    ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 5); fakeUptime += 5;
    beforeControl = controlCount(ctlHTTP);
    await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
    ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 5);
    await assert.rejects(ctl.submitNTSPControl(vin, 'lock', () => { fakeUptime += 5; }), error => error.kind === 'authentication');
    assert.equal(controlCount(ctlHTTP), beforeControl);
    ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 5); ctl.updateCredentials(ntspVector.sdk_token, 'fixture-device');
    await ctl.submitNTSPControl(vin, 'lock');
  } finally { systemDateTime.getUptime = nativeUptime; }
  scenarios++;
  for (const update of [() => ctl.updateCredentials(ntspVector.sdk_token, 'fixture-device-2'), () => ctl.close()]) {
    ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 10000); update();
    ctlHTTP.device = 'fixture-device-2';
    await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  }
  ctl.setNTSPControlCredential(ctlHTTP.expectedCredential);
  await ctl.submitNTSPControl(vin, 'lock'); scenarios++;
  for (const mode of ['lost', 'bad-json', 'bad-envelope']) {
    ctl.setNTSPControlCredential(ctlHTTP.expectedCredential); ctlHTTP.controlMode = mode;
    const before = controlCount(ctlHTTP);
    await assert.rejects(ctl.submitNTSPControl(vin, 'unlock'), error => error.kind === 'uncertain' &&
      error.ticket.accepted === false && error.ticket.action === 'jetour-ntsp:unlock' && error.ticket.seq.startsWith(vin + '-'));
    assert.equal(controlCount(ctlHTTP), before + 1);
    await assert.rejects(ctl.submitNTSPControl(vin, 'unlock'), error => error.kind === 'authentication');
  }
  ctlHTTP.controlMode = 'business'; ctl.setNTSPControlCredential(ctlHTTP.expectedCredential);
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error instanceof JetourNTSPError &&
    error.code === 'A08980' && error.serverMessage === 'synthetic explicit refusal');
  ctlHTTP.controlMode = '401'; ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 10000);
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication' && error.code === '401');
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  ctlHTTP.controlMode = ''; scenarios++;
  ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 10000);
  ctlHTTP.ntspReply = { status: 401, body: '' };
  await assert.rejects(ctl.state(vin), error => error.kind === 'authentication');
  ctlHTTP.ntspReply = { status: 200, body: JSON.stringify({ code: '000000', body: ntspRaw }) };
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  ctl.setNTSPControlCredential(ctlHTTP.expectedCredential, 10000); ctl.updateCredentials('synthetic-replacement-token', 'fixture-device-2');
  await assert.rejects(ctl.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  ctl.updateCredentials(ntspVector.sdk_token, 'fixture-device-2'); scenarios++;

  const validReceipt = (ticket, extra = {}) => ({ content: { vin, serviceType: '5A01',
    data: { seq: ticket.seq, result: '2', hasAsy: '0', resultTime: 1797114900560, reason: ['synthetic reason'], ...extra } } });
  const receiptTicket = tickets[0];
  for (const row of ntspVector.control_receipts) {
    ctlHTTP.resultBody = JSON.stringify(validReceipt(receiptTicket, { result: row.result, hasAsy: row.hasAsy }));
    const result = await ctl.commandResult(receiptTicket);
    assert.equal(result.status, row.status); assert.equal(result.result, row.result); assert.equal(result.result_code, row.result);
    assert.equal(result.result_time, '1797114900560'); assert.deepEqual(result.reasons, ['synthetic reason']);
  }
  for (const body of [null, '', {}, { content: { serviceType: '5A02' } }, { content: {} },
    { content: { data: {} } }]) {
    ctlHTTP.resultBody = body; assert.equal((await ctl.commandResult(receiptTicket)).status, 'pending');
  }
  for (const body of ['invalid', [], { content: [] }, { content: { vin: vector.vehicles.expectedVINs[1] } },
    validReceipt(receiptTicket, { seq: 'wrong-seq' }), { content: { data: [] } },
    { content: { vin: null } }, validReceipt(receiptTicket, { seq: null }),
    { content: { vin: vector.vehicles.expectedVINs[1], serviceType: '5A02' } },
    { content: { serviceType: '5A02', data: { seq: 'wrong-seq' } } }]) {
    ctlHTTP.resultBody = body; await assert.rejects(ctl.commandResult(receiptTicket), error => error.kind === 'protocol');
  }
  ctlHTTP.resultBody = validReceipt(receiptTicket, { hasAsy: true });
  assert.equal((await ctl.commandResult(receiptTicket)).status, 'success');
  const beforeInvalidTicket = ctlHTTP.calls.length;
  for (const ticket of [new CommandTicket(vin, receiptTicket.seq, 'jetour:lock', true, 0),
    new CommandTicket(vin, vin + '-not-digits', 'jetour-ntsp:lock', true, 0),
    new CommandTicket(vin, 'wrong-' + '1', 'jetour-ntsp:lock', true, 0),
    new CommandTicket(vin, vin + '-' + '1'.repeat(65), 'jetour-ntsp:lock', true, 0)]) {
    await assert.rejects(ctl.commandResult(ticket), error => error.kind === 'unsupported');
  }
  assert.equal(ctlHTTP.calls.length, beforeInvalidTicket); scenarios++;
  ctl.setNTSPControlCredential(ctlHTTP.expectedCredential);
  ctlHTTP.resultBody = validReceipt(receiptTicket); await ctl.commandResult(receiptTicket); await ctl.state(vin);
  await ctl.submitNTSPControl(vin, 'lock');
  let polls = 0; ctlHTTP.resultBody = () => ++polls === 1 ? null : validReceipt(receiptTicket, { result: polls === 2 ? '5' : '2' });
  assert.equal((await ctl.waitForCommand(receiptTicket, 1000, 1)).status, 'success'); assert.equal(polls, 3);
  ctlHTTP.resultBody = validReceipt(receiptTicket, { result: '5' });
  await assert.rejects(ctl.waitForCommand(receiptTicket, 15, 1), error => error.kind === 'timeout' && error.ticket === receiptTicket);
  scenarios++;

  // Password validation uses normal X509 RSA PKCS1 v1.5; only encrypted PIN bytes reach the wire.
  const pinHTTP = ntspServer();
  const pinClient = new JetourSTSPClient(ntspConfig(ntspVector.profile), ntspVector.sdk_token, 'fixture-device', pinHTTP);
  pinClient.setNTSPControlCredential(pinHTTP.expectedCredential, 10000);
  for (const [expiresIn, ttl] of [[1234, 1234], [120000.0, 120000], ['5678', 5678], [604800000, 604800000],
    [undefined, 0], [null, 0], [0, 0], [-1, 0], [true, 0], [1.5, 0], ['1.5', 0], ['120000.0', 0], ['1e3', 0], ['١٢', 0], [604800001, 0]]) {
    pinHTTP.pinTTL = expiresIn;
    const info = await pinClient.verifyNTSPControlPassword(vin, pinHTTP.expectedPIN);
    assert.deepEqual(info, { cache_expires_in_ms: ttl, reusable: ttl > 0 });
    assert(!JSON.stringify(info).includes(pinHTTP.pinToken)); assert(!pinClient.toString().includes(pinHTTP.pinToken));
    await pinClient.submitNTSPControl(vin, 'lock');
    if (ttl === 0) await assert.rejects(pinClient.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  }
  assert.equal(pinHTTP.calls.filter(call => call.route === NTSP_PUBLIC_KEY).length, 15);
  assert.equal(pinHTTP.calls.filter(call => call.route === NTSP_PASSWORD).length, 15); scenarios++;
  for (const password of ['', 'with space', '\n', '汉', 'x'.repeat(65), 123, null]) {
    const before = pinHTTP.calls.length;
    await assert.rejects(pinClient.verifyNTSPControlPassword(vin, password), error => error.kind === 'invalidInput');
    assert.equal(pinHTTP.calls.length, before);
  }
  const weak = generateKeyPairSync('rsa', { modulusLength: 1024 });
  pinClient.setNTSPControlCredential(pinHTTP.expectedCredential, 10000);
  for (const publicKey of ['invalid', weak.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    Buffer.from('malformed DER').toString('base64')]) {
    pinHTTP.publicKey = publicKey; const before = pinHTTP.calls.filter(call => call.route === NTSP_PASSWORD).length;
    await assert.rejects(pinClient.verifyNTSPControlPassword(vin, pinHTTP.expectedPIN), error => error.kind === 'protocol');
    assert.equal(pinHTTP.calls.filter(call => call.route === NTSP_PASSWORD).length, before);
  }
  await assert.rejects(pinClient.submitNTSPControl(vin, 'lock'), error => error.kind === 'authentication');
  pinHTTP.publicKey = rsa.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'); pinHTTP.pinToken = '';
  await assert.rejects(pinClient.verifyNTSPControlPassword(vin, pinHTTP.expectedPIN), error => error.kind === 'protocol'); scenarios++;
  for (const bits of [3072, 4096]) {
    const pair = generateKeyPairSync('rsa', { modulusLength: bits });
    pinHTTP.publicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    pinHTTP.pinPrivateKey = pair.privateKey; pinHTTP.pinToken = pinHTTP.expectedCredential;
    pinHTTP.passwordBodiesAsString = true;
    assert.deepEqual(await pinClient.verifyNTSPControlPassword(vin, pinHTTP.expectedPIN), { cache_expires_in_ms: 0, reusable: false });
  }
  scenarios++;

  // The full existing catalog is callable without a per-action live-verification gate.
  assert.equal(ntspVector.catalog_controls.length, 53); assert.equal(new Set(ntspVector.catalog_controls.map(row => row.path)).size, 47);
  assert.deepEqual(new Set(ntspVector.catalog_controls.map(row => row.action)), new Set(Object.keys(ControlCatalog.all())));
  const catalogHTTP = ntspServer();
  const catalog = new JetourSTSPClient(ntspConfig(ntspVector.profile), ntspVector.sdk_token, 'fixture-device', catalogHTTP);
  catalog.setNTSPControlCredential(catalogHTTP.expectedCredential, 604800000);
  const catalogBefore = JSON.stringify(ntspVector);
  for (const row of [...ntspVector.catalog_controls, ...ntspVector.catalog_extra_cases]) {
    catalogHTTP.expectedFields = row.fields; const before = controlCount(catalogHTTP);
    const ticket = await catalog.submitNTSPCommand(vin, row.action, row.params, pending => {
      assert.equal(controlCount(catalogHTTP), before); assert.equal(pending.accepted, false);
      assert.equal(pending.action, 'jetour-ntsp:' + row.action); assert.equal(pending.platform, 0);
    });
    assert.equal(controlCount(catalogHTTP), before + 1); assert.equal(ticket.action, 'jetour-ntsp:' + row.action);
    assert.equal(ticket.accepted, true); assert.equal(catalogHTTP.calls.at(-1).route, row.path);
    assert.deepEqual(JSON.parse(catalogHTTP.calls.at(-1).body), { vin, seq: ticket.seq, clientType: 1, ...row.fields });
    catalogHTTP.resultBody = validReceipt(ticket); assert.equal((await catalog.commandResult(ticket)).status, 'success');
    assert.equal(catalogHTTP.calls.at(-1).route, NTSP_RESULT);
    assert.deepEqual(JSON.parse(catalogHTTP.calls.at(-1).body), { vin, seq: ticket.seq });
    scenarios++;
  }
  assert.equal(JSON.stringify(ntspVector), catalogBefore);
  const nested = { mainSwitch: 1, chargeAppointPlans: [{ switchStatus: 1, startTime: 60, timeConsuming: 15, cycleData: [1, 7] }] };
  catalogHTTP.expectedFields = structuredClone(nested);
  await catalog.submitNTSPCommand(vin, 'charge_appoint_control', nested, () => { nested.chargeAppointPlans[0].startTime = 120; });
  assert.equal(JSON.parse(catalogHTTP.calls.at(-1).body).chargeAppointPlans[0].startTime, 60); scenarios++;
  const beforeInvalidCatalog = catalogHTTP.calls.length;
  for (const action of ['unknown', '/asc/v1/vc/engineControl', 'https://arbitrary.invalid/control', '__proto__', 'constructor']) {
    await assert.rejects(catalog.submitNTSPCommand(vin, action, {}), error => error.kind === 'unsupported');
  }
  for (const params of [null, [], 'raw', 123]) await assert.rejects(catalog.submitNTSPCommand(vin, 'engine', params), error => error.kind === 'invalidInput');
  for (const [action, params] of [
    ['engine', { controlType: '2' }], ['tailgate', { controlType: '2' }], ['window', { controlType: '3' }],
    ['engine', { controlType: '1' }], ['engine', { controlType: '1', times: 0 }], ['engine', { controlType: '1', times: '5' }],
    ['air', { airControlType: '1', times: '0' }], ['air', { airControlType: '1', times: 15 }],
    ['seat', {}], ['seat', { mSeatHeating: '4' }], ['sunroof', { controlType: '0' }],
    ['engine', { controlType: '0', vin }], ['engine', { controlType: '0', seq: 'override' }],
    ['engine', { controlType: '0', clientType: 1 }], ['engine', { controlType: '0', path: '/arbitrary' }],
    ['charge_appoint_control', { mainSwitch: 1, chargeAppointPlans: [{ switchStatus: 1, startTime: 0, cycleData: ['1'] }] }],
    ['heating_control', { mainSwitch: 1, airType: 0 }], ['warm_power', { value: '2', code: 'other' }]
  ]) await assert.rejects(catalog.submitNTSPCommand(vin, action, params), error => error.kind === 'invalidInput');
  await assert.rejects(catalog.submitNTSPCommand('invalid', 'engine', { controlType: '0' }), error => error.kind === 'invalidInput');
  assert.equal(catalogHTTP.calls.length, beforeInvalidCatalog); scenarios++;
  const isolatedHTTP = ntspServer(); const isolated = JetourSTSPClient.fromSession(ntspConfig(ntspVector.profile),
    { version: 1, provider: 'jetour', sdk_token: ntspVector.sdk_token, device_id: 'fixture-device', pwd_token: 'synthetic-stsp-only' }, isolatedHTTP);
  await assert.rejects(isolated.submitNTSPCommand(vin, 'engine', { controlType: '0' }), error => error.kind === 'authentication');
  assert.equal(controlCount(isolatedHTTP), 0); isolated.setNTSPControlCredential(isolatedHTTP.expectedCredential);
  isolatedHTTP.list.bindDtos[0].platform = 2;
  await assert.rejects(isolated.submitNTSPCommand(vin, 'engine', { controlType: '0' }), error => error.kind === 'unsupported');
  assert.equal(controlCount(isolatedHTTP), 0); scenarios++;
  catalogHTTP.expectedFields = { controlType: '0' }; catalogHTTP.controlMode = 'business';
  let catalogSentBefore = controlCount(catalogHTTP);
  await assert.rejects(catalog.submitNTSPCommand(vin, 'engine', { controlType: '0' }), error => error instanceof JetourNTSPError && error.code === 'A08980');
  assert.equal(controlCount(catalogHTTP), catalogSentBefore + 1); assert.equal(catalogHTTP.calls.at(-1).route, ControlCatalog.paths().engine);
  catalogHTTP.controlMode = 'bad-json'; catalogSentBefore = controlCount(catalogHTTP); let uncertainTicket;
  await assert.rejects(catalog.submitNTSPCommand(vin, 'engine', { controlType: '0' }), error => {
    uncertainTicket = error.ticket; return error.kind === 'uncertain' && error.ticket.action === 'jetour-ntsp:engine' && !error.ticket.accepted;
  });
  assert.equal(controlCount(catalogHTTP), catalogSentBefore + 1); assert.equal(catalogHTTP.calls.at(-1).route, ControlCatalog.paths().engine);
  catalogHTTP.resultBody = validReceipt(uncertainTicket); assert.equal((await catalog.commandResult(uncertainTicket)).status, 'success');
  catalogHTTP.controlMode = ''; catalog.setNTSPControlCredential(catalogHTTP.expectedCredential);
  catalogHTTP.expectedFields = { controlType: '1' }; catalogSentBefore = controlCount(catalogHTTP);
  await assert.rejects(catalog.submitNTSPCommand(vin, 'voltage', { controlType: '1' }, () => { throw Error('synthetic journal failure'); }));
  assert.equal(controlCount(catalogHTTP), catalogSentBefore);
  const voltageTicket = await catalog.submitNTSPCommand(vin, 'voltage', { controlType: '1' });
  assert.equal(voltageTicket.action, 'jetour-ntsp:voltage'); assert.equal(catalogHTTP.calls.at(-1).route, ControlCatalog.paths().voltage);
  await assert.rejects(catalog.submitNTSPCommand(vin, 'voltage', { controlType: '1' }), error => error.kind === 'authentication');
  const beforeBadTicket = catalogHTTP.calls.length;
  await assert.rejects(catalog.commandResult(new CommandTicket(vin, voltageTicket.seq, 'jetour-ntsp:unknown', true, 0)), error => error.kind === 'unsupported');
  assert.equal(catalogHTTP.calls.length, beforeBadTicket); scenarios++;
  console.log(JSON.stringify({ module: 'JetourSTSP ArkTS source', scenarios, result: 'passed', nativeProvider: 'not tested', liveNetwork: false }));
} finally { rmSync(dir, { recursive: true, force: true }); }
