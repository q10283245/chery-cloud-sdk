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
  for (const name of ['Protocol', 'STSP', 'STSPFeatures', 'JetourAccount', 'JetourSTSP']) {
    const source = readFileSync(new URL(name + '.ets', sourceRoot), 'utf8')
      .replace(/from '@kit\.[^']+'/g, "from './adapter.mjs'")
      .replace(/from '\.\/(Protocol|STSP|STSPFeatures)'/g, "from './$1.mjs'");
    const result = ts.transpileModule(source, { reportDiagnostics: true,
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
    assert.equal((result.diagnostics || []).filter(d => d.category === ts.DiagnosticCategory.Error).length, 0, name);
    writeFileSync(join(dir, name + '.mjs'), result.outputText);
  }
  const { JetourSTSPClient, JetourNTSPError, normalizeJetourSTSPState } = await import('file://' + join(dir, 'JetourSTSP.mjs'));
  const { ProtocolCrypto: C, CommandTicket } = await import('file://' + join(dir, 'Protocol.mjs'));
  const { JetourAccountClient } = await import('file://' + join(dir, 'JetourAccount.mjs'));
  const { StspConfig, StspCrypto } = await import('file://' + join(dir, 'STSP.mjs'));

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
  function unwrapRequest(base64) {
    const raw = privateDecrypt({ key: rsa.privateKey, padding: constants.RSA_NO_PADDING }, Buffer.from(base64, 'base64'));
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
  function ntspServer() {
    const http = server(); http.userId = ntspVector.user_id;
    http.list = { bindDtos: [{ vin, platform: '0' }], grantDtos: [] };
    http.ntspReply = { status: 200, body: JSON.stringify({ code: '000000', body: ntspRaw }) };
    const stspRequest = http.request;
    http.request = async function(method, url, headers, body, timeout) {
      const route = new URL(url).pathname;
      if (route !== ntspVector.request.path) return stspRequest.call(this, method, url, headers, body, timeout);
      this.calls.push({ method, url, route, headers, body, timeout });
      assert.equal(method, 'POST'); assert.equal(new URL(url).origin, ntspVector.profile.base_url);
      assert.deepEqual(JSON.parse(body), { vin });
      assert.equal(headers['Content-Type'], 'application/json'); assert.equal(headers.userId, String(this.userId));
      assert.equal(headers.Authorization, ntspVector.sdk_token); assert.equal(headers['x-App-Id'], 'jetour');
      assert.equal(headers['x-App-Sys'], 'Android'); assert.equal(headers['x-App-Sys-Version'], '33');
      assert.equal(headers['x-Mobile-Model'], 'CheryVehicleSDK'); assert.match(headers.timestamp, /^\d+$/);
      assert.match(headers.nonce, /^[a-f0-9]{32}$/); assert.equal(timeout, 20000);
      for (const key of ['Access_token', 'tenantId', 'channelCode', 'channel_code', 'X-BIZ-BRAND']) assert.equal(headers[key], undefined);
      const canonical = 'vin=' + vin + '&secretKey=' + ntspVector.profile.app_secret + '&nonce=' + headers.nonce +
        '&timestamp=' + headers.timestamp + '&x-App-Id=jetour';
      assert.equal(headers.sign, createHmac('sha256', ntspVector.profile.app_secret).update(canonical).digest('base64').toUpperCase());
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
  console.log(JSON.stringify({ module: 'JetourSTSP ArkTS source', scenarios, result: 'passed', nativeProvider: 'not tested', liveNetwork: false }));
} finally { rmSync(dir, { recursive: true, force: true }); }
