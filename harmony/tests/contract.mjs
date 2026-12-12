// Executes actual ArkTS client source after TS transpilation. Platform APIs are mocked;
// this validates contracts, NOT the device crypto provider or real HTTP implementation.
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, createHmac, createHash, randomBytes, randomUUID, publicEncrypt, privateEncrypt, generateKeyPairSync, constants } from 'node:crypto';
const require=createRequire(import.meta.url);
const ts=require(process.env.CHERY_TYPESCRIPT_PATH || 'typescript');
const root=new URL('../chery/src/main/ets/',import.meta.url);
const dir=mkdtempSync(join(tmpdir(),'chery-arkts-test-'));
const adapter=`
import { createCipheriv, createDecipheriv, createHmac, createHash, randomBytes, randomUUID, publicEncrypt, privateEncrypt, generateKeyPairSync, constants } from 'node:crypto';
import { performance } from 'node:perf_hooks';
export const util={ TextDecoder: class {decodeWithStream(b){return new TextDecoder().decode(b)}}, TextEncoder: class { encodeInto(s){return new TextEncoder().encode(s)} }, Base64Helper: class {encodeToStringSync(d){return Buffer.from(d).toString('base64')} decodeSync(s){return new Uint8Array(Buffer.from(s,'base64'))}}, generateRandomUUID:()=>randomUUID() };
export const systemDateTime={ TimeType:{STARTUP:0}, getUptime:()=>performance.now() };
export const http={createHttp:()=>{throw Error('Real network disabled in tests')}};
export const cryptoFramework={ createMd:(algorithm='SHA256')=>{let h=createHash(algorithm.toLowerCase());return {update:async b=>h.update(b.data),digest:async()=>({data:h.digest()})}}, CryptoMode:{ENCRYPT_MODE:0,DECRYPT_MODE:1}, createSymKeyGenerator:()=>({convertKey:async b=>b.data}), createRandom:()=>({generateRandom:async n=>({data:randomBytes(n)})}), createAsyKeyGenerator:()=>({convertKey:async b=>({pubKey:{key:Buffer.from(b.data),format:'der',type:'spki'}})}), createCipher:(alg='AES128|CBC|PKCS7')=>{let k,v,mode;return {init:async(m,key,p)=>{k=key;v=p?.iv?.data;mode=m},doFinal:async b=>{if(alg.startsWith('RSA'))return {data:publicEncrypt({...k,padding:alg.includes('NoPadding')?constants.RSA_NO_PADDING:constants.RSA_PKCS1_PADDING},b.data)};const cipherMode=alg.includes('ECB')?'ecb':'cbc';const c=(mode===1?createDecipheriv:createCipheriv)('aes-'+(k.length*8)+'-'+cipherMode,k,v||null);return {data:Buffer.concat([c.update(b.data),c.final()])}}}}, createMac:()=>{let h;return {init:async k=>{h=createHmac('sha256',k)},update:async b=>{h.update(b.data)},doFinal:async()=>({data:h.digest()})}}};
`;
try {
  writeFileSync(join(dir,'adapter.mjs'),adapter);
  for(const name of ['Protocol','ControlCatalogData','ControlCatalog','NTSPControlValidation','Controls','Routes','Client','Zhiyun','VehicleEnergy','ZhiyunResponses','VehicleCapabilities','QQLogin','STSP','STSPFeatures','VehicleHealth','SliderSession','CaptchaSolver','CheryFeatures']) {
    let source=readFileSync(new URL(name+'.ets',root),'utf8').replace(/from '@kit\.[^']+'/g,"from './adapter.mjs'").replace(/from '\.\/(Protocol|Routes|Controls|Client|ControlCatalog|ControlCatalogData|NTSPControlValidation|VehicleEnergy|ZhiyunResponses|VehicleCapabilities|Zhiyun|QQLogin|STSP|STSPFeatures|VehicleHealth|SliderSession|CaptchaSolver|CheryFeatures)'/g,"from './$1.mjs'");
    writeFileSync(join(dir,name+'.mjs'),ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ES2022}}).outputText);
  }
  const {Config,Session,ProtocolCrypto:C,CommandTicket,CommandResult}=await import('file://'+join(dir,'Protocol.mjs'));
  const {CheryClient}=await import('file://'+join(dir,'Client.mjs'));
  const {SliderSession}=await import('file://'+join(dir,'SliderSession.mjs'));
  const {CaptchaSolver,CaptchaTicket}=await import('file://'+join(dir,'CaptchaSolver.mjs'));
  const {CheryFeatures}=await import('file://'+join(dir,'CheryFeatures.mjs'));
  const featureCases=JSON.parse(readFileSync(new URL('vehicle_capability_vectors.json',import.meta.url),'utf8')).chery_feature_cases;
  for(const row of featureCases){const before=JSON.stringify(row);const result=CheryFeatures.profile(row.vehicle,row.permissions);for(const [path,expected] of Object.entries(row.expected_paths)){let actual=result;for(const k of path.split('.'))actual=actual[k];assert.deepEqual(actual,expected,row.name+' '+path)}assert.equal(JSON.stringify(row),before);assert(!JSON.stringify(result).includes('synthetic-address'));}

  let helperCalls=0;
  const helperTransport={request:async(method,url,headers,body)=>{helperCalls++;assert.equal(method,'POST');assert.equal(url,'https://helper.example/v1/captcha/solve');assert.equal(body,'{}');assert.equal(headers.Authorization,'Bearer synthetic');return {status:200,body:JSON.stringify({status:200,data:{platform:4,ticket:'synthetic-ticket',randstr:'synthetic'}})}}};
  const helper=new CaptchaSolver('https://helper.example','synthetic',helperTransport),helperTicket=await helper.solve('10000000000');
  assert.throws(()=>helperTicket.consume('10000000001'));assert.equal(helperTicket.consume('10000000000').scene,'nc_register_h5');assert.throws(()=>helperTicket.consume('10000000000'));assert.equal(helperCalls,1);
  for(const u of ['http://helper.example','https://u@helper.example','https://helper.example?q=x'])assert.throws(()=>new CaptchaSolver(u,'synthetic',helperTransport));
  assert.throws(()=>new CaptchaTicket('10000000000',{platform:true,ticket:'synthetic',randstr:'synthetic'},0));

  const sv=JSON.parse(readFileSync(new URL('../../protocol/slider_vectors.json',import.meta.url),'utf8'));
  for(const c of sv.cases){const s=new SliderSession(sv.phone);if(c.result==='error'){assert.throws(()=>s.acceptMessage(c.message,c.source),c.name)}else{assert.equal(s.acceptMessage(c.message,c.source),c.result,c.name)}}
  const lv=JSON.parse(readFileSync(new URL('../../protocol/slider_lightweight_vectors.json',import.meta.url),'utf8'));
  for(const source of [...lv.native_sources,lv.loopback_source]){const s=new SliderSession(lv.phone);const page=s.prepareLightweight(source);const nonce=JSON.parse(page.bootstrap_script.split('window.__CHERY_SLIDER_NONCE__=')[1].slice(0,-2));assert(page.html.includes(nonce));const message=JSON.stringify({method:'sliderCaptcha',bridge_nonce:nonce,data:lv.proof});assert.throws(()=>s.acceptMessage(message,'https://hybrid-sapp.chery.cn/pages/switch/indexTX'));assert.throws(()=>s.acceptMessage(message.replace(nonce,'wrong'),source));assert.equal(s.acceptMessage(message,source),'verified');assert(!('bridge_nonce' in s.consume(lv.phone)));assert.throws(()=>s.consume(lv.phone));}
  for(const source of lv.invalid_sources){assert.throws(()=>new SliderSession(lv.phone).prepareLightweight(source));}
  let sliderNow=0;const slider=new SliderSession(sv.phone,()=>sliderNow);slider.acceptMessage(sv.cases[0].message,sv.cases[0].source);assert.throws(()=>slider.consume(sv.other_phone));assert.equal(slider.consume(sv.phone).scene,'nc_register_h5');assert.throws(()=>slider.consume(sv.phone));const sx=new SliderSession(sv.phone,()=>sliderNow);sx.acceptMessage(sv.cases[0].message,sv.cases[0].source);sliderNow=300;assert.equal(sx.status,'expired');assert.throws(()=>sx.consume(sv.phone));

  const {StspConfig,StspCrypto}=await import('file://'+join(dir,'STSP.mjs'));
  const rsa=generateKeyPairSync('rsa',{modulusLength:2048});
  const sc=StspConfig.fromJson(JSON.stringify({base_url:'https://stsp.example',app_id:'test-id',app_secret:'secret',public_key_base64:rsa.publicKey.export({type:'spki',format:'der'}).toString('base64'),brand:'chery'}));
  const aesSecret='synthetic-session';
  const encrypted=await StspCrypto.aes(new TextEncoder().encode('synthetic'),aesSecret,false);
  assert.equal(new TextDecoder().decode(await StspCrypto.aes(encrypted,aesSecret,true)),'synthetic');
  assert.equal(Buffer.from(await StspCrypto.aesKey(aesSecret)).toString(),createHash('md5').update(aesSecret).digest('hex').slice(8,24));
  const authBody={userId:'stsp-user',aesKey:aesSecret};
  const sealed=privateEncrypt({key:rsa.privateKey,padding:constants.RSA_PKCS1_PADDING},Buffer.from(JSON.stringify(authBody))).toString('base64');
  assert.deepEqual(await StspCrypto.response({status:'SUCCEED',errorCode:'200',body:sealed},sc),authBody);
  assert.deepEqual(await StspCrypto.response({status:'SUCCEED',errorCode:'200',body:sealed.slice(0,20)+'\r\n\t '+sealed.slice(20)},sc),authBody);
  await assert.rejects(StspCrypto.response({status:'SUCCEED',errorCode:'200',body:sealed+'\v'},sc),e=>e.kind==='protocol');
  await assert.rejects(StspCrypto.response({status:'SUCCEED',errorCode:'200',body:sealed.slice(0,-1)},sc),e=>e.kind==='protocol');
  const longPlain=JSON.stringify({text:'x'.repeat(600)});const blocks=[];for(let i=0;i<longPlain.length;i+=245){blocks.push(privateEncrypt({key:rsa.privateKey,padding:constants.RSA_PKCS1_PADDING},Buffer.from(longPlain.slice(i,i+245))))}
  assert.equal(new TextDecoder().decode(await StspCrypto.rsa(Buffer.concat(blocks),sc.public_key_base64,true)),longPlain);
  const badPad=new Uint8Array(256);badPad[1]=1;badPad.fill(255,2,8);assert.throws(()=>StspCrypto.unpad(badPad));
  await assert.rejects(StspCrypto.rsa(new Uint8Array(255),sc.public_key_base64,true),e=>e.kind==='protocol');
  await assert.rejects(StspCrypto.response({status:'FAIL',errorCode:'401'},sc),e=>e.kind==='business');
  assert.throws(()=>StspCrypto.unpad(new Uint8Array(256)),e=>e.kind==='protocol');
  const se=await StspCrypto.envelope('/test',{a:'b'},sc,aesSecret);let canonical='';for(const k of Object.keys(se).filter(k=>k!=='sign').sort()){canonical+=k+'='+String(k==='body'?'{"a":"b"}':se[k]).trim()+'&'}
  assert.equal(se.sign,createHash('sha256').update(canonical+'secretKey=secret').digest('base64').toUpperCase());
  const vectors=JSON.parse(readFileSync(new URL('../../go/testdata/vectors.json',import.meta.url),'utf8'));
  assert.equal(await C.appEncrypt(vectors.text,C.bytes(vectors.key),C.bytes(vectors.iv)),vectors.app);
  assert.equal(await C.password('测试-password',vectors.key,vectors.iv),vectors.password);
  assert.equal(C.canonical(vectors.body),vectors.canonical);
  assert.equal(await C.sign(vectors.body,'synthetic-secret','nonce','123'),vectors.sign);
  assert.throws(()=>C.canonical({x:[[]]}));
  const vin='LAAAAAAAAAAAAAAAA';
  const config=Config.fromJson(readFileSync(new URL('../chery/src/main/resources/rawfile/chery_protocol_defaults.json',import.meta.url),'utf8'));
  const cars={status:200,body:JSON.stringify({status:200,data:[{vin,platform:0}]})};
  const fake=(replies)=>({calls:[],async request(method,url,headers,body,timeout){this.calls.push({method,url,headers,body,timeout});if(!replies.length)throw Error('network failure');return replies.shift()}});
  const session=()=>{const s=new Session();s.phone='00000000000';s.app={accessToken:'test-app'};s.sdk={sdk_token:'test-sdk',userId:'test-user'};return s};
  const client=(http)=>{const c=new CheryClient(config,http);c.importSession(session());return c};
  const stspCars={status:200,body:JSON.stringify({status:200,data:[{vin,platform:2}]})};
  const stspOK=async value=>({status:200,body:JSON.stringify({status:'SUCCEED',errorCode:'200',body:Buffer.from(await StspCrypto.aes(Buffer.from(JSON.stringify(value)),aesSecret,false)).toString('base64')})});
  const sh=fake([stspCars,{status:200,body:JSON.stringify({status:'SUCCEED',errorCode:'200',body:sealed})},await stspOK({vin,soc:0,electricEnduranceMileage:120,latitude:30,longitude:110,doorLock:1,trunkDoor:2,acquisitionTime:1234}),stspCars,await stspOK({functions:[]})]);
  const ss=session();ss.sdk.stspUserId='stsp-user';const cc=new CheryClient(config,sh,20000,sc);cc.importSession(ss);
  const state=await cc.state(vin);assert.equal(state.electricitySurplus,0);assert.equal(state.electricitymileage,120);assert.equal(state.lat,30);assert.equal(state.doorLock,'0');assert.equal(state.trunkDoor,'0');assert.equal(state.acquisitionTime,1234);assert(!('latitude' in state));
  await cc.permissions(vin);assert.equal(sh.calls.length,5);assert.equal(sh.calls.filter(x=>x.url.endsWith('/sdkAuth')).length,1);
  assert.equal(sh.calls[1].headers.Access_token,'test-sdk');assert(!cc.exportSession().toJson().includes(aesSecret));
  const firstEnvelope=JSON.parse(sh.calls[1].body);assert.equal(firstEnvelope.apiCode,'/app-vehicle/v1/appKey/sdkAuth');assert.match(firstEnvelope.randomstr,/^[A-Za-z0-9]{32}$/);assert.match(firstEnvelope.transationid,/^test-id[0-9]{22}$/);
  assert.equal(new URL(sh.calls[2].url).pathname,'/app-vehicle/v2/appVehicle/queryVehStatusEV');assert.equal(new URL(sh.calls[4].url).pathname,'/app-vehicle/v1/appVehicle/getVehFuns');
  cc.importSession(ss);sh.calls.length=0;sh.request=async function(method,url,headers,body){this.calls.push({url});return new URL(url).pathname.endsWith('/list')?stspCars:url.endsWith('/sdkAuth')?{status:200,body:JSON.stringify({status:'SUCCEED',errorCode:'200',body:sealed})}:await stspOK({vin})};await cc.state(vin);assert.equal(sh.calls.filter(x=>x.url.endsWith('/sdkAuth')).length,1);
  const blocked=fake([stspCars]);const bc=new CheryClient(config,blocked,20000,sc);bc.importSession(ss);await assert.rejects(bc.submitUnverified('find_car',{controlType:4},vin,true));assert(blocked.calls.length<=1);
  const makeStspClient=(transport)=>{const client=new CheryClient(config,transport,20000,sc);client.importSession(ss);return client};
  const authReply={status:200,body:JSON.stringify({status:'SUCCEED',errorCode:'200',body:sealed})};
  const decodeSTSP=async call=>JSON.parse(new TextDecoder().decode(await StspCrypto.aes(Buffer.from(JSON.parse(call.body).body,'base64'),aesSecret,true)));
  for(const action of ['lock','on','off']) {
    const transport=fake([stspCars,authReply,await stspOK({sendId:'send-1'})]);const ctl=makeStspClient(transport);
    const ticket=action==='lock'?await ctl.lock(vin):await ctl.controls().air(action==='on'?{airType:'0',airControlType:'1',temperature:'24',times:'5'}:{airType:'0',airControlType:'0'},vin,true);
    assert.equal(ticket.platform,2);assert.equal(ticket.seq,'send-1');assert(ticket.accepted);assert.equal(transport.calls.length,3);
    const payload=await decodeSTSP(transport.calls[2]);assert.equal(payload.modelCode,'KX65EV');assert.equal(payload.pcode,'');assert.equal(payload.userId,'stsp-user');assert.equal(payload.vin,vin);
    assert.deepEqual(payload.command,action==='lock'?{code:'Fortification',value:'0'}:action==='on'?{code:'AutoAirConditioner',value:1,extCmd:[{code:'mainAcTemperature',value:24},{code:'viceAcTemperature',value:24}]}:{code:'AutoAirConditioner',value:0});assert(!('times' in payload));
    for(const status of ['CMD_SUCCEED','CMD_START_SUCCEED','CMD_PROCESSING','CMD_FAILED','']) {
      transport.request=async function(method,url,headers,body){this.calls.push({url,body});return await stspOK({sendId:'send-1',status,failedReason:'synthetic reason'})};
      const result=await ctl.commandResult(ticket);assert.equal(result.status,['CMD_SUCCEED','CMD_START_SUCCEED'].includes(status)?'success':status==='CMD_PROCESSING'?'pending':'failed');assert.equal(result.message,'synthetic reason');assert.equal((await decodeSTSP(transport.calls.at(-1))).sendId,'send-1');
    }
    transport.request=async()=>await stspOK({sendId:'other',status:'CMD_SUCCEED'});assert.equal((await ctl.commandResult(ticket)).status,'pending');
  }
  const translated=[['unlock',()=>[],{code:'Fortification',value:'1'}],['engine_start',()=>[],{code:'StartVehicle',value:1}],['engine_stop',()=>[],{code:'StartVehicle',value:2}],['tailgate_open',()=>[],{code:'TRUNK_DOOR',value:1}],['tailgate_close',()=>[],{code:'TRUNK_DOOR',value:2}],['window_close',()=>[],{code:'WINDOW_ALL',value:2}],['window_vent',()=>[],{code:'WINDOW_ALL',value:1}],['window_open',()=>[],{code:'WinSkylight',extCmd:['leftBackWindow','rightBackWindow','leftFrontWindow','rightFrontWindow'].map(code=>({code,value:2}))}]];
  for(const [action,_,expected] of translated){const tr=fake([stspCars,authReply,await stspOK({sendId:'new-command'})]);const ctl=makeStspClient(tr);let ticket;if(action==='unlock')ticket=await ctl.unlock(vin,true);else if(action==='engine_start')ticket=await ctl.startEngine(15,vin);else if(action==='engine_stop')ticket=await ctl.stopEngine(vin,true);else if(action.startsWith('tailgate'))ticket=await ctl.controlTailgate(action.split('_')[1],vin,true);else ticket=await ctl.controlWindows(action.split('_')[1],vin);assert.equal(ticket.platform,2);assert.deepEqual((await decodeSTSP(tr.calls[2])).command,expected)}
  const rawTransport=fake([stspCars,authReply,await stspOK({sendId:'raw-id'})]);const rawClient=makeStspClient(rawTransport);const rawTicket=await rawClient.stspCommand(vin,{code:'BATTERY_BAG_HEAT',value:1,preOutTime:'08:00',extCmd:[{code:'nested',value:false}]},'OTHER','test-pcode');const rawBody=await decodeSTSP(rawTransport.calls[2]);assert.equal(rawBody.modelCode,'OTHER');assert.equal(rawBody.pcode,'test-pcode');assert.equal(rawBody.command.preOutTime,'08:00');assert.equal(rawTicket.action,'stsp_raw');
  for(const command of [{code:''},{code:'x',vin:'override'},{code:'x',path:'/bad'},{code:'x',value:{}},{code:'x',extCmd:[1]},{code:'x',extCmd:Array(33).fill({code:'a'})},{code:'x',bad:{}}]){const tr=fake([]);await assert.rejects(makeStspClient(tr).stspCommand(vin,command));assert.equal(tr.calls.length,0)}
  const heatSeatFields={mSeatHeating:'LEFTHEAT',pSeatHeating:'RIGHTHEAT',blSeatHeating:'BACKLEFTHEAT',bmSeatHeating:'BACKMIDDLEHEAT',brSeatHeating:'BACKRIGHTHEAT'};
  for(const [field,code] of Object.entries(heatSeatFields))for(const level of ['0','1','3']) {
    const tr=fake([stspCars,authReply,await stspOK({sendId:'seat'})]);await makeStspClient(tr).controls().seat({[field]:level},vin,true);
    assert.deepEqual((await decodeSTSP(tr.calls[2])).command,{code:'SEAT_HEATING',value:1,extCmd:[{code,value:level==='0'?8:Number(level)}]});assert.equal(tr.calls.length,3);
  }
  const allHeatOff=Object.fromEntries(Object.keys(heatSeatFields).map(k=>[k,'0']));
  let seatTr=fake([stspCars,authReply,await stspOK({sendId:'off'})]);await makeStspClient(seatTr).controls().seat(allHeatOff,vin,true);assert.deepEqual((await decodeSTSP(seatTr.calls[2])).command,{code:'SEAT_HEATING',value:2});
  seatTr=fake([stspCars,authReply,await stspOK({sendId:'vent'})]);await makeStspClient(seatTr).controls().seat({mSeatAiry:'0',pSeatAiry:'0'},vin,true);assert.deepEqual((await decodeSTSP(seatTr.calls[2])).command,{code:'SEAT_VEN',value:1,extCmd:[{code:'LEFTBLOW',value:8},{code:'RIGHTBLOW',value:8}]});
  for(const p of [{},{mSeatHeating:'1',times:15},{mSeatHeating:'1',pSeatAiry:'1'},{blSeatAiry:'1'},{thrLeftSeatHeating:'1'},{mSeatHeating:'4'},{thrLeftSeatHeating:'5'},{mSeatHeating:'-1'},{mSeatHeating:'3\n'}]) {const tr=fake([stspCars]);await assert.rejects(makeStspClient(tr).controls().seat(p,vin,true));assert(tr.calls.length<=1);}
  const common=JSON.parse(readFileSync(new URL('./stsp_common_vectors.json',import.meta.url),'utf8'));
  const {VehicleCapabilities}=await import('file://'+join(dir,'VehicleCapabilities.mjs'));
  for(const c of common.controls){const tr=fake([stspCars,authReply,await stspOK({sendId:'common'})]);await makeStspClient(tr).submitUnverified(c.action,c.params,vin,true);assert.deepEqual((await decodeSTSP(tr.calls[2])).command,c.command);}
  for(const c of common.invalid){const tr=fake([stspCars]);await assert.rejects(makeStspClient(tr).submitUnverified(c.action,c.params,vin,true));assert(tr.calls.length<=1);}
  for(const [i,body] of common.capabilities.entries()){const view=VehicleCapabilities.stspControls(body).controls;assert.equal(view.lock.service_listed,i===0?true:null);assert.equal(view.air.service_listed,i===0?false:null);assert.equal(view.sunroof.service_listed,i===0?false:null);for(const v of Object.values(view)){assert.equal(v.hardware,null);assert.equal(v.account_authorized,null);assert.equal(v.executable,null);}}
  const sp=VehicleCapabilities.profile({platform:2},'chery',{funs:[{cmdCode:'00717'}]});assert.equal(sp.electric_tailgate_control_listed,true);assert.equal(sp.electric_tailgate_open_authorized,null);
  const {STSPFeatures}=await import('file://'+join(dir,'STSPFeatures.mjs'));
  const features=JSON.parse(readFileSync(new URL('./stsp_feature_vectors.json',import.meta.url),'utf8'));
  for(const c of features.valid){assert.deepEqual(STSPFeatures.command(c.feature,c.params),c.command);const tr=fake([stspCars,authReply,await stspOK({sendId:'feature'})]);await makeStspClient(tr).stspFeature(vin,c.feature,c.params);assert.deepEqual((await decodeSTSP(tr.calls[2])).command,c.command);}
  for(const c of features.invalid){assert.throws(()=>STSPFeatures.command(c.feature,c.params));const tr=fake([]);await assert.rejects(makeStspClient(tr).stspFeature(vin,c.feature,c.params));assert.equal(tr.calls.length,0);}
  const {VehicleHealth}=await import('file://'+join(dir,'VehicleHealth.mjs'));
  const hv=JSON.parse(readFileSync(new URL('./vehicle_health_vectors.json',import.meta.url),'utf8'));
  function subset(expected,actual){if(expected!==null&&typeof expected==='object'){if(Array.isArray(expected)){assert(Array.isArray(actual));assert.equal(expected.length,actual.length);}for(const k of Object.keys(expected)){assert(k in actual);subset(expected[k],actual[k]);}}else if(typeof expected==='number'){assert.equal(typeof actual,'number');assert(Math.abs(expected-actual)<1e-8);}else{assert.equal(actual,expected);}}
  for(const c of hv.valid){const before=JSON.stringify(c.raw);subset(c.expected,VehicleHealth.normalize(c.raw,c.protocol,c.mapping));assert.equal(JSON.stringify(c.raw),before);}
  for(const c of hv.invalid){assert.throws(()=>VehicleHealth.normalize(c.raw,c.protocol,c.mapping));}
  const wrongPlatform=fake([cars]);await assert.rejects(makeStspClient(wrongPlatform).stspCommand(vin,{code:'REMOTE_START_UP',value:0}),e=>e.kind==='unsupported');assert.equal(wrongPlatform.calls.length,1);
  const zeroSend=fake([stspCars,authReply,await stspOK({sendId:'0'})]);await assert.rejects(makeStspClient(zeroSend).lock(vin),e=>e.kind==='uncertain'&&e.ticket.platform===2);assert.equal(zeroSend.calls.length,3);
  for(const temperature of [undefined,'','15','33','NaN']) {const tr=fake([stspCars]);const p={airType:'0',airControlType:'1',times:'5'};if(temperature!==undefined)p.temperature=temperature;await assert.rejects(makeStspClient(tr).controls().air(p,vin,true),e=>e.kind==='invalidInput');assert.equal(tr.calls.length,1)}
  for(const temperature of ['16','32']) {const tr=fake([stspCars,authReply,await stspOK({sendId:'boundary'})]);await makeStspClient(tr).controls().air({airControlType:'1',temperature,times:'5'},vin,true);assert.equal((await decodeSTSP(tr.calls[2])).command.extCmd[0].value,Number(temperature))}
  const uncertainTransport=fake([stspCars,authReply]);await assert.rejects(makeStspClient(uncertainTransport).lock(vin),e=>e.kind==='uncertain'&&e.ticket.platform===2&&!e.ticket.accepted);assert.equal(uncertainTransport.calls.length,3);
  for(const params of [{airControlType:'1',temperature:'24',times:'5',mSeatHeating:'1'},{airControlType:'0',airType:'1'}]){const tr=fake([stspCars]);await assert.rejects(makeStspClient(tr).controls().air(params,vin,true),e=>e.kind==='unsupported');assert.equal(tr.calls.length,1)}
  const missing=fake([stspCars]);const mc=client(missing);await assert.rejects(mc.state(),e=>e.kind==='unsupported');assert.equal(missing.calls.length,1);
  const mismatch=fake([stspCars,{status:200,body:JSON.stringify({status:'SUCCEED',errorCode:'200',body:sealed})},await stspOK({vin:'OTHER'})]);const mm=new CheryClient(config,mismatch,20000,sc);mm.importSession(ss);await assert.rejects(mm.state(),e=>e.kind==='protocol');
  let h=fake([cars,{status:200,body:'{"code":"A00079"}'}]);let c=client(h);let t=await c.startEngine();let b=JSON.parse(h.calls[1].body);assert.equal(b.times,15);assert.equal(b.controlType,'1');assert.equal(b.seq,t.seq);assert(t.accepted);
  h=fake([cars]);c=client(h);await assert.rejects(c.lock(),e=>e.kind==='uncertain' && !e.ticket.accepted);assert.equal(h.calls.length,2);
  h=fake([cars,{status:200,body:'{"code":"DENIED"}'}]);c=client(h);await assert.rejects(c.lock(),e=>e.kind==='business');assert.equal(h.calls.length,2);
  h=fake([cars,{status:200,body:'{"code":"000000","body":{"vin":"other"}}'}]);c=client(h);await assert.rejects(c.state(),e=>e.kind==='protocol');
  h=fake([]);c=client(h);await assert.rejects(c.unlock(),e=>e.kind==='unsupported');await assert.rejects(c.startEngine(0),e=>e.kind==='invalidInput');assert.equal(h.calls.length,0);
  assert.throws(()=>CheryClient.validateControl('engine',{controlType:'1',times:'15'}));assert.throws(()=>CheryClient.validateControl('air',{vin:'other'}));
  h=fake([{status:401,body:''},{status:200,body:'{"status":200,"data":{"accessToken":"renewed"}}'},cars]);c=client(h);let s=session();s.app.refreshToken='test-refresh';c.importSession(s);assert.equal((await c.vehicles()).length,1);assert.equal(h.calls.length,3);
  t=new CommandTicket(vin,'test-seq','lock');for(const result of ['1','2','3','4','5','6']) {const body={content:{vin,data:{seq:t.seq,result}}};assert.equal(CommandResult.parse(body,t).status,['2','5'].includes(result)?'success':'failed');assert.equal(CommandResult.parse(body,new CommandTicket(vin,'other','lock')).status,'pending')}
  assert.equal(CommandResult.parse({content:{vin,data:{seq:t.seq,result:2,hasAsy:1}}},t).status,'intermediate');
  h=fake([]);c=client(h);s=c.exportSession();s.app.accessToken='changed';assert.equal(c.exportSession().app.accessToken,'test-app');assert.equal(s.toString(),'Session(<redacted>)');s.app.password='never-store';assert(!JSON.parse(s.toJson()).app.password);
  const ownConfig=Config.fromJson(JSON.stringify(config));h=fake([cars]);c=new CheryClient(ownConfig,h);c.importSession(session());ownConfig.bff_base='http://invalid.example';await c.vehicles();assert(h.calls[0].url.startsWith('https://'));
  const decrypt=(text)=>{const b=Buffer.from(text.replaceAll('-','+'),'base64');const key=Buffer.from(config.app_body_key_base64,'base64');const d=createDecipheriv('aes-'+key.length*8+'-cbc',key,b.subarray(0,16));return JSON.parse(Buffer.concat([d.update(b.subarray(16)),d.final()]).toString())};
  h=fake([{status:200,body:'{"status":200,"data":null}'},{status:200,body:'{"status":200,"data":{"accessToken":"sms-new"}}'}]);c=client(h);const device=c.exportSession().device_id;
  await c.sendSmsCode('00000000000',{proof:'synthetic'});assert.equal(c.exportSession().sdk.sdk_token,'test-sdk');await c.loginSms('00000000000','001234');
  assert.equal(new URL(h.calls[0].url).pathname,'/api/v1/common/mobile/sms');assert.deepEqual(decrypt(h.calls[0].body),{mobile:'00000000000',template:'register_verification_code',slideVerifyParam:{proof:'synthetic'},version:config.app_version});
  assert.deepEqual(decrypt(h.calls[1].body),{mobile:'00000000000',verificationCode:'001234',source:20,deviceModel:'Google',deviceType:'android',deviceId:device});assert.equal(c.exportSession().app.accessToken,'sms-new');assert.deepEqual(c.exportSession().sdk,{});assert(!c.exportSession().toJson().includes('001234'));
  h=fake([]);c=client(h);await assert.rejects(c.sendSmsCode('00000000000'));assert.equal(h.calls.length,1);assert.equal(c.exportSession().app.accessToken,'test-app');await assert.rejects(c.loginSms('00000000000','123'));assert.equal(h.calls.length,1);
  const dtspCars={status:200,body:JSON.stringify({status:200,data:[{vin,platform:1,vehicleTypeId:'type',autMethod:'1,2'}]})};
  const dtspClient=(h)=>{const cc=client(h);const ss=session();ss.sdk.dtspUserId='dtsp-test';cc.importSession(ss);cc.setControlCredential('opaque');return cc};
  for (const [method,leaf] of [['tripRecordState','switchData'],['lastTrip','lastTime'],['lastTripDetail','lastTimeDetailed']]) {
    h=fake([dtspCars,{status:200,body:JSON.stringify({resultCode:'200',data:{points:[]}})}]);c=dtspClient(h);
    assert.deepEqual(await c[method](vin),{points:[]});
    assert.equal(new URL(h.calls[1].url).pathname,'/cheryAppData/vehicleTripRecord/'+leaf);
    assert.deepEqual(JSON.parse(JSON.parse(h.calls[1].body).data),{vin,...(leaf==='switchData'?{userId:'dtsp-test'}:{})});
  }
  const mappings=[['lock',{lockType:'0'},{doorState:'0'}],['engine',{controlType:'1',times:15},{engineState:'1',engineTime:15}],['window',{controlType:'1'},{windowState:'3'}],['tailgate',{controlType:'0'},{liftgateOperateState:'0'}],['find_car',{controlType:3},{}],['air',{airControlType:'1',times:'15',temperature:'24'},{airState:1,airTime:'15',airTemperature:'24'}]];
  for(const [action,params,expected] of mappings) {
    h=fake([dtspCars,{status:200,body:JSON.stringify({resultCode:'200',data:{seq:'server-seq'}})}]);c=dtspClient(h);
    t=action==='lock'?await c.lock():await c.submitUnverified(action,params,undefined,true);assert.equal(t.platform,1);assert.equal(t.seq,'server-seq');
    const env=JSON.parse(h.calls[1].body);b=JSON.parse(env.data);assert.equal(b.userId,'dtsp-test');assert.equal(b.vin,vin);delete b.userId;delete b.vin;assert.deepEqual(b,expected);
    assert.equal(h.calls[1].headers.access_token,'test-sdk');assert(!h.calls[1].headers.Authorization);assert(!h.calls[1].headers['x-Rc-Pwd']);assert(new URL(h.calls[1].url).pathname.startsWith('/cheryAppControl/vehicleRemoteControl/vehicleCommand/'));
    const signature=env.sign;delete env.sign;const canonical=Object.keys(env).sort().map(k=>k+'='+env[k]+'&').join('')+'secretKey=Zm4LAgCQ1ArUG0lJD1RGxDSj1Q4x3ZiRYUaxgCypOCtt4dV48ruIgXJfZQSi3AKk';assert.equal(signature,createHash('sha256').update(canonical).digest('base64').toUpperCase());
  }
  const seatFields={mSeatHeating:'dSeatHeatingState',pSeatHeating:'pSeatHeatingState',mSeatAiry:'dSeatVentilateState',pSeatAiry:'pSeatVentilateState',blSeatHeating:'lSeatHeatingState2',brSeatHeating:'rSeatHeatingState2',bmSeatHeating:'mSeatHeatingState2',blSeatAiry:'lSeatVentilateState2',brSeatAiry:'rSeatVentilateState2',bmSeatAiry:'mSeatVentilateState2'};
  for(const [source,target] of Object.entries(seatFields)) for(const level of ['0','1','3']) {
    h=fake([dtspCars,{status:200,body:JSON.stringify({resultCode:'200',data:{seq:'seat-seq'}})}]);c=dtspClient(h);
    const ticket=await c.submitUnverified('seat',{[source]:level,times:15},undefined,true);assert.equal(ticket.platform,1);
    assert.equal(new URL(h.calls[1].url).pathname,'/cheryAppControl/vehicleRemoteControl/vehicleCommand/airState');
    assert.deepEqual(JSON.parse(JSON.parse(h.calls[1].body).data),{vin,userId:'dtsp-test',[target]:level,airTime:'15'});
  }
  for(const params of [{},{times:15},{mSeatHeating:'1',airControlType:'1'},{unknown:'1'}]) {
    h=fake([dtspCars]);c=dtspClient(h);await assert.rejects(c.submitUnverified('seat',params,undefined,true));assert(h.calls.length<=1);
  }
  const ticket=new CommandTicket(vin,'server-seq','lock',true,1);
  for(const [fields,status] of [[{result:0,num:0},'intermediate'],[{result:0,asyncLater:1},'intermediate'],[{result:0,num:1},'success'],[{result:1,codeList:[{code:'10'}]},'failed'],[{result:0,vin:'other'},'pending']]) {
    h=fake([{status:200,body:JSON.stringify({resultCode:'200',data:{vin,seq:ticket.seq,...fields}})}]);c=dtspClient(h);assert.equal((await c.commandResult(ticket)).status,status);assert.equal(new URL(h.calls[0].url).pathname,'/cheryAppControl/remoteResult/find');assert.deepEqual(JSON.parse(JSON.parse(h.calls[0].body).data),{vin,seq:ticket.seq});
  }

  for (const [message,want] of [['车内有钥匙，无法远控','车内有钥匙，无法远控'],[null,''],[12,'']]) {
    const t=new CommandTicket(vin,'message-seq','engine_start',true,1);
    const body={vin,seq:t.seq,result:1,codeMsg:message,codeList:[{code:'12'}]};
    h=fake([{status:200,body:JSON.stringify({resultCode:'200',data:body})}]);c=dtspClient(h);
    const r=await c.commandResult(t);assert.equal(r.message,want);assert.equal(r.status,'failed');assert.deepEqual(r.reasons,[{code:'12'}]);
    body.vin='other';h=fake([{status:200,body:JSON.stringify({resultCode:'200',data:body})}]);c=dtspClient(h);assert.equal((await c.commandResult(t)).message,'');
  }
  assert.equal(new CommandResult('success').message,'');
  h=fake([dtspCars]);c=dtspClient(h);await assert.rejects(c.submitUnverified('warm_power',{value:'1'},undefined,true));assert.equal(h.calls.length,1);await assert.rejects(c.commandResult(new CommandTicket(vin,'','lock',false,1)));assert.equal(h.calls.length,1);
  h=fake([dtspCars]);c=dtspClient(h);await assert.rejects(c.lock(),e=>e.kind==='uncertain' && e.ticket.platform===1 && e.ticket.seq==='');assert.equal(h.calls.length,2);
  h=fake([dtspCars,{status:200,body:JSON.stringify({resultCode:'200',data:JSON.stringify({vin,doorLock:0})})}]);c=dtspClient(h);assert.equal((await c.state()).doorLock,0);assert.equal(new URL(h.calls[1].url).pathname,'/cheryAppData/vehicleRealtimeData/getVehicleConditionData');
  h=fake([dtspCars,{status:200,body:JSON.stringify({resultCode:'200',data:[]})}]);c=dtspClient(h);await c.permissions();assert.deepEqual(JSON.parse(JSON.parse(h.calls[1].body).data),{vin,vehicleTypeId:'type',appRoleTypeList:[1,2]});
  const {ControlCatalog}=await import('file://'+join(dir,'ControlCatalog.mjs'));
  const controlFixture=JSON.parse(readFileSync(new URL('./control_vectors.json',import.meta.url),'utf8'));const controlRows=controlFixture.cases;for(const edge of controlFixture.canonical_cases) assert.equal(C.canonical(edge.body),edge.expected);
  for(const row of controlRows) {
    h=fake([cars,{status:200,body:'{"code":"A00079"}'}]);c=client(h);c.setControlCredential('opaque-test');
    t=await c.submitUnverified(row.action,row.params,undefined,true);b=JSON.parse(h.calls[1].body);
    assert.equal(new URL(h.calls[1].url).pathname,row.path);assert.equal(b.vin,vin);assert.equal(b.seq,t.seq);assert.equal(b.clientType,1);delete b.vin;delete b.seq;delete b.clientType;assert.deepEqual(b,row.expected);
    assert.equal(h.calls[1].headers['x-Rc-Pwd'],'opaque-test');assert(!h.calls[0].headers['x-Rc-Pwd']);
  }
  h=fake([]);c=client(h);for(const [action,params] of [['heating_control',{mainSwitch:1,airType:0}],['warm_power',{value:'0'}],['warm_power',{value:'2',code:'other'}],['eagle_eye_find_car',{eagleEyeCtrlType:2}],['ota_upgrade_plan',{otaTaskId:'synthetic',planList:['date']}]])await assert.rejects(c.submitUnverified(action,params,undefined,true),e=>e.kind==='invalidInput');
  await assert.rejects(c.controls().warmPower({value:'2'}),e=>e.kind==='unsupported');assert.throws(()=>c.setControlCredential('bad\r\nvalue'));assert.equal(h.calls.length,0);assert.equal(Object.keys(ControlCatalog.all()).length,53);
  // Actor-style busy gate remains locked across awaits.
  let release;h={async request(){await new Promise(r=>{release=r});return cars}};c=client(h);const pending=c.vehicles();while(!release)await new Promise(r=>setTimeout(r,1));await assert.rejects(c.vehicles(),e=>e.kind==='busy');release();await pending;
  const {ZhiyunClient: ZClient,ZhiyunSession: ZSession,ZhiyunCommand: ZCommand}=await import('file://'+join(dir,'Zhiyun.mjs'));
  const zrows=JSON.parse(readFileSync(new URL('./zhiyun_vectors.json',import.meta.url),'utf8')).cases;
  for(const row of zrows){const p=row.params;const w=new ZCommand(row.action,p.minutes??5,p.temperature??24,p.air_type??1,p.sunroof_type).wire();assert.equal(w.instruction,row.instruction);assert.deepEqual(w.parameters,row.expected)}
  const zs=()=>{const s=new ZSession();s.deviceId='own-device';s.globalId='fixture-session';return s};
  const zr=(data)=>({status:200,body:JSON.stringify(data)});
  const zcars=zr({resultCode:'0200',data:{vehicleList:[{vin}]}}), zaccepted=zr({resultCode:'0200',data:{result:'1',seq:'fixture-seq'}});
  const zstate=(seq,result)=>zr({resultCode:'0200',data:{vin,seq,result,msg:'fixture'}});
  h=fake([zcars,zaccepted,zstate('old','0'),zstate('fixture-seq','5'),zstate('fixture-seq','0')]);c=new ZClient(zs(),h);
  t=await c.submit(new ZCommand('lock'),vin,'native_passwordless');await assert.rejects(c.submit(new ZCommand('lock'),vin,'native_passwordless'),e=>e.kind==='unresolved');
  for(const expected of ['pending','requires_vehicle_confirmation','succeeded']) assert.equal((await c.receipt(t)).status,expected);
  assert(!('safePasswd' in JSON.parse(h.calls[1].body).data));assert.equal(c.outstandingTicket(),undefined);
  h=fake([zcars,zr({resultCode:'0200',data:{result:'1'}})]);c=new ZClient(zs(),h);
  await assert.rejects(c.submit(new ZCommand('lock'),vin,'native_passwordless'),e=>e.kind==='uncertain');
  await assert.rejects(c.submit(new ZCommand('lock'),vin,'native_passwordless'),e=>e.kind==='unresolved');assert.equal(h.calls.length,2);
  h=fake([zr({resultCode:'0200'}),zr({resultCode:'0843',resultMsg:'device challenge'})]);c=new ZClient(zs(),h);
  await assert.rejects(c.login('00000000000','123456'),e=>e.code==='0843');assert.equal(h.calls.length,2);assert.equal(c.exportSession().globalId,'');
  const {VehicleEnergy}=await import('file://'+join(dir,'VehicleEnergy.mjs'));
  const energyRows=JSON.parse(readFileSync(new URL('./energy_vectors.json',import.meta.url),'utf8')).cases;
  for(const row of energyRows){const before=JSON.stringify(row.state);assert.deepEqual(VehicleEnergy.fromState(row.state).toJson(),row.expected,row.name);assert.equal(JSON.stringify(row.state),before)}
  for(const n of [NaN,Infinity,-Infinity]) assert.deepEqual(VehicleEnergy.fromState({electricitySurplus:n,electricitymileage:n}).toJson(),{battery_percent:null,electric_range:null});
  const {ZhiyunResponses}=await import('file://'+join(dir,'ZhiyunResponses.mjs'));
  const responseVectors=JSON.parse(readFileSync(new URL('./zhiyun_response_vectors.json',import.meta.url),'utf8'));
  for(const row of responseVectors.state_cases){const raw=structuredClone(row.raw);assert.deepEqual(ZhiyunResponses.state(raw),row.expected,row.name);assert.deepEqual(raw,row.raw)}
  for(const row of responseVectors.receipt_cases) assert.deepEqual(ZhiyunResponses.receipt(row.legacy_status,row.result,row.message,row.raw),row.expected);
  assert.deepEqual(ZhiyunResponses.error('service','0838','无操作权限'),{schema_version:1,protocol:'zhiyun0300',status:'error',error_kind:'service',code:'0838',message:'无操作权限',automatic_retry:false});
  h=fake([zr({resultCode:'0200',data:{vin,airState:'1'}})]);c=new ZClient(zs(),h);assert.equal((await c.normalizedVehicleState(vin)).air,'on');assert.equal(h.calls.length,1);

  assert.equal(VehicleCapabilities.code(1e30),null);assert.equal(VehicleCapabilities.code('1000000000000000000000000000000'),'1000000000000000000000000000000');
  const cap=JSON.parse(readFileSync(new URL('./vehicle_capability_vectors.json',import.meta.url),'utf8'));
  for(const row of cap.path_cases) assert.equal(VehicleCapabilities.zhiyunPermission(row.body,row.path),row.expected);
  for(const row of cap.listed_cases) assert.equal(VehicleCapabilities.cheryPermissionListed(row.body,row.id),row.expected);
  for(const row of cap.profile_cases){const before=JSON.stringify(row.vehicle);assert.deepEqual(VehicleCapabilities.profile(row.vehicle,row.protocol,row.permissions),row.expected);assert.equal(JSON.stringify(row.vehicle),before)}
  assert.throws(()=>VehicleCapabilities.zhiyunPermission({},[]),e=>e.kind==='invalid_input');
  for(const flag of ['0',1,null,true,'other']){
    const car={vin};if(flag!==null)car.isBluetoothAuth=flag;
    h=fake([zr({resultCode:'0200',data:{vehicleList:[car]}}),zr({resultCode:'0200',data:{authoriy:{}}})]);c=new ZClient(zs(),h);await c.permissions(vin);
    assert.deepEqual(h.calls.map(x=>JSON.parse(x.body).serviceType),['900','972']);
    const d=JSON.parse(h.calls[1].body).data;assert.equal(d.vin,vin);
    if(flag==='0'||flag===1)assert.equal(d.isBluetoothAuth,String(flag));else assert(!('isBluetoothAuth' in d));
  }
  h=fake([]);c=new ZClient(zs(),h);await assert.rejects(c.permissions(''),e=>e.kind==='invalid_input');assert.equal(h.calls.length,0);
  h=fake([zr({resultCode:'0200',data:{vehicleList:[{vin}]}}),zr({resultCode:'0838',resultMsg:'denied'})]);c=new ZClient(zs(),h);await assert.rejects(c.permissions(vin),e=>e.code==='0838');assert.equal(h.calls.length,2);
  h=fake([zr({resultCode:'0200',data:{vehicleList:[{vin:'wrong'}]}})]);c=new ZClient(zs(),h);await assert.rejects(c.permissions(vin),e=>e.kind==='invalid_input');assert.equal(h.calls.length,1);
  h=fake([zr({resultCode:'0200',data:{vehicleList:[{vin},{vin}]}})]);c=new ZClient(zs(),h);await assert.rejects(c.permissions(vin),e=>e.kind==='invalid_input');assert.equal(h.calls.length,1);
  h=fake([zr({resultCode:'0200',data:{vehicleList:[{vin}]}}),zr({resultCode:'0200',data:[]})]);c=new ZClient(zs(),h);await assert.rejects(c.permissions(vin),e=>e.kind==='protocol');assert.equal(h.calls.length,2);
  // Explicit-VIN NTSP bridge: valid session, no vehicle-list lookup or platform override.
  h=fake([{status:200,body:JSON.stringify({code:'000000',body:{vin,electricitySurplus:'80'}})}]);c=client(h);
  const explicitParams={vin,fixture:1};const explicitBefore=JSON.stringify(explicitParams);
  assert.equal((await c.queryNtspVehicle(vin,'/asd/v1/rt/data',explicitParams)).electricitySurplus,'80');assert.equal(JSON.stringify(explicitParams),explicitBefore);
  assert.equal(h.calls.length,1);assert.equal(new URL(h.calls[0].url).pathname,'/asd/v1/rt/data');assert.equal(JSON.parse(h.calls[0].body).vin,vin);assert.equal(h.calls[0].headers.Authorization,'test-sdk');
  h=fake([{status:200,body:JSON.stringify({code:'000000',body:JSON.stringify({vin,odometer:'10'})})}]);c=client(h);assert.equal((await c.readNtspState(vin)).odometer,'10');assert.equal(h.calls.length,1);
  h=fake([]);c=client(h);
  for(const bad of ['',vin.toLowerCase(),'IAAAAAAAAAAAAAAAA','OAAAAAAAAAAAAAAAA','QAAAAAAAAAAAAAAAA',vin.slice(1),vin+'A',vin+'\n']) {await assert.rejects(c.queryNtspVehicle(bad,'/asd/v1/rt/data'),e=>e.kind==='invalidInput');await assert.rejects(c.readNtspState(bad),e=>e.kind==='invalidInput')}
  for(const path of ['/asc/v1/vc/lockControl','/asd/v1/rt/data?write=1','https://invalid.example/asd/v1/rt/data'])await assert.rejects(c.queryNtspVehicle(vin,path),e=>e.kind==='unsupported');
  for(const other of ['different',null,0])await assert.rejects(c.queryNtspVehicle(vin,'/asd/v1/rt/data',{vin:other}),e=>e.kind==='invalidInput');assert.equal(h.calls.length,0);
  for(const body of [{vin:'wrong'},[],null]){h=fake([{status:200,body:JSON.stringify({code:'000000',body})}]);c=client(h);await assert.rejects(c.readNtspState(vin),e=>e.kind==='protocol');assert.equal(h.calls.length,1)}
  h=fake([{status:200,body:JSON.stringify({code:'DENIED',message:'fixture denial'})}]);c=client(h);await assert.rejects(c.readNtspState(vin),e=>e.kind==='business'&&e.code==='DENIED');assert.equal(h.calls.length,1);
  h=fake([{status:200,body:JSON.stringify({status:200,data:[{vin,platform:2}]})}]);c=client(h);await assert.rejects(c.state(vin),e=>e.kind==='unsupported');assert.equal(h.calls.length,1);assert.equal(new URL(h.calls[0].url).pathname,'/web/chery/car-service/v2/car-manage/list');
  // QQ app-specific manual image/SMS login wire vectors and isolated session transition.
  for(const rows of [[{vinCode:vin}],[]]){
    h=fake([{status:200,body:JSON.stringify({code:0,data:rows})}]);c=client(h);const token=c.exportSession().app.accessToken;
    assert.deepEqual(await c.qqVehicles(),rows);assert.equal(h.calls.length,1);assert.equal(h.calls[0].method,'GET');assert.equal(h.calls[0].body,undefined);
    assert.equal(h.calls[0].headers.Authorization2,token);assert.equal(h.calls[0].headers.Authorization,undefined);assert.equal(h.calls[0].headers['x-Rc-Pwd'],undefined);
  }
  for(const rows of [null,{},[{}]]){h=fake([{status:200,body:JSON.stringify({code:0,data:rows})}]);c=client(h);await assert.rejects(c.qqVehicles(),e=>e.kind==='protocol')}
  for(const enabled of [true,false]){
    h=fake([{status:200,body:'{"code":"A00079"}'}]);c=client(h);
    await c.setQQChargeSchedule(vin,'23:55','09:00',[1,2,3,4,5,6,7],enabled);
    const b=JSON.parse(h.calls[0].body);assert.equal(b.mainSwitch,enabled?1:0);assert.equal(b.chargeAppointPlans[0].startTime,1435);assert.equal(b.chargeAppointPlans[0].timeConsuming,545);
    await assert.rejects(c.controlQQCharging(vin,true),e=>e.kind==='unsupported');
    for(const [a,z,days] of [['24:00','09:00',[1]],['23:55','09:00',[]],['23:55','09:00',[1,1]]])await assert.rejects(c.setQQChargeSchedule(vin,a,z,days),e=>e.kind==='invalidInput');
    assert.equal(h.calls.length,1);
    h=fake([{status:200,body:'{"code":"A00079"}'}]);c=client(h);await c.controlQQCharging(vin,enabled,true);
    assert.equal(new URL(h.calls[0].url).pathname,'/asc/v1/vc/chargeStartStopControl');assert.equal(JSON.parse(h.calls[0].body).controlType,enabled?'1':'0');
  }
  for(const action of ['lock','unlock','window_open','window_close','window_vent','air_on','air_off']){
    h=fake([{status:200,body:'{"code":"A00079"}'}]);c=client(h);
    const ticket=await c.qqControl(vin,action);assert.equal(ticket.accepted,true);assert.equal(ticket.action,action);assert.equal(h.calls.length,1);
    assert(new URL(h.calls[0].url).pathname.startsWith('/asc/v1/vc/'));const body=JSON.parse(h.calls[0].body);assert.equal(body.vin,vin);
    if(action==='air_on'){assert.equal(body.temperature,'25');assert.equal(body.times,'5')}
    await assert.rejects(c.qqControl(vin,'find_car'),e=>e.kind==='unsupported');
    await assert.rejects(c.qqControl(vin+'\n','lock'),e=>e.kind==='invalidInput');assert.equal(h.calls.length,1);
  }
  const {QQLoginProtocol: Q,QQLoginError}=await import('file://'+join(dir,'QQLogin.mjs'));
  const qv=JSON.parse(readFileSync(new URL('./qq_login_vectors.json',import.meta.url),'utf8'));
  for(const row of qv.encrypt_cases)assert.equal(await Q.encrypt(row.plain),row.encrypted);
  for(const row of qv.requests){const qb=row.name==='image'?await Q.imageBody(qv.phone):row.name==='sms'?await Q.smsBody(qv.phone,qv.image_code):await Q.loginBody(qv.phone,qv.code);assert.deepEqual(qb,row.body);const headers=await Q.headers(row.path,qb,qv.device_id,qv.timestamp,qv.nonce);assert.equal(headers.sign,row.sign);assert.equal(headers['app-v'],'1.0.11');assert.equal(headers.url,row.path)}
  h=fake([{status:200,body:JSON.stringify({code:0,data:{imageBase64:'fixture-image-base64'}})},{status:200,body:'{"code":0,"data":null}'},{status:200,body:JSON.stringify({code:0,data:{token:'qq-fixture-token',tokenExpireTime:4102444800000,refreshToken:'QQ-refresh-never-store'}})}]);c=client(h);c.setControlCredential('old-control-credential');
  const qold=c.exportSession().toJson(),qdevice=c.exportSession().device_id;
  assert.equal(await c.qqImageChallenge(qv.phone),'fixture-image-base64');assert.equal(c.exportSession().toJson(),qold);
  await c.sendQQSMS(qv.phone,qv.image_code);assert.equal(c.exportSession().toJson(),qold);await c.loginQQSMS(qv.phone,qv.code);
  assert.equal(c.exportSession().device_id,qdevice);assert.equal(c.exportSession().phone,qv.phone);assert.deepEqual(c.exportSession().app,{accessToken:'qq-fixture-token',expireAt:4102444800000});assert.deepEqual(c.exportSession().sdk,{});assert(!c.exportSession().toJson().includes(qv.code));assert(!c.exportSession().toJson().includes('QQ-refresh-never-store'));
  for(let i=0;i<h.calls.length;i++){assert.equal(new URL(h.calls[i].url).origin,'https://qq-app.mychery.com');assert.equal(new URL(h.calls[i].url).pathname,qv.requests[i].path);assert.deepEqual(JSON.parse(h.calls[i].body),qv.requests[i].body);assert(!Object.keys(h.calls[i].headers).some(k=>['authorization2','authorization','x-rc-pwd'].includes(k.toLowerCase())));assert.equal(h.calls[i].headers['device-id'],qdevice);assert.match(h.calls[i].headers.nonce,/^[a-f0-9]{10}$/)}
  h=fake([{status:200,body:JSON.stringify({code:'4001',msg:'图片验证码过期'})}]);c=client(h);const qbefore=c.exportSession().toJson();await assert.rejects(c.sendQQSMS(qv.phone,qv.image_code),e=>e instanceof QQLoginError&&e.code==='4001'&&e.serverMessage==='图片验证码过期');assert.equal(c.exportSession().toJson(),qbefore);assert.equal(h.calls.length,1);
  for(const token of ['',null,42,'bad\r\ntoken']){h=fake([{status:200,body:JSON.stringify({code:0,data:{token}})}]);c=client(h);const before=c.exportSession().toJson();await assert.rejects(c.loginQQSMS(qv.phone,qv.code),e=>e.kind==='protocol');assert.equal(c.exportSession().toJson(),before);assert.equal(h.calls.length,1)}
  h=fake([]);c=client(h);const transportBefore=c.exportSession().toJson();await assert.rejects(c.loginQQSMS(qv.phone,qv.code));assert.equal(h.calls.length,1);assert.equal(c.exportSession().toJson(),transportBefore);
  h=fake([]);c=client(h);for(const phone of ['',qv.phone+'\n',qv.phone.slice(1)])await assert.rejects(c.qqImageChallenge(phone),e=>e.kind==='invalidInput');for(const code of ['123',qv.code+'\n','123456789'])await assert.rejects(c.loginQQSMS(qv.phone,code),e=>e.kind==='invalidInput');for(const image of ['',' ','x'.repeat(33),'bad\r\n'])await assert.rejects(c.sendQQSMS(qv.phone,image),e=>e.kind==='invalidInput');assert.equal(h.calls.length,0);
  for(const device of ['','bad\r\n'])await assert.rejects(Q.headers(qv.requests[0].path,qv.requests[0].body,device),e=>e.kind==='invalidInput');c=client(h);const badDeviceSession=c.exportSession();badDeviceSession.device_id='bad\r\n';c.importSession(badDeviceSession);await assert.rejects(c.qqImageChallenge(qv.phone),e=>e.kind==='invalidInput');assert.equal(h.calls.length,0);
  h=fake([{status:200,body:'{"code":0,"data":{"token":"qq-fixture-token"}}'},{status:200,body:'{"status":200,"data":{"sdk_token":"new-sdk","userId":"new-user"}}'},{status:200,body:JSON.stringify({code:'000000',body:{vin}})}]);c=client(h);c.setControlCredential('old-control-credential');await c.loginQQSMS(qv.phone,qv.code);assert.deepEqual(c.exportSession().app,{accessToken:'qq-fixture-token'});assert.equal((await c.readNtspState(vin)).vin,vin);assert(!('x-Rc-Pwd' in h.calls[2].headers));assert.equal(h.calls.length,3);assert.equal(new URL(h.calls[1].url).pathname,'/web/chery/car-service/v2/car-appsdk/getTspSdkToken');
  // Optional host journal runs before the first physical command, and failures abort transport.
  h=fake([cars,{status:200,body:'{"code":"A00079"}'}]);let journal;
  c=new CheryClient(config,h,20000,ticket=>{assert.equal(h.calls.length,1);journal=ticket});c.importSession(session());t=await c.lock(vin);assert.equal(journal.seq,t.seq);
  h=fake([cars]);c=new CheryClient(config,h,20000,()=>{throw Error('secure storage unavailable')});c.importSession(session());await assert.rejects(c.lock(vin),/secure storage/);assert.equal(h.calls.length,1);
  console.log('PASS: ArkTS source contract suite (mocked platform crypto/HTTP; no vehicle requests)');
} finally {rmSync(dir,{recursive:true,force:true})}
