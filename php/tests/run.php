<?php
declare(strict_types=1);
require __DIR__.'/../autoload.php';
use CheryVehicleSDK\{Crypto,Client,EncryptedFileStore,CommandTicket,Transport,TransportException,CommandUncertainException,HttpException,SdkException,ProtocolException};
$count=0;
function check(bool $ok,string $label): void {global $count;$count++;if(!$ok){throw new RuntimeException($label);}}
$v=json_decode(file_get_contents(__DIR__.'/vectors.json'),true,512,JSON_THROW_ON_ERROR);
check(Crypto::appEncrypt($v['text'],$v['key'],$v['iv'])===$v['app'],'app vector');
check(Crypto::loginPassword('测试-password',$v['key'],$v['iv'])===$v['password'],'password vector');
check(Crypto::canonical($v['body'])===$v['canonical'],'canonical');
check(Crypto::sign($v['body'],'synthetic-secret','nonce','123')===$v['sign'],'sign');
$dir=sys_get_temp_dir().'/chery-sdk-test-'.bin2hex(random_bytes(8));mkdir($dir,0700);$path=$dir.'/session';
try {$store=new EncryptedFileStore($path,str_repeat("\0",32));$store->save(['version'=>1,'app'=>['accessToken'=>'synthetic','password'=>'never-save']]);$s=$store->load();check($s['app']['accessToken']==='synthetic'&&!isset($s['app']['password']),'cache whitelist');$raw=file_get_contents($path);check(!str_contains($raw,'synthetic'),'encrypted');$raw[strlen($raw)-1]=chr(ord($raw[strlen($raw)-1])^1);file_put_contents($path,$raw);try{$store->load();check(false,'tamper accepted');}catch(SdkException){check(true,'tamper rejected');}}finally{@unlink($path);rmdir($dir);}
const VIN='LAAAAAAAAAAAAAAAA';
final class FakeTransport implements Transport {
 public int $calls=0;
 public function __construct(private int $status){}
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array{
  if(str_contains($url,'car-manage/list')){return ['status'=>200,'body'=>json_encode(['status'=>200,'data'=>[['vin'=>VIN,'platform'=>0,'autMethod'=>'1,2','vehicleTypeId'=>'test']]])];}
  $this->calls++;check(str_ends_with($url,'lockControl'),'command path');check(json_decode($body,true)['lockType']==='0','lockType');
  if($this->status===0){throw new TransportException('connection lost');}
  return ['status'=>$this->status,'body'=>'{"code":"A00079"}'];
 }
}
foreach([0,503,400,200] as $status){$http=new FakeTransport($status);$client=new Client(transport:$http);$client->importSession(['version'=>1,'app'=>['accessToken'=>'synthetic'],'sdk'=>['sdk_token'=>'synthetic','userId'=>'test']]);try{$ticket=$client->lock();check($status===200&&$ticket->accepted,'acceptance');}catch(CommandUncertainException $e){check(in_array($status,[0,503],true)&&$e->ticket->seq!=='','uncertain ticket');}catch(HttpException $e){check($status===400&&$e->httpStatus===400,'4xx');}check($http->calls===1,'command retried');}
$ticket=new CommandTicket(VIN,'seq','lock');foreach([['other','5','0','pending'],['seq','2','1','intermediate'],['seq','2','0','success'],['seq','5','1','success'],['seq','3','0','failed']] as [$seq,$code,$asy,$want]){check(Client::parseResult(['content'=>['vin'=>VIN,'data'=>['seq'=>$seq,'result'=>$code,'hasAsy'=>$asy]]],$ticket)->status===$want,'receipt');}
$client=new Client();try{$client->unlock();check(false,'unlock guard');}catch(SdkException){check(true,'unlock guard');}
try{$client->queryNtsp('/asc/v1/vc/lockControl');check(false,'read guard');}catch(SdkException){check(true,'read guard');}
echo "PASS: $count checks\n";
final class RefreshTransport implements Transport {
 public int $reads=0;public int $refresh=0;
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array{
  if(str_contains($url,'refresh-token')){$this->refresh++;return ['status'=>200,'body'=>'{"status":200,"data":{"accessToken":"new"}}'];}
  $this->reads++;return ['status'=>401,'body'=>'{}'];
 }
}
$http=new RefreshTransport();$c=new Client(transport:$http);$c->importSession(['version'=>1,'app'=>['accessToken'=>'old','refreshToken'=>'refresh']]);try{$c->vehicles();check(false,'refresh bounded');}catch(HttpException){check($http->reads===2&&$http->refresh===1,'refresh bounded');}
echo "PASS: $count total checks including token refresh\n";
final class ControlsTransport implements Transport {
 public array $bodies=[];public bool $fail=false;
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  if(str_contains($url,'car-manage/list')){return ['status'=>200,'body'=>json_encode(['status'=>200,'data'=>[['vin'=>VIN,'platform'=>0]]])];}
  $this->bodies[]=json_decode($body,true);return ['status'=>200,'body'=>$this->fail?'{"code":"A08810","message":"synthetic diagnostic"}':'{"code":"A00079"}'];
 }
}
$h=new ControlsTransport();$c=new Client(transport:$h);$c->importSession(['version'=>1,'app'=>['accessToken'=>'synthetic'],'sdk'=>['sdk_token'=>'synthetic','userId'=>'test']]);
$c->startEngine();check($h->bodies[0]['controlType']==='1'&&$h->bodies[0]['times']===15,'engine schema');
foreach(['close'=>'0','open'=>'1','vent'=>'2'] as $mode=>$value){$c->controlWindows($mode);check(end($h->bodies)['controlType']===$value,'window schema');}
$n=count($h->bodies);
foreach([fn()=>$c->startEngine(0),fn()=>$c->controlWindows('invalid'),fn()=>$c->stopEngine(),fn()=>$c->submitUnverified('engine',['controlType'=>'1'],allowUnverified:true),fn()=>$c->submitUnverified('air',['airControlType'=>'1','times'=>15],allowUnverified:true)] as $call){try{$call();check(false,'invalid control');}catch(SdkException){check(true,'invalid rejected');}}
check(count($h->bodies)===$n,'invalid not sent');
echo "PASS: $count total checks for v0.2.0\n";

$h->fail=true;
try {$c->startEngine();check(false,'business failure');}
catch(\CheryVehicleSDK\BusinessException $e){check($e->serverMessage==='synthetic diagnostic'&&!str_contains($e->getMessage(),'synthetic diagnostic'),'business message preserved');}
echo "PASS: $count final checks\n";

final class SMSTransport implements Transport {
 public array $payloads=[];public bool $fail=false;
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  $config=Client::defaultConfig();
  $blob=base64_decode(str_replace('-','+',$body),true);$plain=openssl_decrypt(substr($blob,16),'aes-256-cbc',base64_decode($config['app_body_key_base64']),OPENSSL_RAW_DATA,substr($blob,0,16));
  $p=json_decode($plain,true,512,JSON_THROW_ON_ERROR);$this->payloads[]=$p;
  check(str_starts_with($url,$config['auth_base']),'SMS auth base');
  if($this->fail){throw new TransportException('synthetic');}
  return ['status'=>200,'body'=>str_contains($url,'mobile-code-login')?'{"status":200,"data":{"accessToken":"sms-new"}}':'{"status":200,"data":null}'];
 }
}
$h=new SMSTransport();$c=new Client(transport:$h);$c->importSession(['version'=>1,'phone'=>'00000000000','device_id'=>'test-device','app'=>['accessToken'=>'old'],'sdk'=>['sdk_token'=>'old-sdk']]);
$c->sendSmsCode('00000000000',['proof'=>'synthetic']);$c->loginSms('00000000000','001234');
check($h->payloads[0]['template']==='register_verification_code'&&$h->payloads[0]['slideVerifyParam']===['proof'=>'synthetic'],'SMS send fields');
check($h->payloads[1]===['mobile'=>'00000000000','verificationCode'=>'001234','source'=>20,'deviceModel'=>'Google','deviceType'=>'android','deviceId'=>'test-device'],'SMS login fields');
$h->fail=true;$n=count($h->payloads);try{$c->sendSmsCode('00000000000');check(false,'SMS network expected');}catch(TransportException){check(count($h->payloads)===$n+1,'SMS no retry');}
try{$c->loginSms('00000000000','123');check(false,'short code accepted');}catch(SdkException){check(count($h->payloads)===$n+1,'short code no request');}
echo "PASS: $count including SMS checks\n";

final class ExpandedControlTransport implements Transport {
 public array $requests=[];
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  if(str_contains($url,'car-manage/list')){check(!isset($headers['x-Rc-Pwd']),'credential not leaked to BFF');return ['status'=>200,'body'=>json_encode(['status'=>200,'data'=>[['vin'=>VIN,'platform'=>0]]])];}
  $this->requests[]=['path'=>parse_url($url,PHP_URL_PATH),'headers'=>$headers,'body'=>json_decode($body,true)];return ['status'=>200,'body'=>'{"code":"A00079"}'];
 }
}
$fixture=json_decode(file_get_contents(__DIR__.'/control_vectors.json'),true,512,JSON_THROW_ON_ERROR);
foreach(json_decode(file_get_contents(__DIR__.'/control_vectors.json'))->canonical_cases as $edge){check(Crypto::canonical($edge->body)===$edge->expected,'canonical nested-object edge');}
foreach($fixture['cases'] as $row){
 $http=new ExpandedControlTransport();$c=new Client(transport:$http);$c->importSession(['version'=>1,'app'=>['accessToken'=>'test-app'],'sdk'=>['sdk_token'=>'test-sdk','userId'=>'test-user']]);$c->setControlCredential('opaque-test');
 $method=preg_replace_callback('/_([a-z])/',fn($m)=>strtoupper($m[1]),$row['action']);$ticket=$c->controls()->$method($row['params'],allowUnverified:true);
 $request=$http->requests[0];check($ticket->accepted&&count($http->requests)===1&&$request['path']===$row['path'],'expanded control path/acceptance');
 check(($request['headers']['x-Rc-Pwd']??'')==='opaque-test','opaque control header');
 $body=$request['body'];check($body['vin']===VIN&&$body['seq']===$ticket->seq&&$body['clientType']===1,'expanded common fields');unset($body['vin'],$body['seq'],$body['clientType']);
 check($body==$row['expected'],'expanded wire body');
}
check(count(Client::controlCatalog())===53,'53 variants');
foreach([['heating_control',['mainSwitch'=>1,'airType'=>0]],['warm_power',['value'=>'0']],['warm_power',['value'=>'2','code'=>'other']],['eagle_eye_find_car',['eagleEyeCtrlType'=>2]],['ota_upgrade_plan',['otaTaskId'=>'synthetic','planList'=>['date']]]] as [$action,$params]){try{\CheryVehicleSDK\ControlCatalog::prepare($action,$params);check(false,'invalid expanded control');}catch(SdkException){check(true,'invalid expanded control rejected');}}
echo "PASS: $count total control checks\n";

require __DIR__.'/dtsp.php';
require __DIR__.'/zhiyun.php';
require __DIR__.'/energy.php';
require __DIR__.'/zhiyun_responses.php';
require __DIR__.'/capabilities.php';
require __DIR__.'/ntsp_vehicle_read.php';

require __DIR__."/qq_login.php";

require __DIR__."/stsp.php";

require __DIR__."/stsp_experimental.php";

require __DIR__."/seat_adapters.php";

require __DIR__.'/stsp_common.php';

require __DIR__.'/stsp_features.php';

require __DIR__.'/vehicle_health.php';
require __DIR__.'/slider.php';

// Browserless helper: body contains no phone or application session.
$helperHTTP=new class implements \CheryVehicleSDK\Transport {
 public int $calls=0;
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  $this->calls++;if($method!=='POST'||$body!=='{}'||$url!=='https://helper.example/v1/captcha/solve'||$headers['Authorization']!=='Bearer synthetic'){throw new \RuntimeException('helper contract');}
  return ['status'=>200,'body'=>'{"status":200,"data":{"platform":4,"ticket":"synthetic-ticket","randstr":"synthetic"}}'];
 }
};
$helper=new \CheryVehicleSDK\CaptchaSolver('https://helper.example','synthetic',$helperHTTP);$ticket=$helper->solve('10000000000');
$rejected=false;try{$ticket->consume('10000000001');}catch(\Throwable){$rejected=true;}if(!$rejected){throw new \RuntimeException('helper phone binding');}
if($ticket->consume('10000000000')['scene']!=='nc_register_h5'){throw new \RuntimeException('helper proof');}
$rejected=false;try{$ticket->consume('10000000000');}catch(\Throwable){$rejected=true;}if(!$rejected||$helperHTTP->calls!==1){throw new \RuntimeException('helper replay');}
foreach(['http://helper.example','https://u@helper.example','https://helper.example?q=x'] as $url){$rejected=false;try{new \CheryVehicleSDK\CaptchaSolver($url,'synthetic');}catch(\Throwable){$rejected=true;}if(!$rejected){throw new \RuntimeException('helper URL');}}
$rejected=false;try{new \CheryVehicleSDK\CaptchaTicket('10000000000',['platform'=>true,'ticket'=>'synthetic','randstr'=>'synthetic'],hrtime(true)/1e9);}catch(\Throwable){$rejected=true;}if(!$rejected){throw new \RuntimeException('helper boolean proof');}
echo "Browserless helper checks passed\n";

$featureCases=json_decode(file_get_contents(__DIR__.'/vehicle_capability_vectors.json'),true,512,JSON_THROW_ON_ERROR)['chery_feature_cases'];
foreach($featureCases as $row){$before=json_encode($row);$out=\CheryVehicleSDK\VehicleCapabilities::cheryFeatures($row['vehicle'],$row['permissions']);foreach($row['expected_paths'] as $path=>$expected){$actual=$out;foreach(explode('.',$path) as $key)$actual=$actual[$key];if($actual!==$expected){throw new \RuntimeException('Feature mismatch: '.$row['name'].' '.$path);}}if($before!==json_encode($row)){throw new \RuntimeException('Mutated feature inputs');}if(str_contains(json_encode($out),'synthetic-address')){throw new \RuntimeException('Raw Bluetooth identity disclosed');}}
echo "Channel-separated feature checks passed\n";

require __DIR__.'/jetour_stsp.php';

require __DIR__.'/jetour_account.php';

require_once __DIR__.'/jetour_ntsp_controls.php';
require_once __DIR__.'/jetour_ntsp_catalog.php';
