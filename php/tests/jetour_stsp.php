<?php
declare(strict_types=1);
require_once __DIR__.'/../autoload.php';
use CheryVehicleSDK\{JetourStspClient,STSP,Crypto,Transport,SdkException,BusinessException};
$jetourChecks=0;
function jetourCheck(bool $value,string $message):void {global $jetourChecks;$jetourChecks++;if(!$value){throw new RuntimeException($message);}}
function jetourReject(callable $call,string $message):void {try{$call();}catch(SdkException){jetourCheck(true,$message);return;}throw new RuntimeException($message);}
$vectors=json_decode(file_get_contents(__DIR__.'/../../protocol/jetour_stsp_vectors.json'),true,512,JSON_THROW_ON_ERROR);
foreach($vectors['crypto'] as $vector){
 jetourCheck(STSP::sign($vector['fields'],$vector['appSecret'])===$vector['signature'],'shared signature');
 $key=substr(md5($vector['aesKeyInput']),8,16);jetourCheck(bin2hex($key)===$vector['sessionKeyHex'],'shared derived key');
 $cipher=STSP::aes($vector['plainJson'],$key);jetourCheck(base64_encode($cipher)===$vector['encryptedBody'],'shared encryption');
 jetourCheck(STSP::aes($cipher,$key,true)===$vector['plainJson'],'shared decryption');
}
$state=JetourStspClient::normalizeState($vectors['state']['input']);foreach($vectors['state']['expected'] as $field=>$value){jetourCheck(array_key_exists($field,$state)&&$state[$field]===$value,'state vector '.$field);}
foreach($vectors['normalizationCases'] as $row){$value=JetourStspClient::normalizeState($row['input']);foreach($row['expected'] as $key=>$expected){jetourCheck($value[$key]===$expected,$row['name'].' '.$key);}}

final class JetourStspFakeTransport implements Transport {
 public int $calls=0;public int $auths=0;public int $states=0;public string $token='fixture-token';public string $device='fixture-device';public string $mode='';public int $controls=0;public array $lastAuth=[];
 public array $stateByPath=[];public array $headersLog=[];public array $routes=[];
 public mixed $platform=null;public bool $hasPlatform=false;public int $ntspCalls=0;public string $ntspMode='';
 public function __construct(public OpenSSLAsymmetricKey $private){}
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  if(parse_url($url,PHP_URL_HOST)==='ntsp.example.invalid'){
   $this->calls++;$this->ntspCalls++;jetourCheck($method==='POST'&&parse_url($url,PHP_URL_PATH)==='/asd/v1/rt/data','NTSP exact route');
   $data=json_decode($body,true,512,JSON_THROW_ON_ERROR);jetourCheck($data===['vin'=>'LVVTEST0000000001'],'NTSP body only VIN');
   foreach(['userId'=>'user-'.$this->token,'Authorization'=>$this->token,'x-App-Id'=>'jetour','x-App-Sys'=>'Android','x-App-Sys-Version'=>'33','x-Mobile-Model'=>'CheryVehicleSDK','Content-Type'=>'application/json; charset=utf-8'] as $name=>$value){jetourCheck(($headers[$name]??null)===$value,'NTSP header '.$name);}
   foreach(['Access_token','tenantId','channelCode','channel_code','X-BIZ-BRAND'] as $name){jetourCheck(!array_key_exists($name,$headers),'no STSP header on NTSP '.$name);}
   jetourCheck(strlen($headers['nonce'])===32&&$headers['sign']===Crypto::sign($data,'synthetic-jetour-ntsp-secret',$headers['nonce'],$headers['timestamp'],'jetour'),'NTSP runtime signature');
   if($this->ntspMode==='401'){return ['status'=>401,'body'=>'{}'];}
   if($this->ntspMode==='business'){return ['status'=>200,'body'=>'{"code":"401999","msg":"synthetic refusal","body":{}}'];}
   if($this->ntspMode==='business-message'){return ['status'=>200,'body'=>'{"code":"401999","message":"message refusal","msg":"","description":"description refusal"}'];}
   if($this->ntspMode==='business-priority'){return ['status'=>200,'body'=>'{"code":"401999","message":"message refusal","msg":"msg refusal","description":"description refusal"}'];}
   if($this->ntspMode==='business-msg'){return ['status'=>200,'body'=>'{"code":"401999","message":false,"msg":"msg refusal"}'];}
   if($this->ntspMode==='business-description'){return ['status'=>200,'body'=>'{"code":"401999","message":"","msg":44,"description":"description refusal"}'];}
   if($this->ntspMode==='oversize-envelope'){return ['status'=>200,'body'=>Crypto::json(['code'=>'000000','body'=>['vin'=>$data['vin']],'padding'=>str_repeat('车',intdiv(1024*1024,3)+1)])];}
   $value=['vin'=>$data['vin'],'doorLock'=>'0','frontLeftDoor'=>'1','onlineState'=>'1'];
   $value=match($this->ntspMode){
    'string'=>Crypto::json($value),'wrong-vin'=>['vin'=>'LVVTEST0000000002'],'null'=>null,'array'=>[],'string-array'=>'[]','malformed'=>'{','oversize'=>str_repeat('x',1024*1024+1),default=>$value,
   };
   return ['status'=>200,'body'=>Crypto::json(['code'=>'000000','body'=>$value])];
  }
  $this->calls++;jetourCheck($method==='POST'&&parse_url($url,PHP_URL_HOST)==='jetour.invalid','fixed HTTPS endpoint');
  $this->headersLog[]=$headers;$this->routes[]=parse_url($url,PHP_URL_PATH);
  foreach(['tenantId','channelCode','channel_code','X-BIZ-BRAND'] as $field){jetourCheck(($headers[$field]??null)==='jetour','runtime brand '.$field);}
  jetourCheck(($headers['Access_token']??null)===$this->token,'current SDK token');
  $wire=json_decode($body,true,512,JSON_THROW_ON_ERROR);$path=parse_url($url,PHP_URL_PATH);$auth=str_ends_with($path,'sdkAuth');$raw=base64_decode($wire['body'],true);$key=substr(md5('fixture-aes-'.$this->token),8,16);
  if($auth){$this->auths++;jetourCheck(openssl_private_decrypt($raw,$plain,$this->private,OPENSSL_PKCS1_PADDING),'RSA request decrypt');}
  else{$plain=STSP::aes($raw,$key,true);}
  $data=json_decode($plain,true,512,JSON_THROW_ON_ERROR);$sign=$wire['sign'];unset($wire['sign']);$wire['body']=$plain;
  jetourCheck($sign===STSP::sign($wire,'fixture-secret')&&$wire['apiCode']===$path,'wire sign with plaintext body');
  if($this->mode==='business'){return ['status'=>200,'body'=>'{"status":"FAILED","errorCode":616,"errorMessage":"denied"}'];}
  if($auth){
   $this->lastAuth=$data;jetourCheck($data['userId']===''&&$data['phoneSn']===md5($this->device)&&$data['osType']==='ANDROID','sdkAuth stable identity');
   $value=['userId'=>'user-'.$this->token,'aesKey'=>'fixture-aes-'.$this->token];
  }elseif(str_ends_with($path,'queryBindList')){
   jetourCheck($data===['brandCode'=>'JETOUR','userId'=>'user-'.$this->token],'list identity');
   $value=['bindDtos'=>[['vin'=>'LVVTEST0000000001','modelCode'=>'bound']],
       'grantDtos'=>[['vin'=>'LVVTEST0000000001','modelCode'=>'grant','nickname'=>'shared-only'],['vin'=>'LVVTEST0000000002']]];
   if($this->hasPlatform){$value['bindDtos'][0]['platform']=$this->platform;}
   if($this->mode==='duplicate'){$value['bindDtos'][]=$value['bindDtos'][0];}
  }elseif(str_ends_with($path,'queryVehStatus')||str_ends_with($path,'queryVehStatusEV')){
   $this->states++;$value=['vin'=>$this->mode==='wrong-vin'?'LVVTEST0000000003':$data['vin'],'lockParameter'=>true,'unlockStatus'=>'1','soc'=>null,'trunkDoor'=>'2'];
   if(array_key_exists($path,$this->stateByPath)){$value=$this->stateByPath[$path];}
  }elseif(str_ends_with($path,'remoteControl')){$this->controls++;if($this->mode==='control-password'){jetourCheck($data['pcode']==='654321','control credential forwarded');return ['status'=>200,'body'=>'{"status":"FAILED","errorCode":"508","errorMessage":"车控密码错误"}'];}jetourCheck($data['modelCode']==='fixture-model','explicit model');if($this->mode==='lost'){throw new \CheryVehicleSDK\TransportException('synthetic lost response');}$value=['sendId'=>$this->mode==='bad-ack'?'':'fixture-command'];
  }elseif(str_ends_with($path,'/remote/result')){$value=['sendId'=>$this->mode==='mismatch'?'other':$data['sendId'],'vin'=>$data['vin'],'status'=>$this->mode==='failed'?'CMD_FAILED':'CMD_SUCCEED','failedReason'=>'synthetic refusal'];
  }elseif(str_ends_with($path,'getSceneControlTask')){$value=['vin'=>$data['vin'],'tasks'=>[]];
  }elseif(str_ends_with($path,'getVehFuns')){$value=['funs'=>[],'modelCode'=>'fixture'];}
  else{throw new RuntimeException('Unexpected route');}
  if(!$auth&&$this->mode==='wrong-user'){$value['userId']='unrelated-account';}
  if($auth){$cipher='';foreach(str_split(Crypto::json($value),245) as $part){jetourCheck(openssl_private_encrypt($part,$piece,$this->private,OPENSSL_PKCS1_PADDING),'RSA fixture response');$cipher.=$piece;}}
  else{$cipher=STSP::aes($value===[]?'{}':Crypto::json($value),$key);}
  if($this->mode==='bad-padding'){$cipher=str_repeat("\0",256);}
  $route=$this->mode==='prefixed'?'/jetour.mychery.com:86'.$path:($this->mode==='wrong-route'?'/evil.invalid'.$path:$path);
  return ['status'=>200,'body'=>Crypto::json(['status'=>'SUCCEED','errorCode'=>200,'apiCode'=>$route,'body'=>base64_encode($cipher)])];
 }
}
$private=openssl_pkey_new(['private_key_bits'=>2048,'private_key_type'=>OPENSSL_KEYTYPE_RSA]);$details=openssl_pkey_get_details($private);
$config=['base_url'=>'https://jetour.invalid','app_id'=>'fixture-app','app_secret'=>'fixture-secret','public_key_base64'=>preg_replace('/-----[^-]+-----|\s/','',$details['key']),'brand'=>'chery'];
$config['jetour_ntsp']=['base_url'=>'https://ntsp.example.invalid','brand'=>'jetour','app_secret'=>'synthetic-jetour-ntsp-secret'];
$http=new JetourStspFakeTransport($private);$client=new JetourStspClient($http->token,$http->device,$http,20,$config);
jetourCheck($http->calls===0,'constructor has no network side effect');
$rows=$client->vehicles();jetourCheck(count($rows)===2&&$rows[0]['modelCode']==='bound'&&$rows[0]['jetourListSources']===['bound','granted']&&$rows[1]['jetourListSources']===['granted'],'bound and shared rows merge');
jetourCheck(!array_key_exists('nickname',$rows[0]),'shared fields never fill bound row');
$state=$client->state('LVVTEST0000000002');jetourCheck($state['doorLock']==='0'&&array_key_exists('electricitySurplus',$state)&&$state['electricitySurplus']===null,'shared VIN/null energy state');
jetourCheck($client->permissions('LVVTEST0000000001')['funs']===[]&&$http->auths===1,'permission/auth cache');
$http->token='second-token';$http->device='second-device';$client->updateCredentials($http->token,$http->device);$client->state('LVVTEST0000000001');jetourCheck($http->auths===2,'token/device invalidates session');
$before=$http->states;jetourReject(fn()=>$client->state('LVVTEST0000000003'),'foreign VIN rejected');jetourCheck($http->states===$before,'foreign VIN never sent');
$http->mode='wrong-vin';jetourReject(fn()=>$client->state('LVVTEST0000000001'),'state response VIN mismatch');
$http->mode='prefixed';$client->state('LVVTEST0000000001');
$http->mode='wrong-route';jetourReject(fn()=>$client->state('LVVTEST0000000001'),'foreign response prefix rejected');
$http->mode='business';$before=$http->calls;try{$client->vehicles();throw new RuntimeException('business failure accepted');}catch(BusinessException $error){jetourCheck($error->businessCode==='616','business code preserved');}jetourCheck($http->calls===$before+1,'business failure not retried');
$http->mode='duplicate';jetourReject(fn()=>$client->vehicles(),'same-group duplicate rejected');
$http->mode='wrong-user';jetourReject(fn()=>$client->vehicles(),'response account mismatch rejected');
$http->mode='bad-padding';$client->updateCredentials('third-token',$http->device);$http->token='third-token';$before=$http->auths;jetourReject(fn()=>$client->authenticate(),'bad RSA padding rejected');jetourCheck($http->auths===$before+1,'one auth attempt');
jetourCheck(!in_array('call',get_class_methods($client),true)&&!in_array('control',get_class_methods($client),true),'no generic call/control entry');

$http->mode='';$journal=0;
$ticket=$client->submitControl('LVVTEST0000000001','lock',['lockType'=>'0'],'fixture-model','',function($pending)use(&$journal,$http):void{jetourCheck(!$pending->accepted&&$http->controls===0,'before-submit journal order');$journal++;});
jetourCheck($ticket->seq==='fixture-command'&&$journal===1,'submit ticket');jetourCheck($client->waitForCommand($ticket,1,.01)->succeeded()&&$http->controls===1,'receipt without resubmit');
$http->mode='failed';jetourCheck($client->commandResult($ticket)->message==='synthetic refusal','failure reason');
$http->mode='mismatch';jetourReject(fn()=>$client->commandResult($ticket),'receipt mismatch rejected');
foreach(['lost','bad-ack'] as $mode){$http->mode=$mode;$before=$http->controls;try{$client->submitControl($ticket->vin,'lock',['lockType'=>'0'],'fixture-model');throw new RuntimeException('uncertainty accepted');}catch(\CheryVehicleSDK\CommandUncertainException $error){jetourCheck(!$error->ticket->accepted&&$http->controls===$before+1,'uncertain single submit');}}
$before=$http->controls;jetourReject(fn()=>$client->submitControl($ticket->vin,'lock',['lockType'=>'0'],'fixture-model','',function($pending):void{throw new SdkException('journal rejected');}),'callback abort');jetourCheck($http->controls===$before,'callback abort no post');
final class JetourAccountFake implements Transport {
 public array $calls=[];
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array{$this->calls[]=[$url,$headers,json_decode($body,true)];return ['status'=>200,'body'=>'{"status":200,"data":{"accessToken":"access","externalToken":{"sdkToken":"sdk"}}}'];}
}
$accountHttp=new JetourAccountFake();$account=new \CheryVehicleSDK\JetourAccountClient('stable-device',$accountHttp,20,'java');$phone='1'.'3800000000';
$account->sendSms($phone,['verified'=>'manual']);jetourCheck(!isset($accountHttp->calls[0][1]['tenantId'])&&$accountHttp->calls[0][2]['slideVerifyParam']===['verified'=>'manual'],'SMS profile');
$session=$account->loginSms($phone,'123456');jetourCheck($accountHttp->calls[1][2]['deviceId']==='stable-device'&&$accountHttp->calls[1][1]['channelCode']==='jetour','login profile');
$account->login($phone,'synthetic-password');jetourCheck($session['sdk_token']==='sdk'&&!isset($session['password']),'session');
jetourCheck(JetourStspClient::fromSession($session,$http,20,$config) instanceof JetourStspClient,'restore session');
foreach($vectors['stateRoutingCases'] as $row){
 $fake=new JetourStspFakeTransport($private);$routeClient=new JetourStspClient($fake->token,$fake->device,$fake,20,$config);
 foreach($row['steps'] as $step){
  $fake->stateByPath=['/app-vehicle/v2/appVehicle/queryVehStatus'=>$step['general'],'/app-vehicle/v2/appVehicle/queryVehStatusEV'=>$step['ev']];
  $before=count($fake->routes);$value=$routeClient->state('LVVTEST0000000001');$actual=[];
  foreach(array_slice($fake->routes,$before) as $path){if(str_ends_with($path,'queryVehStatus')){$actual[]='general';}elseif(str_ends_with($path,'queryVehStatusEV')){$actual[]='ev';}}
  jetourCheck($actual===$step['expectedPaths'],$row['name'].' routes');
  foreach($step['expected'] as $key=>$expected){jetourCheck($value[$key]===$expected,$row['name'].' '.$key);}
 }
}
$fake=new JetourStspFakeTransport($private);$boundClient=JetourStspClient::fromSession(['version'=>1,'provider'=>'jetour','sdk_token'=>$fake->token,'device_id'=>$fake->device,'pwd_token'=>'synthetic-control-A'],$fake,20,$config);
$boundClient->state('LVVTEST0000000001');foreach($fake->headersLog as $header){jetourCheck(!isset($header['pcode_token']),'no control token on reads/auth');}
$submit=function(?string $expected)use($boundClient,$fake):void{$boundClient->submitControl('LVVTEST0000000001','lock',['lockType'=>'0'],'fixture-model');jetourCheck(($fake->headersLog[array_key_last($fake->headersLog)]['pcode_token']??null)===$expected,'session-bound control header');};
$submit('synthetic-control-A');$boundClient->updateCredentials($fake->token,$fake->device);$submit('synthetic-control-A');
$fake->token='synthetic-next-token';$boundClient->updateCredentials($fake->token,$fake->device);$submit(null);
$boundClient->setControlCredential('synthetic-control-B');$boundClient->setControlCredential(null);$submit(null);
$boundClient->setControlCredential('synthetic-control-B');$fake->device='synthetic-next-device';$boundClient->updateCredentials($fake->token,$fake->device);$submit(null);
$http->mode='control-password';$before=$http->controls;try{$client->submitControl('LVVTEST0000000001','lock',['lockType'=>'0'],'fixture-model','654321');throw new RuntimeException('Expected 508');}catch(BusinessException $error){jetourCheck($error->businessCode==='508'&&$error->serverMessage==='车控密码错误'&&$http->controls===$before+1,'508 is definite business error without retry');}

$ntspVector=json_decode(file_get_contents(__DIR__.'/jetour_ntsp_vectors.json'),true,512,JSON_THROW_ON_ERROR);
jetourCheck(Crypto::sign($ntspVector['request']['body'],$ntspVector['profile']['app_secret'],$ntspVector['request']['nonce'],$ntspVector['request']['timestamp'],$ntspVector['profile']['brand'])===$ntspVector['request']['sign'],'shared NTSP signature');
jetourCheck((STSP::defaults()['jetour_ntsp']['brand']??null)==='jetour','bundled NTSP profile');
$ntspHttp=new JetourStspFakeTransport($private);$ntspClient=new JetourStspClient($ntspHttp->token,$ntspHttp->device,$ntspHttp,20,$config);$ntspHttp->hasPlatform=true;
foreach(['0',0,0.0] as $platform){$ntspHttp->platform=$platform;$value=$ntspClient->state('LVVTEST0000000001');jetourCheck($value===['vin'=>'LVVTEST0000000001','doorLock'=>'0','frontLeftDoor'=>'1','onlineState'=>'1'],'raw NTSP state without STSP normalization');}
$ntspHttp->ntspMode='string';jetourCheck($ntspClient->state('LVVTEST0000000001')===$value,'NTSP JSON-string body');
foreach([null,'2',2,2.0] as $platform){$ntspHttp->platform=$platform;jetourCheck($ntspClient->state('LVVTEST0000000001')['doorLock']==='0','legacy STSP platform');}
$ntspHttp->hasPlatform=false;$ntspClient->state('LVVTEST0000000001');jetourCheck($ntspHttp->ntspCalls===4&&$ntspHttp->states===5&&$ntspHttp->auths===1,'fresh list dispatch and shared auth');
foreach([true,false,1,3,'1','3','garbage','0.0',0.5,[],new stdClass] as $platform){$ntspHttp->hasPlatform=true;$ntspHttp->platform=$platform;$before=$ntspHttp->ntspCalls+$ntspHttp->states;jetourReject(fn()=>$ntspClient->state('LVVTEST0000000001'),'unsupported vehicle platform');jetourCheck($ntspHttp->ntspCalls+$ntspHttp->states===$before,'unsupported platform sends no state');}
$ntspHttp->platform='0';$before=$ntspHttp->ntspCalls;
jetourReject(fn()=>$ntspClient->state('LVVTEST0000000003'),'foreign NTSP VIN');jetourCheck($ntspHttp->ntspCalls===$before,'foreign VIN sends no NTSP');
jetourReject(fn()=>$ntspClient->permissions('LVVTEST0000000001'),'NTSP permissions unsupported');
jetourReject(fn()=>$ntspClient->scenes('LVVTEST0000000001'),'NTSP scenes unsupported');
jetourReject(fn()=>$ntspClient->submitControl('LVVTEST0000000001','lock',['lockType'=>'0'],'fixture-model'),'NTSP STSP control unsupported');
jetourReject(fn()=>$ntspClient->commandResult(new \CheryVehicleSDK\CommandTicket('LVVTEST0000000001','fixture-command','jetour:lock',true,2)),'NTSP STSP receipt unsupported');
jetourCheck($ntspHttp->controls===0&&$ntspHttp->ntspCalls===$before,'NTSP operations send no wrong request');
foreach(['wrong-vin','null','array','string-array','malformed','oversize','oversize-envelope','business','business-message','business-priority','business-msg','business-description','401'] as $mode){
 $ntspHttp->ntspMode=$mode;$before=$ntspHttp->ntspCalls;
 try{$ntspClient->state('LVVTEST0000000001');throw new RuntimeException('NTSP failure accepted');}catch(SdkException $error){
  $expectedMessage=['business'=>'synthetic refusal','business-message'=>'message refusal','business-priority'=>'message refusal','business-msg'=>'msg refusal','business-description'=>'description refusal'][$mode]??null;
  if($expectedMessage!==null){jetourCheck($error instanceof BusinessException&&$error->businessCode==='401999'&&$error->serverMessage===$expectedMessage,'NTSP business details retained');}
  if($mode==='401'){jetourCheck($error instanceof \CheryVehicleSDK\HttpException&&$error->httpStatus===401&&$ntspHttp->auths===1,'NTSP HTTP401 no retry');}
 }
 jetourCheck($ntspHttp->ntspCalls===$before+1&&$ntspHttp->states===5,'NTSP no retry or STSP fallback');
}
$ntspHttp->ntspMode='';$ntspClient->state('LVVTEST0000000001');jetourCheck($ntspHttp->auths===2,'401 invalidates derived auth');
foreach([null,['base_url'=>'http://ntsp.example.invalid','brand'=>'jetour','app_secret'=>'x'],['base_url'=>'https://ntsp.example.invalid','brand'=>'chery','app_secret'=>'x'],['base_url'=>'https://ntsp.example.invalid','brand'=>'jetour','app_secret'=>'']] as $profile){
 $override=$config;if($profile===null){unset($override['jetour_ntsp']);}else{$override['jetour_ntsp']=$profile;}
 $invalidHttp=new JetourStspFakeTransport($private);$invalidHttp->hasPlatform=true;$invalidHttp->platform='0';$invalidClient=new JetourStspClient($invalidHttp->token,$invalidHttp->device,$invalidHttp,20,$override);
 jetourReject(fn()=>$invalidClient->state('LVVTEST0000000001'),'invalid NTSP profile');jetourCheck($invalidHttp->ntspCalls===0,'invalid profile never sends NTSP request');
}
echo 'PASS: '.$jetourChecks." Jetour STSP checks\n";
