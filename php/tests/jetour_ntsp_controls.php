<?php
declare(strict_types=1);
// Reuses the existing synthetic RSA/AES transport; no real accounts or network.
require_once __DIR__.'/jetour_stsp.php';
use CheryVehicleSDK\{JetourStspClient,Crypto,Transport,SdkException,BusinessException,ProtocolException,TransportException,CommandTicket,CommandUncertainException};
$controlCheckBaseline=$jetourChecks;
const NTSP_TEST_VIN='LVVTEST0000000001';

final class JetourNtspControlTransport implements Transport {
 public array $calls=[];public string $mode='';public mixed $receipt=null;public mixed $ttl=60000;public string $publicKey;public bool $stringBodies=false;
 public function __construct(public JetourStspFakeTransport $base){$details=openssl_pkey_get_details($base->private);$this->publicKey=preg_replace('/-----[^-]+-----|\s/','',$details['key']);}
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  $path=parse_url($url,PHP_URL_PATH);
  if(parse_url($url,PHP_URL_HOST)!=='ntsp.example.invalid'||$path==='/asd/v1/rt/data'){
   if($this->mode==='list-401'&&str_ends_with($path,'queryBindList')){return ['status'=>401,'body'=>'{}'];}
   return $this->base->request($method,$url,$headers,$body,$timeout);
  }
  $data=json_decode($body,true,512,JSON_THROW_ON_ERROR);$this->calls[]=[$path,$data,$headers];
  jetourCheck($method==='POST','NTSP POST');
  foreach(['userId'=>'user-'.$this->base->token,'Authorization'=>$this->base->token,'x-App-Id'=>'jetour','x-App-Sys'=>'Android','x-App-Sys-Version'=>'33','x-Mobile-Model'=>'CheryVehicleSDK','Content-Type'=>'application/json; charset=utf-8'] as $name=>$value){jetourCheck(($headers[$name]??null)===$value,'NTSP control header '.$name);}
  foreach(['Access_token','tenantId','channelCode','channel_code','X-BIZ-BRAND','pcode_token'] as $name){jetourCheck(!isset($headers[$name]),'STSP header isolation '.$name);}
  jetourCheck($headers['sign']===Crypto::sign($data,'synthetic-jetour-ntsp-secret',$headers['nonce'],$headers['timestamp'],'jetour'),'NTSP control runtime signature');
  $control=!in_array($path,['/asd/v1/password/getPublicKey','/asd/v1/password/valid','/asd/v1/vehicle/control/result'],true);jetourCheck($control?($headers['x-Rc-Pwd']??null)==='synthetic-ntsp-credential':!isset($headers['x-Rc-Pwd']),'credential only on controls');
  $status=200;$code='000000';$result=null;$message='';
  switch($path){
   case '/asd/v1/password/getPublicKey':$result=['publicKey'=>$this->publicKey,'expiresIn'=>3600];break;
   case '/asd/v1/password/valid':
    jetourCheck(count($data)===4&&$data['tid']==='user-'.$this->base->token&&$data['channelCode']==='jetour'&&$data['type']===0,'password validation body');
    jetourCheck(openssl_private_decrypt(base64_decode($data['password'],true),$plain,$this->base->private,OPENSSL_PKCS1_PADDING)&&$plain==='synthetic-PIN','PIN public-key encryption');
    $result=['jtwToken'=>'synthetic-ntsp-credential','expiresIn'=>$this->ttl];break;
   case '/asd/v1/vehicle/control/result':$result=$this->receipt;break;
   default:
    if(!$control){throw new RuntimeException('Unexpected NTSP control route');}
    $code='A00079';
    if($this->mode==='lost'){throw new TransportException('synthetic lost response');}
    if($this->mode==='malformed'){return ['status'=>200,'body'=>'{'];}
    if(in_array($this->mode,['missing-code','null-code','empty-code','object-code'],true)){
     $env=['body'=>null];if($this->mode!=='missing-code'){$env['code']=match($this->mode){'null-code'=>null,'empty-code'=>'',default=>(object)[]};}
     return ['status'=>200,'body'=>Crypto::json($env)];
    }
    if($this->mode==='business'){$code='A08980';$message='synthetic refusal';}
    if($this->mode==='401'){$status=401;}if($this->mode==='201'){$status=201;}if($this->mode==='000000'){$code='000000';}break;
  }
  if($this->stringBodies&&$result!==null){$result=json_encode($result,JSON_THROW_ON_ERROR|JSON_PRESERVE_ZERO_FRACTION);}
  return ['status'=>$status,'body'=>json_encode(['code'=>$code,'msg'=>$message,'body'=>$result],JSON_THROW_ON_ERROR|JSON_PRESERVE_ZERO_FRACTION)];
 }
}
function ntspControlFixture():array {global $private,$config;$base=new JetourStspFakeTransport($private);$base->hasPlatform=true;$base->platform='0';$http=new JetourNtspControlTransport($base);return [new JetourStspClient($base->token,$base->device,$http,20,$config),$http];}
function ntspReceiptBody(CommandTicket $ticket,string $result='2',string $hasAsy='0'):object{return (object)['content'=>(object)['vin'=>$ticket->vin,'data'=>(object)['seq'=>$ticket->seq,'result'=>$result,'hasAsy'=>$hasAsy,'resultTime'=>'synthetic-time','reason'=>['raw-reason']]]];}

$ntspVectors=json_decode(file_get_contents(__DIR__.'/jetour_ntsp_vectors.json'),true,512,JSON_THROW_ON_ERROR);
foreach($ntspVectors['controls'] as $row){jetourCheck(Crypto::sign($row['body'],$ntspVectors['profile']['app_secret'],$ntspVectors['request']['nonce'],$ntspVectors['request']['timestamp'],'jetour')===$row['sign'],'shared NTSP control signature '.$row['action']);}
[$controlClient,$controlHttp]=ntspControlFixture();$controlClient->setControlCredential('stsp-only');
jetourReject(fn()=>$controlClient->submitNtspControl(NTSP_TEST_VIN,'lock'),'STSP credential cannot substitute');jetourCheck($controlHttp->calls===[],'no implicit credential verification');
$controlClient->setNtspControlCredential('synthetic-ntsp-credential',60000);$lastSeq=0;
foreach($ntspVectors['controls'] as $row){
 $journal=null;$before=count($controlHttp->calls);$controlHttp->mode='000000';
 $ticket=$controlClient->submitNtspControl(NTSP_TEST_VIN,$row['action'],function($pending)use(&$journal,$controlHttp,$before):void{$journal=$pending;jetourCheck(!$pending->accepted&&$pending->seq!==''&&count($controlHttp->calls)===$before,'pending journal before send');});
 jetourCheck($ticket->accepted&&$ticket->seq===$journal->seq&&$ticket->action==='jetour-ntsp:'.$row['action']&&$ticket->platform===0,'NTSP accepted ticket');
 $seq=(int)substr($ticket->seq,18);jetourCheck($seq>$lastSeq,'monotonic NTSP sequence');$lastSeq=$seq;
 [$path,$body]=$controlHttp->calls[count($controlHttp->calls)-1];$expected=['vin'=>NTSP_TEST_VIN,'seq'=>$ticket->seq,'clientType'=>1]+$row['fields'];
 jetourCheck($path===$row['path']&&$body===$expected,'fixed NTSP action body and types');
}
$before=count($controlHttp->calls);
foreach(['engine_off','engine_on','air_on','window_open','tailgate_open','command','lock '] as $action){jetourReject(fn()=>$controlClient->submitNtspControl(NTSP_TEST_VIN,$action),'unsupported NTSP action');}
jetourCheck(count($controlHttp->calls)===$before,'unsupported action never sent');
foreach(['2',false,1] as $platform){$controlHttp->base->platform=$platform;jetourReject(fn()=>$controlClient->submitNtspControl(NTSP_TEST_VIN,'lock'),'wrong platform rejected');}
$controlHttp->base->platform='0';jetourReject(fn()=>$controlClient->submitNtspControl('LVVTEST0000000003','lock'),'foreign VIN rejected');jetourCheck(count($controlHttp->calls)===$before,'VIN/platform rejection never sent');

foreach([60000,60000.0,'60000',null,0,-1,true,1.5,'1.0','-1','1e3','６',604800001,'999999999999999999999999'] as $ttl){
 [$c,$h]=ntspControlFixture();$h->ttl=$ttl;$h->stringBodies=true;$metadata=$c->verifyNtspControlPassword(NTSP_TEST_VIN,'synthetic-PIN');$reuse=$ttl===60000||$ttl===60000.0||$ttl==='60000';
 jetourCheck($metadata===['cache_expires_in_ms'=>$reuse?60000:0,'reusable'=>$reuse]&&count($h->calls)===2,'validation TTL metadata');
 $c->submitNtspControl(NTSP_TEST_VIN,'lock');if($reuse){$c->submitNtspControl(NTSP_TEST_VIN,'unlock');}else{jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'unlock'),'single-use credential consumed');}
}
[$c,$h]=ntspControlFixture();
foreach(['','has space',"bad\nvalue",str_repeat('a',65),'密码'] as $pin){jetourReject(fn()=>$c->verifyNtspControlPassword(NTSP_TEST_VIN,$pin),'invalid PIN rejected');}jetourCheck($h->calls===[],'invalid PIN never sent');
foreach(['invalid','',base64_encode('not DER')] as $key){$c->setNtspControlCredential('synthetic-ntsp-credential',60000);$h->publicKey=$key;$before=count($h->calls);jetourReject(fn()=>$c->verifyNtspControlPassword(NTSP_TEST_VIN,'synthetic-PIN'),'invalid public key rejected');jetourCheck(count($h->calls)===$before+1,'invalid key stops before validation');jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock'),'failed verification clears old credential');jetourCheck(count($h->calls)===$before+1,'no stale-credential control');}

foreach(['business','lost','malformed','401','201','missing-code','null-code','empty-code','object-code'] as $mode){
 [$c,$h]=ntspControlFixture();$h->mode=$mode;$c->setNtspControlCredential('synthetic-ntsp-credential');$pending=null;
 try{$c->submitNtspControl(NTSP_TEST_VIN,'lock',function($ticket)use(&$pending):void{$pending=$ticket;});throw new RuntimeException('failure accepted');}
 catch(BusinessException $error){jetourCheck($mode==='business'&&$error->businessCode==='A08980'&&$error->serverMessage==='synthetic refusal'&&!str_contains($error->getMessage(),'refusal'),'business details retained with safe description');}
 catch(\CheryVehicleSDK\HttpException $error){jetourCheck($mode==='401'&&$error->httpStatus===401,'401 remains explicit authentication failure');}
 catch(CommandUncertainException $error){jetourCheck($mode!=='business'&&$error->ticket===$pending&&!$pending->accepted,'uncertain keeps original ticket');}
 jetourCheck(count($h->calls)===1,'failed submit not retried');jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock'),'failed attempt consumed single-use credential');jetourCheck(count($h->calls)===1,'failed submit no second send');
 if($mode==='401'){jetourCheck($h->base->auths===2,'HTTP401 clears derived identity');}
}

[$c,$h]=ntspControlFixture();foreach(['bad value',"line\nvalue",'非ASCII',str_repeat('a',4097)] as $value){jetourReject(fn()=>$c->setNtspControlCredential($value),'invalid opaque credential');}
foreach([-1,604800001,true,1.0,'10'] as $ttl){jetourReject(fn()=>$c->setNtspControlCredential('synthetic-ntsp-credential',$ttl),'setter requires bounded integer TTL');}
$c->setNtspControlCredential('synthetic-ntsp-credential',60000);$c->updateCredentials($h->base->token,$h->base->device);$c->submitNtspControl(NTSP_TEST_VIN,'lock');$c->setNtspControlCredential('');jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock'),'empty setter clears');
[$c,$h]=ntspControlFixture();$c->setNtspControlCredential('synthetic-ntsp-credential');jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock',function():void{throw new SdkException('journal aborted');}),'single-use journal abort');$c->submitNtspControl(NTSP_TEST_VIN,'lock');jetourCheck(count($h->calls)===1,'callback abort preserves single-use credential');
foreach(['abort','credential','session','expiry','concurrent'] as $mode){
 [$c,$h]=ntspControlFixture();$c->setNtspControlCredential('synthetic-ntsp-credential',$mode==='expiry'?10:60000);
 $callback=function()use($c,$h,$mode):void{
  if($mode==='abort'){throw new SdkException('journal aborted');}
  if($mode==='credential'){$c->setNtspControlCredential('synthetic-ntsp-credential',60000);}
  if($mode==='session'){$c->updateCredentials('changed-token',$h->base->device);}
  if($mode==='expiry'){usleep(20000);}
  if($mode==='concurrent'){jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock'),'nested submission rejected');}
 };
 if($mode==='concurrent'){$c->submitNtspControl(NTSP_TEST_VIN,'lock',$callback);jetourCheck(count($h->calls)===1,'outer submission accepted');}
 else{jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock',$callback),'callback change aborts');jetourCheck($h->calls===[],'callback abort never sent');}
}
[$c,$h]=ntspControlFixture();$c->setNtspControlCredential('synthetic-ntsp-credential',60000);$h->mode='list-401';jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock'),'fresh list 401');$h->mode='';jetourReject(fn()=>$c->submitNtspControl(NTSP_TEST_VIN,'lock'),'list 401 cleared NTSP credential');jetourCheck($h->calls===[],'list 401 never sent control');

[$c,$h]=ntspControlFixture();$ticket=new CommandTicket(NTSP_TEST_VIN,NTSP_TEST_VIN.'-1','jetour-ntsp:lock',false,0);
foreach($ntspVectors['control_receipts'] as $row){$h->stringBodies=true;$h->receipt=ntspReceiptBody($ticket,$row['result'],$row['hasAsy']);$result=$c->commandResult($ticket);jetourCheck($result->status===$row['status']&&$result->resultCode===$row['result']&&$result->resultTime==='synthetic-time'&&$result->reasons===['raw-reason'],'shared receipt status and preserved fields');[$path,$body]=$h->calls[count($h->calls)-1];jetourCheck($path==='/asd/v1/vehicle/control/result'&&$body===['vin'=>$ticket->vin,'seq'=>$ticket->seq],'receipt original binding');}
$h->stringBodies=false;
foreach([null,'',(object)[],(object)['content'=>(object)['serviceType'=>'5A02']],(object)['content'=>(object)['data'=>(object)[]]]] as $body){$h->receipt=$body;jetourCheck($c->commandResult($ticket)->status==='pending','empty receipt pending');}
foreach([[],'[]','null','{',(object)['content'=>(object)['vin'=>'other','serviceType'=>'5A02']],(object)['content'=>(object)['data'=>(object)['seq'=>'other']]]] as $body){$h->receipt=$body;jetourReject(fn()=>$c->commandResult($ticket),'malformed or mismatched receipt rejected');}
$before=count($h->calls);
foreach([new CommandTicket($ticket->vin,$ticket->seq,'jetour-ntsp:engine_off',false,0),new CommandTicket($ticket->vin,$ticket->seq,$ticket->action,false,2),new CommandTicket($ticket->vin,'other-1',$ticket->action,false,0),new CommandTicket($ticket->vin,$ticket->vin.'-x',$ticket->action,false,0),new CommandTicket($ticket->vin,str_repeat('1',65),$ticket->action,false,0),new CommandTicket($ticket->vin,$ticket->seq,'jetour:lock',false,0)] as $bad){jetourReject(fn()=>$c->commandResult($bad),'mixed/invalid ticket rejected');}jetourCheck(count($h->calls)===$before,'invalid ticket never sent');
$h->receipt=ntspReceiptBody($ticket);jetourCheck($c->waitForCommand($ticket,1,.01)->succeeded(),'wait routes NTSP receipt');
echo 'PASS: '.($jetourChecks-$controlCheckBaseline)." additional Jetour NTSP control checks\n";
