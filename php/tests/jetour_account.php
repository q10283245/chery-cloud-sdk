<?php
declare(strict_types=1);
require_once __DIR__.'/../autoload.php';
use CheryVehicleSDK\{JetourAccountClient,Transport,Crypto,SdkException,BusinessException,ProtocolException,TransportException};
$jetourAppChecks=0;
function jetourAppCheck(bool $ok,string $message):void {global $jetourAppChecks;$jetourAppChecks++;if(!$ok){throw new RuntimeException($message);}}
final class JetourAppAccountServer implements Transport {
 public array $routes=[];
 public function __construct(public string $mode=''){}
 private function decrypt(string $raw,string $key,string $iv):string {$out=openssl_decrypt($raw,'aes-'.(strlen($key)*8).'-cbc',$key,OPENSSL_RAW_DATA,$iv);if($out===false){throw new RuntimeException('Invalid fixture cipher');}return $out;}
 private function outer(string $value):array {$raw=base64_decode(str_replace('-','+',$value),true);jetourAppCheck(is_string($raw)&&strlen($raw)>=32,'outer cipher');$iv=substr($raw,0,16);return [$this->decrypt(substr($raw,16),base64_decode('vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ='),$iv),$iv];}
 public function request(string $method,string $url,array $headers,?string $body,float $timeout):array {
  $route=parse_url($url,PHP_URL_PATH);$this->routes[]=$route;jetourAppCheck($method==='POST'&&parse_url($url,PHP_URL_HOST)==='uaa-consumer.jetour.com.cn','App endpoint');jetourAppCheck(($headers['encryptFlag']??null)==='true','encryptFlag');
  foreach(['tenantId','channelCode','X-BIZ-BRAND'] as $key){jetourAppCheck(!isset($headers[$key]),'no legacy channel');}
  parse_str(parse_url($url,PHP_URL_QUERY),$query);[$queryText,$qiv]=$this->outer($query['encryptParam']);[$plain,$biv]=$this->outer($body);jetourAppCheck($queryText==='access_token=&terminal=3'&&$qiv!==$biv,'encrypted query and independent IVs');
  $fields=json_decode($plain,true,512,JSON_THROW_ON_ERROR);jetourAppCheck($fields['terminal']===3,'body terminal');$status=200;$data=null;
  if($route==='/api/v1/common/mobile/sms'){jetourAppCheck(count($fields)===(isset($fields['slideVerifyParam'])?3:2),'App SMS shape');}
  elseif($route==='/api/v1/common/secret'){
   jetourAppCheck($fields['algorithm']==='aes','secret algorithm');$data=['random'=>$this->mode==='bad-material'?'bad':'0123456789abcdef','iv'=>'abcdef0123456789'];if($this->mode==='rejected'){$status=400;$data=null;}if($this->mode==='lost'){throw new TransportException('synthetic interruption');}
  }else{
   $password=$route==='/api/v1/uaa/mobile/token/secret';jetourAppCheck($password||$route==='/api/v1/uaa/mobile/mobile-code-login','login route');
   jetourAppCheck($fields['source']===2&&$fields['deviceId']==='stable-app-device'&&$fields['devicePlatform']==='android'&&!isset($fields['deviceType']),'App identity');jetourAppCheck($fields['slideVerifyParam']===['verified'=>'manual'],'manual verification');
   $inner=$this->decrypt(base64_decode($fields[$password?'password':'verificationCode']),'0123456789abcdef','abcdef0123456789');jetourAppCheck($inner===($password?'test-pass':'001234').'|0123456789abcdef','inner login cipher');
   jetourAppCheck($password?$fields['client_id']==='bigapp':$fields['isCreatePassword']===false,'login flags');$data=['accessToken'=>'access','externalToken'=>['sdkToken'=>'sdk']];
  }
  return ['status'=>200,'body'=>Crypto::json(['status'=>$status,'error'=>null,'message'=>null,'data'=>$data])];
 }
}
$http=new JetourAppAccountServer();$client=new JetourAccountClient('stable-app-device',$http);$phone='1'.'3800000000';$proof=['verified'=>'manual'];
$client->sendSms($phone);$client->sendSms($phone,$proof);$session=$client->loginSms($phone,'001234',$proof);$client->login($phone,'test-pass',$proof);
jetourAppCheck($session['sdk_token']==='sdk'&&!isset($session['password'])&&count($http->routes)===6,'session and no extra calls');
foreach(['rejected','bad-material','lost'] as $mode){$http=new JetourAppAccountServer($mode);try{(new JetourAccountClient('stable-app-device',$http))->loginSms($phone,'001234');throw new RuntimeException('Expected rejection');}catch(SdkException $error){jetourAppCheck(count($http->routes)===1,'failed secret never continued');if($mode==='rejected'){jetourAppCheck($error instanceof BusinessException&&$error->businessCode==='400','null error fields retain status');}}}
echo 'PASS: '.$jetourAppChecks." Jetour App account checks\n";
