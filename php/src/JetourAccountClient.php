<?php
declare(strict_types=1);
namespace CheryVehicleSDK;

/** App login by default. Passwords and SMS codes are never retained. */
final class JetourAccountClient {
    private const BODY_KEY='vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=';
    private Transport $http;
    private bool $busy=false;
    public function __construct(private string $deviceId,?Transport $transport=null,private float $timeout=20,private string $profile='app') {
        if(!preg_match('/^[\x21-\x7e]{1,256}$/D',$deviceId)||!is_finite($timeout)||$timeout<=0||$timeout>120||!in_array($profile,['app','java'],true)){throw new SdkException('Invalid Jetour account options');}
        $this->http=$transport??new CurlTransport();
    }
    public function __debugInfo():array{return ['client'=>'JetourAccountClient [redacted]'];}
    private static function phone(string $phone):void {if(!preg_match('/^1[3-9][0-9]{9}$/D',$phone)){throw new SdkException('Invalid phone');}}
    private function operation(callable $call):mixed {
        if($this->busy){throw new SdkException('Jetour account operation in progress');}$this->busy=true;
        try{return $call();}finally{$this->busy=false;}
    }
    private function verification(array|string|null $proof,bool $login=false):mixed {
        if(($proof!==null&&!is_array($proof)&&!($this->profile==='java'&&!$login&&is_string($proof)))||($this->profile==='java'&&$login&&$proof!==null)||is_array($proof)&&$proof!==[]&&array_is_list($proof)){throw new SdkException('Invalid manual verification object');}
        try{Crypto::json($proof);}catch(\JsonException){throw new SdkException('Invalid manual verification JSON');}
        return $proof===[]?(object)[]:$proof;
    }
    private function post(string $path,array $body):array {
        $headers=['Content-Type'=>'application/json; charset=UTF-8','Accept'=>'application/json, text/plain, */*','agent'=>'android'];
        $url='https://uaa-consumer.jetour.com.cn'.$path;
        if($this->profile==='java'){
            $headers+=['User-Agent'=>'okhttp/4.12.0','request-channel'=>'app','appVersion'=>'3.2.92','appVersionCode'=>'30292'];
            if($path!=='/api/v1/common/mobile/sms'){$headers+=['tenantId'=>'jetour','channelCode'=>'jetour','X-BIZ-BRAND'=>'jetour'];}
            $wire=Crypto::json($body);
        }else{
            $headers+=['Accept-Language'=>'zh-CN,zh;q=0.9','encryptFlag'=>'true','App-Version'=>'3.2.93','App-Bundle-Id'=>'com.jetour.traveller','App-Build-Number'=>'26113001','App-OS'=>'Android','App-OS-Version'=>'33','App-Device-Model'=>'generic'];
            $key=base64_decode(self::BODY_KEY,true);$body['terminal']=3;
            $wire=Crypto::appEncrypt(Crypto::json($body),$key);
            $url.='?'.http_build_query(['encryptParam'=>Crypto::appEncrypt('access_token=&terminal=3',$key)],'', '&',PHP_QUERY_RFC3986);
        }
        $response=$this->http->request('POST',$url,$headers,$wire,$this->timeout);
        if(($response['status']??null)!==200){throw new HttpException((int)($response['status']??0));}
        $raw=$response['body']??null;if(!is_string($raw)||strlen($raw)>1048576){throw new ProtocolException('Invalid Jetour account response');}
        try{$result=json_decode($raw,true,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Invalid Jetour account JSON');}
        if(!is_array($result)||!str_starts_with(ltrim($raw),'{')){throw new ProtocolException('Jetour account object required');}
        $status=(string)($result['status']??'');
        if($status!=='200'&&!($this->profile==='java'&&$status==='SUCCEED')){
            $messages=[];foreach(['message','msg','error'] as $field){$value=$result[$field]??null;if(is_scalar($value)&&strlen((string)$value)>0&&!in_array((string)$value,$messages,true)){$messages[]=(string)$value;}}
            throw new BusinessException((string)($result['status']??$result['code']??'missing'),$path,implode('；',$messages));
        }return $result;
    }
    public function sendSms(string $phone,array|string|null $slideVerifyParam=null):void {
        self::phone($phone);$proof=$this->verification($slideVerifyParam);$body=['mobile'=>$phone];
        if($this->profile==='java'){$body+=['template'=>'register_verification_code','slideVerifyParam'=>$proof,'version'=>'3.2.92'];}
        elseif($proof!==null){$body['slideVerifyParam']=$proof;}
        $this->operation(fn()=>$this->post('/api/v1/common/mobile/sms',$body));
    }
    private function session(array $response):array {
        $data=$response['data']??null;$external=is_array($data)?($data['externalToken']??null):null;
        if(!is_array($data)||!is_array($external)){throw new ProtocolException('Jetour login token missing');}
        $sdk=$external['sdkToken']??null;$access=$data['accessToken']??null;
        foreach([$sdk,$access] as $token){if(!is_string($token)||!preg_match('/^[\x21-\x7e]{1,8192}$/D',$token)){throw new ProtocolException('Jetour login token missing');}}
        $pwd=$response['data']['pwdToken']??$response['data']['pcodeToken']??$response['data']['externalToken']['pwdToken']??null;
        if(!is_string($pwd)||!preg_match('/^[\x21-\x7e]{1,4096}$/D',$pwd)){$pwd=null;}
        return ['version'=>1,'provider'=>'jetour','device_id'=>$this->deviceId,'sdk_token'=>$sdk,'access_token'=>$access,'pwd_token'=>$pwd];
    }
    private function appLogin(string $phone,string $secret,bool $password,mixed $proof):array {
        $material=$this->post('/api/v1/common/secret',['algorithm'=>'aes','username'=>$phone])['data']??null;
        if(!is_array($material)||!is_string($material['random']??null)||!is_string($material['iv']??null)){throw new ProtocolException('Jetour login encryption material missing');}
        $encoded=Crypto::loginPassword($secret,$material['random'],$material['iv']);
        $body=$password?['username'=>$phone,'password'=>$encoded,'client_id'=>'bigapp']:['mobile'=>$phone,'verificationCode'=>$encoded,'isCreatePassword'=>false];
        $body+=['slideVerifyParam'=>$proof,'source'=>2,'deviceModel'=>'generic','version'=>'3.2.93','devicePlatform'=>'android','deviceBrand'=>'generic','osVersion'=>'33','devToken'=>'','deviceId'=>$this->deviceId];
        return $this->session($this->post($password?'/api/v1/uaa/mobile/token/secret':'/api/v1/uaa/mobile/mobile-code-login',$body));
    }
    public function login(string $phone,string $password,?array $slideVerifyParam=null):array {
        self::phone($phone);if($password===''||strlen($password)>4096){throw new SdkException('Invalid password');}$proof=$this->verification($slideVerifyParam,true);
        return $this->operation(fn():array=>$this->profile==='java'?$this->session($this->post('/api/v1/uaa/mobile/token',['username'=>$phone,'password'=>$password])):$this->appLogin($phone,$password,true,$proof));
    }
    public function loginSms(string $phone,string $code,?array $slideVerifyParam=null):array {
        self::phone($phone);if(!preg_match('/^[0-9]{4,8}$/D',$code)){throw new SdkException('Invalid verification code');}$proof=$this->verification($slideVerifyParam,true);
        return $this->operation(fn():array=>$this->profile==='java'?$this->session($this->post('/api/v1/uaa/mobile/mobile-code-login',['mobile'=>$phone,'verificationCode'=>$code,'source'=>20,'deviceModel'=>'Google','deviceType'=>'android','deviceId'=>$this->deviceId])):$this->appLogin($phone,$code,false,$proof));
    }
}
