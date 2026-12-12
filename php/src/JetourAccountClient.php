<?php
declare(strict_types=1);
namespace CheryVehicleSDK;

/** Normal UAA login. Passwords and SMS codes are never retained by this client. */
final class JetourAccountClient {
    private Transport $http;
    private bool $busy=false;
    public function __construct(private string $deviceId,?Transport $transport=null,private float $timeout=20) {
        if(!preg_match('/^[\x21-\x7e]{1,256}$/D',$deviceId)||!is_finite($timeout)||$timeout<=0||$timeout>120){throw new SdkException('Invalid Jetour account options');}
        $this->http=$transport??new CurlTransport();
    }
    public function __debugInfo():array{return ['client'=>'JetourAccountClient [redacted]'];}
    private static function phone(string $phone):void {if(!preg_match('/^1[3-9][0-9]{9}$/D',$phone)){throw new SdkException('Invalid phone');}}
    private function post(string $path,array $body):array {
        if($this->busy){throw new SdkException('Jetour account operation in progress');}$this->busy=true;
        try{
            $headers=['Content-Type'=>'application/json; charset=UTF-8','User-Agent'=>'okhttp/4.12.0','agent'=>'android','request-channel'=>'app','appVersion'=>'3.2.92','appVersionCode'=>'30292'];
            if($path!=='/api/v1/common/mobile/sms'){$headers+=['tenantId'=>'jetour','channelCode'=>'jetour','X-BIZ-BRAND'=>'jetour'];}
            $response=$this->http->request('POST','https://uaa-consumer.jetour.com.cn'.$path,$headers,Crypto::json($body),$this->timeout);
            if(($response['status']??null)!==200){throw new HttpException((int)($response['status']??0));}
            $raw=$response['body']??null;if(!is_string($raw)||strlen($raw)>1048576){throw new ProtocolException('Invalid Jetour account response');}
            try{$result=json_decode($raw,true,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Invalid Jetour account JSON');}
            if(!is_array($result)||!str_starts_with(ltrim($raw),'{')){throw new ProtocolException('Jetour account object required');}
            if(!in_array($result['status']??null,[200,'200','SUCCEED'],true)){throw new BusinessException((string)($result['error']??$result['code']??$result['status']??'missing'),$path,(string)($result['message']??$result['msg']??''));}
            return $result;
        }finally{$this->busy=false;}
    }
    public function sendSms(string $phone,array|string|null $slideVerifyParam=null):void {
        self::phone($phone);$this->post('/api/v1/common/mobile/sms',['mobile'=>$phone,'template'=>'register_verification_code','slideVerifyParam'=>$slideVerifyParam,'version'=>'3.2.92']);
    }
    private function session(array $response):array {
        $sdk=$response['data']['externalToken']['sdkToken']??null;$access=$response['data']['accessToken']??null;
        foreach([$sdk,$access] as $token){if(!is_string($token)||!preg_match('/^[\x21-\x7e]{1,8192}$/D',$token)){throw new ProtocolException('Jetour login token missing');}}
        $pwd=$response['data']['pwdToken']??$response['data']['pcodeToken']??$response['data']['externalToken']['pwdToken']??null;
        if(!is_string($pwd)||!preg_match('/^[\x21-\x7e]{1,4096}$/D',$pwd)){$pwd=null;}
        return ['version'=>1,'provider'=>'jetour','device_id'=>$this->deviceId,'sdk_token'=>$sdk,'access_token'=>$access,'pwd_token'=>$pwd];
    }
    public function login(string $phone,string $password):array {
        self::phone($phone);if($password===''||strlen($password)>4096){throw new SdkException('Invalid password');}
        return $this->session($this->post('/api/v1/uaa/mobile/token',['username'=>$phone,'password'=>$password]));
    }
    public function loginSms(string $phone,string $code):array {
        self::phone($phone);if(!preg_match('/^[0-9]{4,8}$/D',$code)){throw new SdkException('Invalid verification code');}
        return $this->session($this->post('/api/v1/uaa/mobile/mobile-code-login',['mobile'=>$phone,'verificationCode'=>$code,'source'=>20,'deviceModel'=>'Google','deviceType'=>'android','deviceId'=>$this->deviceId]));
    }
}
