<?php
declare(strict_types=1);
namespace CheryVehicleSDK;
final class Client {
    private array $config;
    private array $session;
    private SessionStore $store;
    private Transport $http;
    private string $bodyKey;
    private int $lastSeq = 0;
    private string $controlCredential = '';
    private array $stspAuth = [];
    private ?array $stspConfig = null;
    private const READ_PATHS = ['/asd/v1/rt/data','/asd/v1/baseData/vehicle/permissions','/asd/v1/vehicle/location',
        '/asd/v1/vehicle/travel','/asd/v1/vehicle/charge','/asd/v1/vehicle/theft','/asd/v1/vehicle/drive/record/state',
        '/asd/v1/vehicle/drive/record','/asd/v1/vehicle/drive/record/day','/asd/v1/vehicle/drive/record/last',
        '/asd/v1/vehicle/drive/record/last/detail','/asd/v1/vehicle/inspection'];


    public function __construct(?array $config = null, ?SessionStore $store = null, ?Transport $transport = null, private float $timeout = 20) {
        $this->config=($config??self::defaultConfig())+['dtsp_base'=>DTSP::BASE,'dtsp_app_id'=>DTSP::APP_ID,'dtsp_app_secret'=>DTSP::SECRET];
        foreach (['auth_base','bff_base','ntsp_base','dtsp_base'] as $key) {
            $url=parse_url((string)($this->config[$key]??''));
            if ($url===false || ($url['scheme']??'')!=='https' || empty($url['host']) || isset($url['user'])) { throw new SdkException('Valid HTTPS API bases required'); }
        }
        $key=base64_decode((string)($this->config['app_body_key_base64']??''),true);
        if ($key===false || !in_array(strlen($key),[16,24,32],true)) { throw new SdkException('Invalid App encryption key'); }
        if ($timeout<=0) { throw new SdkException('Positive HTTP timeout required'); }
        $this->bodyKey=$key; $this->store=$store??new MemoryStore(); $this->http=$transport??new CurlTransport();
        $id=random_bytes(16); $id[6]=chr((ord($id[6])&15)|64); $id[8]=chr((ord($id[8])&63)|128);$hex=bin2hex($id);
        $uuid=substr($hex,0,8).'-'.substr($hex,8,4).'-'.substr($hex,12,4).'-'.substr($hex,16,4).'-'.substr($hex,20);
        $this->session=['version'=>1,'phone'=>'','device_id'=>$uuid,'app'=>[],'sdk'=>[]];
    }
    public function __debugInfo(): array { return ['client'=>'[redacted]']; }
    public static function defaultConfig(): array { return json_decode(file_get_contents(__DIR__.'/protocol_defaults.json'),true,512,JSON_THROW_ON_ERROR); }
    private static function text(mixed $v): string { return $v===null?'':(is_bool($v)?($v?'true':'false'):(string)$v); }
    private static function expired(mixed $v): bool {
        if ($v===null) { return false; }
        if (is_numeric($v)) { $t=(float)$v;if ($t>1e11) { $t/=1000; } }
        else { $t=strtotime((string)$v);if ($t===false) { return false; } }
        return $t<=microtime(true)+30;
    }
    public function restore(): bool {
        $value=$this->store->load();if ($value===null) { return false; }
        $this->importSession($value);return true;
    }
    public function importSession(array $session): void {
        if (($session['version']??null)!==1 || empty($session['app']['accessToken'])) { throw new SdkException('Invalid session'); }
        $session['device_id']=$session['device_id']??$this->session['device_id'];
        $this->session=SessionFormat::copy($session);$this->controlCredential='';$this->stspAuth=[];$this->save();
    }
    public function clearSession(): void {
        $this->controlCredential='';$this->stspAuth=[];
        $this->store->clear();$this->session=['version'=>1,'phone'=>'','device_id'=>$this->session['device_id'],'app'=>[],'sdk'=>[]];
    }
    private function save(): void { $this->store->save($this->session); }
    private function request(string $method,string $url,array $headers,?string $body,?float $timeout=null): array {
        $response=$this->http->request($method,$url,$headers,$body,$timeout??$this->timeout);
        $status=(int)($response['status']??0);
        if ($status<200 || $status>=300) { throw new HttpException($status); }
        try { $value=json_decode($response['body'],true,512,JSON_THROW_ON_ERROR); }
        catch (\JsonException) { throw new ProtocolException('Response was not JSON'); }
        if (!is_array($value) || array_is_list($value)) { throw new ProtocolException('Expected JSON object'); }
        return $value;
    }
    private function qqRequest(string $path,array $body,bool $accountGet=false): array {
        $device=$this->session['device_id'];
        if (!QQ::safe($device)) { throw new SdkException('Invalid local device ID'); }
        $timestamp=(string)(int)floor(microtime(true)*1000);$nonce=substr(bin2hex(random_bytes(16)),0,10);
        $headers=['Content-Type'=>'application/json','Accept'=>'application/json','device-id'=>$device,'timestamp'=>$timestamp,'nonce'=>$nonce,
            'sign'=>QQ::sign($body,$device,$timestamp,$nonce),'url'=>$path,'app-brand'=>'QQ','TENANT-ID'=>'100001','platform'=>'7','app-v'=>'1.0.11',
            'firstRegisterPlatform'=>'APP','Accept-Language'=>'zh_CN','channel'=>'','dev-model'=>'CheryVehicleSDK','brand'=>'generic','manufacturer'=>'generic',
            'Time-Zone'=>'Asia/Shanghai','tlogTraceId'=>bin2hex(random_bytes(16))];
        if($accountGet){$token=$this->session['app']['accessToken']??null;if(!is_string($token)||!QQ::safe($token)){throw new SdkException('QQ account login required');}$headers['Authorization2']=$token;}
        $value=$this->request($accountGet?'GET':'POST','https://qq-app.mychery.com'.$path,$headers,$accountGet?null:Crypto::json($body));
        if (self::text($value['code']??null)!=='0') { throw new BusinessException(self::text($value['code']??'missing'),$path,self::text($value['msg']??$value['message']??'')); }
        return $value;
    }
    /** QQ account records with vinCode. Shared accounts may return an empty list. */
    public function qqVehicles(): array {
        $v=$this->qqRequest('/iapp/appUserCar/v2/myCarList',[],true);$rows=$v['data']??null;
        if(!is_array($rows)||!array_is_list($rows)){throw new ProtocolException('Invalid QQ vehicle list');}
        foreach($rows as $row){if(!is_array($row)||!isset($row['vinCode'])||!is_string($row['vinCode'])||!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$row['vinCode'])){throw new ProtocolException('Invalid QQ vehicle record');}}
        return $rows;
    }
    public function qqImageChallenge(string $phone): string {
        QQ::phone($phone);$v=$this->qqRequest('/iapp/user/generateValidateCode',['phone'=>QQ::encrypt($phone),'smsType'=>3]);
        $image=$v['data']['imageBase64']??null;
        if (!is_string($image)||trim($image)==='') { throw new ProtocolException('QQ image response missing imageBase64'); }return $image;
    }
    public function sendQQSMS(string $phone,string $imageCode): void {
        QQ::phone($phone);if (!QQ::safe($imageCode)||preg_match_all('/./us',$imageCode)>32) { throw new SdkException('Enter the image challenge manually'); }
        $this->qqRequest('/iapp/user/sms/send/withImage',['phone'=>QQ::encrypt($phone),'type'=>3,'imageCode'=>$imageCode]);
    }
    public function loginQQSMS(string $phone,string $code): void {
        QQ::phone($phone);if (!preg_match('/^[0-9]{4,8}$/D',$code)) { throw new SdkException('Expected a numeric SMS verification code'); }
        $v=$this->qqRequest('/iapp/user/loginWithBody2',['account'=>QQ::encrypt($phone),'code'=>QQ::encrypt($code),'loginType'=>'1']);
        $token=$v['data']['token']??null;if (!is_string($token)||!QQ::safe($token)) { throw new ProtocolException('QQ login response missing valid token'); }
        $app=['accessToken'=>$token];if (isset($v['data']['tokenExpireTime'])) { $app['expireAt']=$v['data']['tokenExpireTime']; }
        $next=['version'=>1,'phone'=>$phone,'device_id'=>$this->session['device_id'],'app'=>$app,'sdk'=>[]];
        $this->store->save($next);$this->session=$next;$this->controlCredential='';$this->stspAuth=[];
    }
    private function ensureApp(): void {
        if (empty($this->session['app']['accessToken'])) { throw new SdkException('Login or restore a session first'); }
        if (self::expired($this->session['app']['expireAt']??null)) { $this->refreshAppToken(); }
    }
    private function app(string $path,mixed $body=null,bool $auth=true,bool $authService=false,string $method='POST',array $query=[],bool $retry=false): mixed {
        if ($auth) { $this->ensureApp(); }
        $q=$auth?'access_token='.$this->session['app']['accessToken'].'&terminal=3':'terminal=3';
        ksort($query,SORT_STRING);
        foreach ($query as $k=>$v) { if (in_array($k,['access_token','terminal'],true)) { throw new SdkException('Reserved authentication query'); } $q.='&'.$k.'='.self::text($v); }
        $base=$this->config[$authService?'auth_base':'bff_base'];
        $url=rtrim($base,'/').'/'.ltrim($path,'/').'?'.http_build_query(['encryptParam'=>Crypto::appEncrypt($q,$this->bodyKey)],'', '&',PHP_QUERY_RFC3986);
        $headers=['Content-Type'=>'application/json; charset=UTF-8','Accept'=>'application/json, text/plain, */*',
            'Accept-Language'=>'zh-CN,zh;q=0.9','agent'=>'android','request-channel'=>'app','appVersion'=>$this->config['app_version'],
            'appVersionCode'=>$this->config['app_version_code'],'encryptFlag'=>'true'];
        $data=$body===null?null:Crypto::appEncrypt(Crypto::json($body),$this->bodyKey);
        try { $value=$this->request($method,$url,$headers,$data); }
        catch (HttpException $e) {
            if ($e->httpStatus===401 && $auth && $retry) { $this->refreshAppToken();return $this->app($path,$body,$auth,$authService,$method,$query,false); }
            throw $e;
        }
        if (self::text($value['status']??null)==='401' && $auth && $retry) { $this->refreshAppToken();return $this->app($path,$body,$auth,$authService,$method,$query,false); }
        if (self::text($value['status']??null)!=='200') { throw new BusinessException(self::text($value['status']??'missing'),$path,self::text($value['message']??$value['msg']??'')); }
        return $value['data']??null;
    }
    public function login(string $phone,string $password): void {
        if (!preg_match('/^\d{11}$/D',$phone)) { throw new SdkException('Expected 11-digit mobile number'); }
        $info=$this->app('api/v1/common/secret',['algorithm'=>'aes','username'=>$phone],false,true);
        if (!is_array($info) || !is_string($info['random']??null) || !is_string($info['iv']??null)) { throw new ProtocolException('Missing login AES parameters'); }
        $encrypted=Crypto::loginPassword($password,$info['random'],$info['iv']);
        $value=$this->app('api/v1/uaa/mobile/token/secret/app',['username'=>$phone,'password'=>$encrypted,'client_id'=>'bigapp','source'=>20,
            'deviceCode'=>'Google','deviceType'=>'android','deviceId'=>$this->session['device_id']],false,true);
        if (!is_array($value) || empty($value['accessToken'])) { throw new ProtocolException('Login returned no accessToken'); }
        $this->controlCredential='';$this->stspAuth=[];$this->session=['version'=>1,'phone'=>$phone,'device_id'=>$this->session['device_id'],'app'=>$value,'sdk'=>[]];$this->save();
    }
    /** Sends one SMS; forwards a legitimate slider result without automatic retry. */
    public function sendSmsCodeWithSolver(string $phone,CaptchaSolver $solver):mixed {
        $ticket=$solver->solve($phone);return $this->sendSmsCode($phone,$ticket->consume($phone));
    }
    public function sendSmsCodeWithSlider(string $phone,SliderSession $slider):mixed {
        $proof=$slider->consume($phone);
        return $this->sendSmsCode($phone,$proof);
    }
    public function sendSmsCode(string $phone,?array $slideVerifyParam=null): mixed {
        if (!preg_match('/^[0-9]{11}$/D',$phone)) { throw new SdkException('Expected 11-digit mobile number'); }
        return $this->app('api/v1/common/mobile/sms',['mobile'=>$phone,'template'=>'register_verification_code',
            'slideVerifyParam'=>$slideVerifyParam===null?null:(object)$slideVerifyParam,'version'=>$this->config['app_version']],false,true);
    }
    public function loginSms(string $phone,string $code,string $deviceModel='Google'): void {
        if (!preg_match('/^[0-9]{11}$/D',$phone) || strlen($code)<4 || trim($code)==='' || trim($deviceModel)==='') { throw new SdkException('Expected mobile number, code string of at least four characters and device model'); }
        $value=$this->app('api/v1/uaa/mobile/mobile-code-login',['mobile'=>$phone,'verificationCode'=>$code,'source'=>20,
            'deviceModel'=>$deviceModel,'deviceType'=>'android','deviceId'=>$this->session['device_id']],false,true);
        if (!is_array($value) || empty($value['accessToken'])) { throw new ProtocolException('SMS login returned no accessToken'); }
        $this->controlCredential='';$this->stspAuth=[];$this->session=['version'=>1,'phone'=>$phone,'device_id'=>$this->session['device_id'],'app'=>$value,'sdk'=>[]];$this->save();
    }
    public function refreshAppToken(): void {
        $refresh=$this->session['app']['refreshToken']??'';
        if ($refresh==='') { throw new SdkException('No refreshToken; login again'); }
        $data=$this->app('api/v1/uaa/oauth/refresh-token',['client_id'=>'bigapp','grant_type'=>'refresh_token','refresh_token'=>$refresh],false,true);
        if (!is_array($data) || empty($data['accessToken'])) { throw new ProtocolException('Refresh returned no accessToken'); }
        unset($this->session['app']['expireAt']);
        foreach ($data as $k=>$v) { if ($v!==null) { $this->session['app'][$k]=$v; } }$this->save();
    }
    public function vehicles(): array {
        $value=$this->app('web/chery/car-service/v2/car-manage/list',null,true,false,'GET',['mergeAuthFlag'=>1],true);
        if (!is_array($value) || !array_is_list($value)) { throw new ProtocolException('Invalid vehicle list'); }
        foreach ($value as $car) { if (!is_array($car)) { throw new ProtocolException('Invalid vehicle record'); } }
        return $value;
    }
    public function vehicle(?string $vin=null): array {
        $cars=$this->vehicles();$matches=array_values(array_filter($cars,fn($car)=>$vin===null || ($car['vin']??null)===$vin));
        if (count($matches)!==1) { throw new SdkException('Select one bound vehicle by VIN'); }
        $car=$matches[0];
        if (!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',(string)($car['vin']??''))) { throw new ProtocolException('Invalid VIN'); }
        if (!in_array(self::text($car['platform']??null),['0','1','2'],true)) { throw new SdkException('Only platforms 0, 1 and 2 are supported'); }
        return $car;
    }
    public function refreshSdkToken(): void {
        if (empty($this->session['phone'])) { throw new SdkException('Session has no phone'); }
        $data=$this->app('web/chery/car-service/v2/car-appsdk/getTspSdkToken',['phone'=>$this->session['phone']],true,false,'POST',[],true);
        if (!is_array($data) || empty($data['sdk_token']) || empty($data['userId'])) { throw new ProtocolException('SDK exchange requires verification or returned no token'); }
        $this->session['sdk']=$data;$this->save();
    }
    private function ensureSdk(): void {
        if (empty($this->session['sdk']['sdk_token']) || self::expired($this->session['sdk']['sdk_token_expire']??null)) { $this->refreshSdkToken(); }
        if (empty($this->session['sdk']['userId'])) { throw new SdkException('No SDK userId'); }
    }
    private function native(string $path,array $body,array $codes=['000000'],?float $timeout=null): mixed {
        $this->ensureSdk();$n=Crypto::nonce();$timestamp=(string)(int)floor(microtime(true)*1000);
        $headers=['Content-Type'=>'application/json','userId'=>self::text($this->session['sdk']['userId']),'Authorization'=>$this->session['sdk']['sdk_token'],
            'x-App-Id'=>$this->config['brand'],'x-App-Sys'=>'Android','x-App-Sys-Version'=>'33','x-Mobile-Model'=>'Pixel 5','timestamp'=>$timestamp,'nonce'=>$n,
            'sign'=>Crypto::sign($body,$this->config['ntsp_app_secret'],$n,$timestamp,$this->config['brand'])];
        if($this->controlCredential!==''){$headers['x-Rc-Pwd']=$this->controlCredential;}
        $value=$this->request('POST',rtrim($this->config['ntsp_base'],'/').$path,$headers,Crypto::json($body),$timeout);
        if (!in_array(self::text($value['code']??null),$codes,true)) { throw new BusinessException(self::text($value['code']??'missing'),$path,self::text($value['message']??$value['msg']??$value['description']??'')); }
        $b=$value['body']??null;
        if (is_string($b)) {
            if (trim($b)==='') { return null; }
            try { $b=json_decode($b,true,512,JSON_THROW_ON_ERROR); } catch (\JsonException) { throw new ProtocolException('Native body was not valid JSON'); }
        }
        return $b;
    }
    private function dtsp(string $path,array $body,?float $timeout=null): mixed {
        $this->ensureSdk();$uid=self::text($this->session['sdk']['dtspUserId']??null);if($uid===''){throw new SdkException('No DTSP userId');}
        $headers=['Content-Type'=>'application/json','userId'=>$uid,'access_token'=>$this->session['sdk']['sdk_token'],'timestamp'=>(string)(int)floor(microtime(true)*1000),'nonce'=>Crypto::nonce()];
        $envelope=DTSP::envelope($body,Crypto::nonce(),$this->config['dtsp_app_id'],$this->config['dtsp_app_secret']);
        $v=$this->request('POST',rtrim($this->config['dtsp_base'],'/').$path,$headers,Crypto::json($envelope),$timeout);
        if(self::text($v['resultCode']??null)!=='200'){throw new BusinessException(self::text($v['resultCode']??'missing'),$path,self::text($v['resultMessage']??''));}
        $data=$v['data']??null;if(is_string($data)){if(trim($data)===''){return null;}try{return json_decode($data,true,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Invalid DTSP data');}}return $data;
    }
    private function submitDtsp(array $car,string $action,array $params): CommandTicket {
        [$path,$body]=DTSP::control($action,$params);$this->ensureSdk();$uid=self::text($this->session['sdk']['dtspUserId']??null);if($uid===''){throw new SdkException('No DTSP userId');}
        $ticket=new CommandTicket($car['vin'],'',$action,false,1);$body=['userId'=>$uid,'vin'=>$car['vin']]+$body;
        try{$data=$this->dtsp($path,$body);if(!is_array($data)||!is_string($data['seq']??null)||$data['seq']===''){throw new ProtocolException('DTSP returned no sequence');}}
        catch(BusinessException $e){throw $e;}catch(HttpException $e){if($e->httpStatus>=400&&$e->httpStatus<500){throw $e;}throw new CommandUncertainException($ticket);}
        catch(TransportException|ProtocolException $e){throw new CommandUncertainException($ticket);}
        return new CommandTicket($car['vin'],$data['seq'],$action,true,1);
    }
    private function stspRequest(string $path,array $body,?string $aesKey=null,?float $timeout=null): array {
        $config=$this->stspConfig??STSP::defaults();$plain=Crypto::json($body);$digits='';for($i=0;$i<8;$i++){$digits.=(string)random_int(0,9);}
        $fields=['apiCode'=>$path,'appId'=>$config['app_id'],'body'=>$plain,'randomstr'=>Crypto::nonce(),
            'transationid'=>$config['app_id'].date('YmdHis').$digits,'timestamp'=>(string)(int)floor(microtime(true)*1000)];
        $signature=STSP::sign($fields,$config['app_secret']);$key=$aesKey===null?STSP::publicKey($config):null;
        $fields['body']=base64_encode($aesKey===null?STSP::rsaEncrypt($plain,$key):STSP::aes($plain,$aesKey));$fields['sign']=$signature;
        $headers=['Content-Type'=>'application/json','Access_token'=>$this->session['sdk']['sdk_token'],'channelCode'=>$config['brand'],'channel_code'=>$config['brand'],'X-BIZ-BRAND'=>$config['brand']];
        $value=$this->request('POST',rtrim($config['base_url'],'/').$path,$headers,Crypto::json($fields),$timeout);
        if(!isset($value['status'],$value['errorCode'])){throw new ProtocolException('Invalid STSP response envelope');}
        if(($value['status']??null)!=='SUCCEED'||self::text($value['errorCode']??null)!=='200'){
            $message=self::text($value['errorMessage']??'');$extra=self::text($value['extMessage']??'');if($extra!==''){$message.=($message!==''?'; ':'').$extra;}
            throw new BusinessException(self::text($value['errorCode']??'missing'),$path,$message);
        }
        $raw=isset($value['body'])&&is_string($value['body'])?STSP::decodeBody($value['body']):false;if($raw===false){throw new ProtocolException('Invalid STSP response body');}
        $decoded=$aesKey===null?STSP::rsaRecover($raw,$key):STSP::aes($raw,$aesKey,true);
        try{$result=json_decode($decoded,true,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Invalid STSP response JSON');}
        if(!is_array($result)||array_is_list($result)){throw new ProtocolException('Expected STSP response object');}return $result;
    }
    private function ensureStsp(): void {
        $this->ensureSdk();$token=self::text($this->session['sdk']['sdk_token']??null);$user=self::text($this->session['sdk']['stspUserId']??null);$device=$this->session['device_id'];
        $binding=Crypto::json([$token,$user,$device]);if(($this->stspAuth['binding']??null)!==$binding){$this->stspAuth=[];}
        if($token===''||$user===''||$device===''){throw new SdkException('STSP session identity missing');}
        if($this->stspAuth===[]){$auth=$this->stspRequest('/app-vehicle/v1/appKey/sdkAuth',['userId'=>$user,'phoneSn'=>$device,'osType'=>'ANDROID','osVersion'=>'33','deviceToken'=>'']);
            if(!is_string($auth['aesKey']??null)||$auth['aesKey']===''||!is_string($auth['userId']??null)||$auth['userId']===''){throw new ProtocolException('STSP auth missing key or user');}
            $this->stspAuth=['binding'=>$binding,'userId'=>$auth['userId'],'key'=>substr(md5($auth['aesKey']),8,16)];
        }

    }
    private function stspRead(string $path,string $vin): array {
        $this->ensureStsp();return $this->stspRequest($path,['userId'=>$this->stspAuth['userId'],'vin'=>$vin],$this->stspAuth['key']);
    }
    private function submitStsp(array $car,string $action,array $params): CommandTicket {
        return $this->submitStspCommand($car,$action,STSP::command($action,$params),'KX65EV','');
    }
    private function submitStspCommand(array $car,string $action,array $command,string $modelCode,string $pcode): CommandTicket {
        $this->ensureStsp();$ticket=new CommandTicket($car['vin'],'',$action,false,2);
        try{$result=$this->stspRequest('/app-vehicle/v1/appVehicle/remoteControl',['userId'=>$this->stspAuth['userId'],'vin'=>$car['vin'],'modelCode'=>$modelCode,'pcode'=>$pcode,'command'=>$command],$this->stspAuth['key']);}
        catch(BusinessException $e){throw $e;}catch(HttpException $e){if($e->httpStatus>=400&&$e->httpStatus<500){throw $e;}throw new CommandUncertainException($ticket);}catch(\Throwable){throw new CommandUncertainException($ticket);}
        $seq=$result['sendId']??null;if(!is_string($seq)||$seq===''||$seq==='0'){throw new CommandUncertainException($ticket);}return new CommandTicket($car['vin'],$seq,$action,true,2);
    }
    /** Experimental, unverified command for a selected authorized STSP vehicle; never retried. */
    public function submitStspFeature(string $vin,string $feature,array $params=[],string $modelCode='KX65EV',string $pcode=''):CommandTicket {
        return $this->submitStspExperimental($vin,STSPFeatures::command($feature,$params),$modelCode,$pcode);
    }
    public function submitStspExperimental(string $vin,array $command,string $modelCode='KX65EV',string $pcode=''): CommandTicket {
        if(!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$vin)){throw new SdkException('Explicit uppercase VIN required');}if($modelCode===''){$modelCode='KX65EV';}
        if(!QQ::safe($modelCode)||strlen($modelCode)>128||($pcode!==''&&!QQ::safe($pcode))||strlen($pcode)>256){throw new SdkException('Invalid STSP modelCode or pcode');}
        $command=STSP::validateCommand($command);$car=$this->vehicle($vin);if(self::text($car['platform'])!=='2'){throw new SdkException('Experimental STSP command requires platform=2');}
        return $this->submitStspCommand($car,'stsp_experimental',$command,$modelCode,$pcode);
    }
    private function stspResult(CommandTicket $ticket,?float $timeout=null): CommandResult {
        if($ticket->seq===''||$ticket->seq==='0'){throw new SdkException('STSP sendId unavailable; do not resubmit');}$this->ensureStsp();
        return STSP::result($this->stspRequest('/app-vehicle/v1/appVehicle/remote/result',['userId'=>$this->stspAuth['userId'],'vin'=>$ticket->vin,'sendId'=>$ticket->seq],$this->stspAuth['key'],$timeout),$ticket);
    }
    public function state(?string $vin=null): VehicleState {
        $car=$this->vehicle($vin);if(self::text($car['platform'])==='2'){$body=STSP::state($this->stspRead('/app-vehicle/v2/appVehicle/queryVehStatusEV',$car['vin']));}else{$body=self::text($car['platform'])==='1'?$this->dtsp('/cheryAppData/vehicleRealtimeData/getVehicleConditionData',['vin'=>$car['vin']]):$this->native('/asd/v1/rt/data',['vin'=>$car['vin']]);}
        if (!is_array($body) || ($body['vin']??null)!==$car['vin']) { throw new ProtocolException('State response VIN mismatch'); }
        return new VehicleState($body);
    }
    private function tripRecord(string $kind,?string $vin): mixed {
        $car=$this->vehicle($vin);
        if(self::text($car['platform'])!=='1'){throw new SdkException('Trip helpers require DTSP platform=1');}
        $body=['vin'=>$car['vin']];
        if($kind==='switchData'){
            $this->ensureSdk();$user=self::text($this->session['sdk']['dtspUserId']??'');
            if($user===''){throw new SdkException('SDK session has no dtspUserId');}
            $body['userId']=$user;
        }
        return $this->dtsp('/cheryAppData/vehicleTripRecord/'.$kind,$body);
    }
    public function tripRecordState(?string $vin=null): mixed {return $this->tripRecord('switchData',$vin);}
    public function lastTrip(?string $vin=null): mixed {return $this->tripRecord('lastTime',$vin);}
    public function lastTripDetail(?string $vin=null): mixed {return $this->tripRecord('lastTimeDetailed',$vin);}
    public function permissions(?string $vin=null): mixed {
        $car=$this->vehicle($vin);if(self::text($car['platform'])==='2'){return $this->stspRead('/app-vehicle/v1/appVehicle/getVehFuns',$car['vin']);}$auth=[];
        foreach (explode(',',(string)($car['autMethod']??'')) as $x) {
            if ($x==='') { continue; } if (!ctype_digit($x)) { throw new ProtocolException('Invalid authType'); } $auth[]=(int)$x;
        }
        if(self::text($car['platform'])==='1'){return $this->dtsp('/cheryAppData/baseData/vehicle/permissionList',['vin'=>$car['vin'],'vehicleTypeId'=>$car['vehicleTypeId'],'appRoleTypeList'=>$auth]);}
        return $this->native('/asd/v1/baseData/vehicle/permissions',['vin'=>$car['vin'],'vehicleTypeId'=>$car['vehicleTypeId'],'authType'=>$auth]);
    }
    /** Explicit-VIN NTSP read; does not consult the vehicle list or enable control paths. */
    public function queryNtspVehicle(string $vin,string $path,array $params=[]): mixed {
        if(!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$vin)){throw new SdkException('Explicit 17-character uppercase VIN required');}
        if(!in_array($path,self::READ_PATHS,true)){throw new SdkException('Path is not in read-only allowlist');}
        if(array_key_exists('vin',$params)&&$params['vin']!==$vin){throw new SdkException('Body VIN mismatch');}
        $params['vin']=$vin;return $this->native($path,$params);
    }
    /** Keep the normal VehicleState return type while binding the response to the explicit VIN. */
    public function readNtspState(string $vin): VehicleState {
        $body=$this->queryNtspVehicle($vin,'/asd/v1/rt/data');
        if(!is_array($body)||($body['vin']??null)!==$vin){throw new ProtocolException('State response VIN mismatch');}
        return new VehicleState($body);
    }
    public function queryNtsp(string $path,array $params=[],?string $vin=null): mixed {
        if (!in_array($path,self::READ_PATHS,true)) { throw new SdkException('Path is not in read-only allowlist'); }
        $car=$this->vehicle($vin);if(self::text($car['platform'])!=='0'){throw new SdkException('queryNtsp requires platform=0');}
        if (isset($params['vin']) && $params['vin']!==$car['vin']) { throw new SdkException('Body VIN mismatch'); }
        $params['vin']=$car['vin'];return $this->native($path,$params);
    }
    private function submit(?string $vin,string $action,string $path,array $params): CommandTicket {
        $car=$this->vehicle($vin);if(self::text($car['platform'])==='2'){return $this->submitStsp($car,$action,$params);}if(self::text($car['platform'])==='1'){return $this->submitDtsp($car,$action,$params);}
        return $this->submitNtsp($car['vin'],$action,$path,$params);
    }
    /** Explicit authorized QQ3 NTSP VIN; air_on uses 25 C for 5 minutes. */
    public function qqControl(string $vin,string $action): CommandTicket {
        if(!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$vin)){throw new SdkException('Invalid explicit VIN');}
        $actions=[
            'lock'=>['lockControl',['lockType'=>'0']],
            'unlock'=>['lockControl',['lockType'=>'1']],
            'window_open'=>['windowControl',['controlType'=>'1']],
            'window_close'=>['windowControl',['controlType'=>'0']],
            'window_vent'=>['windowControl',['controlType'=>'2']],
            'air_on'=>['airControl',['airType'=>'0','airControlType'=>'1','temperature'=>'25','times'=>'5']],
            'air_off'=>['airControl',['airType'=>'0','airControlType'=>'0']],
        ];
        if(!isset($actions[$action])){throw new SdkException('Unsupported QQ control action');}
        [$path,$params]=$actions[$action];
        return $this->submitNtsp($vin,$action,'/asc/v1/vc/'.$path,$params);
    }
    public function qqChargeSchedule(string $vin): mixed {
        return $this->queryNtspVehicle($vin,'/asd/v1/vehicle/charge');
    }
    /** Replace with one recurring HH:mm plan; weekday protocol values 1..7. */
    public function setQQChargeSchedule(string $vin,string $start,string $end,array $weekdays,bool $enabled=true,bool $planEnabled=true): CommandTicket {
        if(!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$vin)){throw new SdkException('Invalid VIN');}
        $minute=static function(string $s):int{if(!preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/D',$s)){throw new SdkException('Expected HH:mm');}return (int)substr($s,0,2)*60+(int)substr($s,3);};
        $a=$minute($start);$duration=($minute($end)-$a+1440)%1440;
        if(!$duration||!array_is_list($weekdays)||!$weekdays||count(array_unique($weekdays))!==count($weekdays)){throw new SdkException('Invalid duration or weekdays');}
        foreach($weekdays as $day){if(!is_int($day)||$day<1||$day>7){throw new SdkException('Invalid weekday');}}
        return $this->submitNtsp($vin,'charge_appoint_control','/asc/v1/vc/chargeAppointControl',['mainSwitch'=>(int)$enabled,'chargeAppointPlans'=>[['switchStatus'=>(int)$planEnabled,'startTime'=>$a,'timeConsuming'=>$duration,'cycleData'=>$weekdays]]]);
    }
    /** Immediate charging start/stop; not yet live verified on QQ3. */
    public function controlQQCharging(string $vin,bool $enabled,bool $allowUnverified=false): CommandTicket {
        if(!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$vin)){throw new SdkException('Invalid VIN');}
        if(!$allowUnverified){throw new SdkException('QQ charging start/stop requires explicit opt-in');}
        return $this->submitNtsp($vin,'charge_start_stop_control','/asc/v1/vc/chargeStartStopControl',['controlType'=>$enabled?'1':'0']);
    }
    private function submitNtsp(string $vin,string $action,string $path,array $params): CommandTicket {
        $this->ensureSdk();
        foreach (['vin','seq','clientType'] as $reserved) { if (array_key_exists($reserved,$params)) { throw new SdkException('Reserved command field'); } }
        $ms=max((int)floor(microtime(true)*1000),$this->lastSeq+1);$this->lastSeq=$ms;
        $seq=$vin.'-'.$ms;$ticket=new CommandTicket($vin,$seq,$action,false);
        $body=['clientType'=>1,'seq'=>$seq,'vin'=>$vin]+$params;
        try { $this->native($path,$body,['A00079']); }
        catch (BusinessException $e) { throw $e; }
        catch (HttpException $e) {
            if ($e->httpStatus>=400 && $e->httpStatus<500) { throw $e; }
            throw new CommandUncertainException($ticket);
        }
        catch (TransportException|ProtocolException $e) { throw new CommandUncertainException($ticket); }
        return new CommandTicket($vin,$seq,$action,true);
    }
    public function lock(?string $vin=null): CommandTicket { return $this->submit($vin,'lock','/asc/v1/vc/lockControl',['lockType'=>'0']); }
    public function unlock(?string $vin=null,bool $allowUnverified=false): CommandTicket {
        if (!$allowUnverified) { throw new SdkException('Unlock is unverified; explicit opt-in required'); }
        return $this->submit($vin,'unlock','/asc/v1/vc/lockControl',['lockType'=>'1']);
    }
    public function submitUnverified(string $action,array $params,?string $vin=null,bool $allowUnverified=false): CommandTicket {
        if (!$allowUnverified || !isset(ControlCatalog::definitions()[$action])) { throw new SdkException('Unknown or unverified command requires explicit opt-in'); }
        $params=ControlCatalog::prepare($action,$params);$this->validateRawControl($action,$params);return $this->submit($vin,$action,ControlCatalog::definitions()[$action]['path'],$params);
    }
    public function setControlCredential(string $value): void {
        if(str_contains($value,"\r")||str_contains($value,"\n")){throw new SdkException('Invalid control credential header');}
        $this->controlCredential=$value;
    }
    public function controls(): ControlAPI { return new ControlAPI($this); }
    public static function controlCatalog(): array { return ControlCatalog::definitions(); }
    private function validateRawControl(string $action,array $params): void {ControlCatalog::validateSemantics($action,$params);}
    public function startEngine(int $minutes=15,?string $vin=null): CommandTicket {
        if ($minutes<=0) { throw new SdkException('minutes must be a positive integer; supported durations depend on vehicle'); }
        return $this->submit($vin,'engine_start','/asc/v1/vc/engineControl',['controlType'=>'1','times'=>$minutes]);
    }
    public function stopEngine(?string $vin=null,bool $allowUnverified=false): CommandTicket {
        if (!$allowUnverified) { throw new SdkException('Engine stop is not live-tested; explicit opt-in required'); }
        return $this->submit($vin,'engine_stop','/asc/v1/vc/engineControl',['controlType'=>'0','times'=>15]);
    }
    public function controlWindows(string $mode,?string $vin=null): CommandTicket {
        $modes=['close'=>'0','open'=>'1','vent'=>'2'];
        if (!isset($modes[$mode])) { throw new SdkException('window mode must be open, close or vent'); }
        return $this->submit($vin,'window_'.$mode,'/asc/v1/vc/windowControl',['controlType'=>$modes[$mode]]);
    }
    public function controlTailgate(string $mode,?string $vin=null,bool $allowUnverified=false): CommandTicket {
        if (!$allowUnverified) { throw new SdkException('Tailgate is not live-tested; explicit opt-in required'); }
        if (!in_array($mode,['open','close'],true)) { throw new SdkException('tailgate mode must be open or close'); }
        return $this->submit($vin,'tailgate_'.$mode,'/asc/v1/vc/tailgateControl',['controlType'=>$mode==='open'?'1':'0']);
    }
    public function commandResult(CommandTicket $ticket,?float $timeout=null): CommandResult {
        if($ticket->platform===2){return $this->stspResult($ticket,$timeout);}
        if($ticket->platform===1){if($ticket->seq===''){throw new SdkException('DTSP server sequence unavailable; do not resubmit');}return DTSP::result($this->dtsp('/cheryAppControl/remoteResult/find',['vin'=>$ticket->vin,'seq'=>$ticket->seq],$timeout),$ticket);}if($ticket->platform!==0){throw new SdkException('Unsupported ticket platform');}
        $body=$this->native('/asd/v1/vehicle/control/result',['vin'=>$ticket->vin,'seq'=>$ticket->seq],['000000'],$timeout);
        return self::parseResult($body,$ticket);
    }
    public static function parseResult(mixed $body,CommandTicket $ticket): CommandResult {
        $pending=new CommandResult('pending');
        if (!is_array($body) || !is_array($body['content']??null)) { return $pending; }
        $content=$body['content'];
        if (($content['serviceType']??null)==='5A02' || (isset($content['vin']) && $content['vin']!==$ticket->vin)) { return $pending; }
        $data=$content['data']??null;
        if (!is_array($data) || ($data['seq']??null)!==$ticket->seq) { return $pending; }
        $result=self::text($data['result']??'');$time=self::text($data['resultTime']??'');
        if (in_array($result,['1','3','4','6'],true)) { return new CommandResult('failed',$result,$time,(array)($data['reason']??[])); }
        if ($result==='5' || ($result==='2' && self::text($data['hasAsy']??'')!=='1')) { return new CommandResult('success',$result,$time); }
        return new CommandResult($result==='2'?'intermediate':'pending',$result,$time);
    }
    public function waitForCommand(CommandTicket $ticket,float $timeout=50,float $interval=3): CommandResult {
        if ($timeout<=0 || $interval<=0) { throw new SdkException('Positive timeout and interval required'); }
        $end=hrtime(true)/1e9+$timeout;
        while (true) {
            $remaining=$end-hrtime(true)/1e9;if ($remaining<=0) { throw new CommandTimeoutException($ticket); }
            try { $result=$this->commandResult($ticket,min($remaining,$this->timeout)); }
            catch (TransportException $e) { if (hrtime(true)/1e9>=$end) { throw new CommandTimeoutException($ticket); } throw $e; }
            if (in_array($result->status,['success','failed'],true)) { return $result; }
            $remaining=$end-hrtime(true)/1e9;if ($remaining<=0) { throw new CommandTimeoutException($ticket); }
            usleep((int)(min($interval,$remaining)*1e6));
        }
    }
}
