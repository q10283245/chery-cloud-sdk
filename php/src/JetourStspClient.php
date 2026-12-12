<?php
declare(strict_types=1);
namespace CheryVehicleSDK;

/** Jetour STSP adapter with NTSP state routing. Account login is provided by JetourAccountClient. */
final class JetourStspClient {
    private const AUTH='/app-vehicle/v1/appKey/sdkAuth';
    private const VEHICLES='/app-btkey/v1/btKey/queryBindList';
    private const STATE='/app-vehicle/v2/appVehicle/queryVehStatus';
    private const STATE_EV='/app-vehicle/v2/appVehicle/queryVehStatusEV';
    private const PERMISSIONS='/app-vehicle/v1/appVehicle/getVehFuns';
    private const SCENES='/app-vehicle/v1/appVehicle/getSceneControlTask';
    private const CONTROL='/app-vehicle/v1/appVehicle/remoteControl';
    private const RESULT='/app-vehicle/v1/appVehicle/remote/result';
    private Transport $http;
    private array $config;
    private \OpenSSLAsymmetricKey $publicKey;
    private ?string $key=null;
    private string $userId='';
    private bool $busy=false;
    private ?string $pcodeToken=null;
    private array $statePaths=[];
    private string $ntspCredential='';
    private ?float $ntspCredentialDeadline=null;
    private int $ntspCredentialRevision=0;
    private int $ntspLastSequence=0;
    private bool $ntspBeforeSubmit=false;
    public function __construct(private string $sdkToken,private string $deviceId,?Transport $transport=null,private float $timeout=20,?array $config=null,?string $pcodeToken=null) {
        self::credential($sdkToken,8192);self::credential($deviceId,128);
        if(!is_finite($timeout)||$timeout<=0){throw new SdkException('Invalid Jetour timeout');}
        $this->config=$config??STSP::defaults();
        foreach(['base_url','app_id','app_secret','public_key_base64'] as $field){if(!is_string($this->config[$field]??null)){throw new SdkException('Invalid Jetour configuration');}}
        $url=parse_url($this->config['base_url']);
        if($url===false||($url['scheme']??null)!=='https'||empty($url['host'])||isset($url['user'])||isset($url['pass'])||isset($url['query'])||isset($url['fragment'])||!in_array($url['path']??'',['','/'],true)){throw new SdkException('HTTPS Jetour base required');}
        self::credential($this->config['app_id'],256);self::credential($this->config['app_secret'],4096);
        $this->publicKey=STSP::publicKey($this->config);$this->http=$transport??new CurlTransport();
        if($pcodeToken!==null){self::credential($pcodeToken,4096);$this->pcodeToken=$pcodeToken;}
    }
    /** Sets the login response pwdToken (BFG JWT) sent as the pcode_token header on controls. */
    public function setControlCredential(?string $pcodeToken):void {
        if($pcodeToken!==null){self::credential($pcodeToken,4096);}
        $this->operation(function()use($pcodeToken):void{$this->pcodeToken=$pcodeToken;});
    }
    public function __debugInfo():array{return ['client'=>'JetourStspClient [redacted]'];}
    private static function credential(string $value,int $max):void {if($value===''||strlen($value)>$max||trim($value)!==$value||preg_match('/[\x00-\x1f\x7f]/',$value)){throw new SdkException('Invalid Jetour credential');}}
    private static function vin(string $vin):void {if(!preg_match('/^[A-HJ-NPR-Z0-9]{17}$/D',$vin)){throw new SdkException('Invalid Jetour VIN');}}
    private function operation(callable $operation):mixed {if($this->busy){throw new SdkException('Jetour operation already in progress');}$this->busy=true;try{return $operation();}finally{$this->busy=false;}}
    public function updateCredentials(string $sdkToken,string $deviceId):void {
        self::credential($sdkToken,8192);self::credential($deviceId,128);
        $change=function()use($sdkToken,$deviceId):void{if($this->sdkToken!==$sdkToken||$this->deviceId!==$deviceId){$this->key=null;$this->userId='';$this->sdkToken=$sdkToken;$this->deviceId=$deviceId;$this->statePaths=[];$this->pcodeToken=null;$this->clearNtspCredential();}};
        if($this->ntspBeforeSubmit){$change();}else{$this->operation($change);}
    }
    /** Returns only the SDK-auth user ID; AES material remains private. */
    public function authenticate():string {return $this->operation(function():string{$this->ensureAuth();return $this->userId;});}
    private function ensureAuth():void {
        if($this->key!==null&&$this->userId!==''){return;}
        $value=$this->request(self::AUTH,['userId'=>'','phoneSn'=>md5($this->deviceId),'osType'=>'ANDROID','osVersion'=>'33','deviceToken'=>''],null);
        if(!is_string($value['aesKey']??null)){throw new ProtocolException('Jetour sdkAuth identity is incomplete');}
        $user=self::userId($value['userId']??null);self::credential($value['aesKey'],4096);
        $this->userId=$user;$this->key=substr(md5($value['aesKey']),8,16);
    }
    private function request(string $path,array $body,?string $key,?callable $beforeSend=null,?float $timeout=null):array {
        if(!in_array($path,[self::AUTH,self::VEHICLES,self::STATE,self::STATE_EV,self::PERMISSIONS,self::SCENES,self::CONTROL,self::RESULT],true)){throw new SdkException('Unsupported Jetour route');}
        if(in_array($path,[self::SCENES,self::CONTROL,self::RESULT],true)&&$key===null){throw new SdkException('Jetour authentication required');}
        $plain=Crypto::json($body);$app=$this->config['app_id'];
        $fields=['apiCode'=>$path,'appId'=>$app,'body'=>$plain,'randomstr'=>bin2hex(random_bytes(16)),
            'transationid'=>$app.date('YmdHis').sprintf('%08d',random_int(0,99999999)),'timestamp'=>(string)(int)floor(microtime(true)*1000)];
        $fields['sign']=STSP::sign($fields,$this->config['app_secret']);
        $fields['body']=base64_encode($key===null?STSP::rsaEncrypt($plain,$this->publicKey):STSP::aes($plain,$key));
        $wire=Crypto::json($fields);
        if($beforeSend!==null){$beforeSend();}
        $headers=['Content-Type'=>'application/json; charset=utf-8','User-Agent'=>'okhttp/4.12.0','Access_token'=>$this->sdkToken,
             'tenantId'=>'jetour','channelCode'=>'jetour','channel_code'=>'jetour','X-BIZ-BRAND'=>'jetour'];
        if($path===self::CONTROL&&$this->pcodeToken!==null){$headers['pcode_token']=$this->pcodeToken;}
        $response=$this->http->request('POST',rtrim($this->config['base_url'],'/').$path,
            $headers,$wire,$timeout===null?$this->timeout:min($this->timeout,$timeout));
        if(!is_int($response['status']??null)||$response['status']<200||$response['status']>=300){if(($response['status']??null)===401){$this->invalidateNtspAuth();}throw new HttpException(is_int($response['status']??null)?$response['status']:0);}
        $raw=$response['body']??null;if(!is_string($raw)||strlen($raw)>8*1024*1024){throw new ProtocolException('Invalid Jetour response');}
        try{$env=json_decode($raw,true,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Jetour response is not JSON');}
        if(!is_array($env)||!str_starts_with(ltrim($raw),'{')){throw new ProtocolException('Jetour response object required');}
        if(($env['status']??null)!=='SUCCEED'||(string)($env['errorCode']??'')!=='200'){
            $message=trim((string)($env['errorMessage']??'').' '.(string)($env['extMessage']??''));
            throw new BusinessException((string)($env['errorCode']??'missing'),$path,$message);
        }
        if(array_key_exists('apiCode',$env)&&!in_array($env['apiCode'],[$path,'/jetour.mychery.com:86'.$path],true)){throw new ProtocolException('Jetour response route mismatch');}
        if(!is_string($env['body']??null)||strlen($env['body'])>1400000){throw new ProtocolException('Invalid Jetour encrypted body');}
        $cipher=STSP::decodeBody($env['body']);if(strlen($cipher)>1024*1024){throw new ProtocolException('Jetour body too large');}
        $clear=$key===null?STSP::rsaRecover($cipher,$this->publicKey):STSP::aes($cipher,$key,true);
        try{$value=json_decode($clear,true,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Invalid Jetour decrypted JSON');}
        if(!is_array($value)||!str_starts_with(ltrim($clear),'{')){throw new ProtocolException('Jetour decrypted object required');}
        if($key!==null&&array_key_exists('userId',$value)&&self::userId($value['userId'])!==$this->userId){throw new ProtocolException('Jetour response account mismatch');}
        return $value;
    }
    private static function userId(mixed $value):string {
        if(is_int($value)&&$value>=0&&$value<=9007199254740991){return (string)$value;}
        if(is_string($value)){self::credential($value,256);if(!preg_match('/^[\x20-\x7e]+$/D',$value)){throw new ProtocolException('Jetour user ID must be ASCII');}return $value;}
        throw new ProtocolException('Invalid Jetour user ID');
    }
    /** Merges bound/shared rows. Source labels never imply action permissions. */
    public function vehicles():array {return $this->operation(fn():array=>$this->readVehicles());}
    private function readVehicles():array {
        $this->ensureAuth();$raw=$this->request(self::VEHICLES,['brandCode'=>'JETOUR','userId'=>$this->userId],$this->key);
        $result=[];$indexes=[];
        foreach(['bindDtos'=>'bound','grantDtos'=>'granted'] as $field=>$label){
            $rows=$raw[$field]??null;if(!is_array($rows)||!array_is_list($rows)||count($rows)>4096){throw new ProtocolException('Invalid Jetour vehicle list');}
            $seen=[];
            foreach($rows as $row){if(!is_array($row)||!is_string($row['vin']??null)){throw new ProtocolException('Invalid Jetour vehicle row');}$vin=$row['vin'];self::vin($vin);if(isset($seen[$vin])){throw new ProtocolException('Duplicate VIN within Jetour list group');}$seen[$vin]=true;
                if(array_key_exists($vin,$indexes)){$at=$indexes[$vin];if(!in_array($label,$result[$at]['jetourListSources'],true)){$result[$at]['jetourListSources'][]=$label;}
                    continue;}
                if(count($result)>=4096){throw new ProtocolException('Jetour merged list exceeds limit');}
                $row['jetourListSources']=[$label];$indexes[$vin]=count($result);$result[]=$row;
            }
        }
        return $result;
    }
    private function boundVehicle(string $vin):array {self::vin($vin);foreach($this->readVehicles() as $row){if($row['vin']===$vin){return $row;}}throw new SdkException('Vehicle is not in current Jetour account list');}
    private static function platform(array $row):int {
        $value=$row['platform']??null;
        if($value===null||$value==='2'||((is_int($value)||is_float($value))&&$value==2)){return 2;}
        if($value==='0'||((is_int($value)||is_float($value))&&$value==0)){return 0;}
        throw new SdkException('Unsupported Jetour vehicle platform');
    }
    private function bound(string $vin):void {if(self::platform($this->boundVehicle($vin))!==2){throw new SdkException('Jetour NTSP operation is not supported');}}
    private function ntspState(string $vin):array {
        $value=self::ntspObject($this->ntspRequest('/asd/v1/rt/data',['vin'=>$vin]));
        if(($value->vin??null)!==$vin){throw new ProtocolException('Jetour NTSP state VIN mismatch');}
        return json_decode(Crypto::json($value),true,512,JSON_THROW_ON_ERROR);
    }
    private static function ntspPrintable(string $value,int $max):bool {return strlen($value)<=$max&&preg_match('/^[\x21-\x7e]+$/D',$value)===1;}
    private function clearNtspCredential():void {$this->ntspCredential='';$this->ntspCredentialDeadline=null;$this->ntspCredentialRevision++;}
    private function invalidateNtspAuth():void {$this->key=null;$this->userId='';$this->clearNtspCredential();}
    private function cacheNtspCredential(string $value,int $ttl):void {$this->clearNtspCredential();$this->ntspCredential=$value;if($value!==''&&$ttl>0){$this->ntspCredentialDeadline=hrtime(true)/1e6+$ttl;}}
    private function usableNtspCredential():bool {return $this->ntspCredential!==''&&($this->ntspCredentialDeadline===null||hrtime(true)/1e6<$this->ntspCredentialDeadline);}
    /** Imports only an opaque password-validation token; zero lifetime permits one attempt. */
    public function setNtspControlCredential(string $value,mixed $expiresInMs=0):void {
        if(!is_int($expiresInMs)||$expiresInMs<0||$expiresInMs>604800000||($value!==''&&!self::ntspPrintable($value,4096))){throw new SdkException('Invalid Jetour NTSP credential');}
        $change=fn()=>$this->cacheNtspCredential($value,$expiresInMs);
        if($this->ntspBeforeSubmit){$change();}else{$this->operation($change);}
    }
    private function boundNtsp(string $vin):void {if(self::platform($this->boundVehicle($vin))!==0){throw new SdkException('Jetour NTSP vehicle required');}}
    private static function ntspControlPath(string $path):bool {foreach(ControlCatalog::definitions() as $definition){if($definition['path']===$path){return true;}}return false;}
    private static function ntspTicketAction(string $action):bool {return $action==='unlock'||isset(ControlCatalog::definitions()[$action]);}
    /** Shared NTSP signing and bounded transport; credentials belong only on controls. */
    private function ntspRequest(string $path,array $body,bool $control=false,?callable $beforeSend=null,?float $timeout=null):mixed {
        $isControl=self::ntspControlPath($path);
        if($control!==$isControl||(!$isControl&&!in_array($path,['/asd/v1/rt/data','/asd/v1/password/getPublicKey','/asd/v1/password/valid','/asd/v1/vehicle/control/result'],true))){throw new SdkException('Unsupported Jetour NTSP route');}
        $profile=$this->config['jetour_ntsp']??null;
        if(!is_array($profile)||($profile['brand']??null)!=='jetour'||!is_string($profile['base_url']??null)||!is_string($profile['app_secret']??null)){throw new SdkException('Invalid Jetour NTSP profile');}
        $url=parse_url($profile['base_url']);
        if($url===false||($url['scheme']??null)!=='https'||empty($url['host'])||isset($url['user'])||isset($url['pass'])||isset($url['query'])||isset($url['fragment'])||!in_array($url['path']??'',['','/'],true)){throw new SdkException('HTTPS Jetour NTSP base required');}
        self::credential($profile['app_secret'],4096);
        $nonce=bin2hex(random_bytes(16));$timestamp=(string)(int)floor(microtime(true)*1000);
        $headers=['Content-Type'=>'application/json; charset=utf-8','userId'=>$this->userId,'Authorization'=>$this->sdkToken,
            'x-App-Id'=>'jetour','x-App-Sys'=>'Android','x-App-Sys-Version'=>'33','x-Mobile-Model'=>'CheryVehicleSDK',
            'nonce'=>$nonce,'timestamp'=>$timestamp,'sign'=>Crypto::sign($body,$profile['app_secret'],$nonce,$timestamp,'jetour')];
        if($control){$headers['x-Rc-Pwd']=$this->ntspCredential;}
        $wire=Crypto::json($body);if($beforeSend!==null){$beforeSend();}
        $response=$this->http->request('POST',rtrim($profile['base_url'],'/').$path,$headers,$wire,$timeout===null?$this->timeout:min($this->timeout,$timeout));
        $status=$response['status']??null;
        if($status!==200){if($status===401){$this->invalidateNtspAuth();}throw new HttpException(is_int($status)?$status:0);}
        $raw=$response['body']??null;
        if(!is_string($raw)||strlen($raw)>1024*1024){throw new ProtocolException('Invalid Jetour NTSP response');}
        try{$envelope=json_decode($raw,false,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Jetour NTSP response is not JSON');}
        if(!$envelope instanceof \stdClass){throw new ProtocolException('Jetour NTSP response object required');}
        $code=$envelope->code??null;
        if((!is_string($code)&&!is_int($code))||(string)$code===''){throw new ProtocolException('Invalid Jetour NTSP response business code');}
        if($code!=='000000'&&!($control&&$code==='A00079')){
            $message='';foreach(['message','msg','description'] as $field){$candidate=$envelope->$field??null;if(is_string($candidate)&&$candidate!==''){$message=$candidate;break;}}
            throw new BusinessException(is_string($code)||is_int($code)?(string)$code:'missing',$path,$message);
        }
        return $envelope->body??null;
    }
    private static function ntspObject(mixed $value,bool $allowEmpty=false):?\stdClass {
        if($allowEmpty&&($value===null||$value==='')){return null;}
        if(is_string($value)){
            if(strlen($value)>1024*1024){throw new ProtocolException('Jetour NTSP body too large');}
            try{$value=json_decode($value,false,512,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new ProtocolException('Invalid Jetour NTSP body JSON');}
        }
        if(!$value instanceof \stdClass||strlen(Crypto::json($value))>1024*1024){throw new ProtocolException('Jetour NTSP body object required');}
        return $value;
    }
    private static function ntspTtl(mixed $value):int {
        if(is_float($value)){return is_finite($value)&&$value>0&&$value<=604800000&&floor($value)===$value?(int)$value:0;}
        if(!(is_int($value)||(is_string($value)&&preg_match('/^[0-9]+$/D',$value)))){return 0;}
        if($value<=0||$value>604800000){return 0;}return (int)$value;
    }
    /** Normal PIN verification; returns cache metadata without the token. */
    public function verifyNtspControlPassword(string $vin,string $password):array {
        if(!self::ntspPrintable($password,64)){throw new SdkException('Invalid Jetour NTSP control password');}
        return $this->operation(function()use($vin,$password):array{
            $this->clearNtspCredential();
            $this->boundNtsp($vin);
            $body=self::ntspObject($this->ntspRequest('/asd/v1/password/getPublicKey',['channelCode'=>'jetour']));
            $encoded=$body->publicKey??null;
            if(!is_string($encoded)||strlen($encoded)>8192){throw new ProtocolException('Invalid Jetour NTSP public key');}
            $der=base64_decode($encoded,true);
            if($der===false||base64_encode($der)!==$encoded){throw new ProtocolException('Invalid Jetour NTSP public key');}
            $key=@openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n".chunk_split($encoded,64,"\n")."-----END PUBLIC KEY-----\n");
            $details=$key===false?false:openssl_pkey_get_details($key);
            if($details===false||$details['type']!==OPENSSL_KEYTYPE_RSA||$details['bits']<2048||$details['bits']>4096||preg_replace('/-----[^-]+-----|\s/','',$details['key'])!==$encoded){throw new ProtocolException('Invalid Jetour NTSP public key');}
            if(!openssl_public_encrypt($password,$cipher,$key,OPENSSL_PKCS1_PADDING)){throw new ProtocolException('Jetour NTSP password encryption failed');}
            $body=self::ntspObject($this->ntspRequest('/asd/v1/password/valid',['tid'=>$this->userId,'channelCode'=>'jetour','password'=>base64_encode($cipher),'type'=>0]));
            $token=$body->jtwToken??null;if(!is_string($token)||!self::ntspPrintable($token,4096)){throw new ProtocolException('Invalid Jetour NTSP validation credential');}
            $ttl=self::ntspTtl($body->expiresIn??null);$this->cacheNtspCredential($token,$ttl);
            return ['cache_expires_in_ms'=>$ttl,'reusable'=>$ttl>0];
        });
    }
    private static function ntspCommand(string $action):array {
        return match($action){'find_car'=>['/asc/v1/vc/findCar',['controlType'=>1]],'lock'=>['/asc/v1/vc/lockControl',['lockType'=>'0']],'unlock'=>['/asc/v1/vc/lockControl',['lockType'=>'1']],default=>throw new SdkException('Unsupported Jetour NTSP control action')};
    }
    /** Submits a verified fixed action once, without protocol or credential retries. */
    public function submitNtspControl(string $vin,string $action,?callable $beforeSubmit=null):CommandTicket {
        [$path,$fields]=self::ntspCommand($action);
        return $this->submitNtspPrepared($vin,$action,$path,$fields,$beforeSubmit);
    }
    /** Submits one catalog action; hardware/account support remains a server decision. */
    public function submitNtspCommand(string $vin,string $action,array $params,?callable $beforeSubmit=null):CommandTicket {
        self::vin($vin);$fields=ControlCatalog::prepare($action,$params);ControlCatalog::validateSemantics($action,$fields);
        return $this->submitNtspPrepared($vin,$action,ControlCatalog::definitions()[$action]['path'],$fields,$beforeSubmit);
    }
    private function submitNtspPrepared(string $vin,string $action,string $path,array $fields,?callable $beforeSubmit):CommandTicket {
        return $this->operation(function()use($vin,$action,$path,$fields,$beforeSubmit):CommandTicket{
            $this->boundNtsp($vin);if(!$this->usableNtspCredential()){throw new SdkException('Jetour NTSP control credential required');}
            $this->ntspLastSequence=max((int)floor(microtime(true)*1000),$this->ntspLastSequence+1);
            $pending=new CommandTicket($vin,$vin.'-'.$this->ntspLastSequence,'jetour-ntsp:'.$action,false,0);$revision=$this->ntspCredentialRevision;
            if($beforeSubmit!==null){$this->ntspBeforeSubmit=true;try{$beforeSubmit($pending);}finally{$this->ntspBeforeSubmit=false;}}
            if($revision!==$this->ntspCredentialRevision||!$this->usableNtspCredential()){throw new SdkException('Jetour NTSP credential changed before submission');}
            $sent=false;$mark=function()use($revision,&$sent):void{
                if($revision!==$this->ntspCredentialRevision||!$this->usableNtspCredential()){throw new SdkException('Jetour NTSP credential expired before submission');}
                if($this->ntspCredentialDeadline===null){$this->clearNtspCredential();}$sent=true;
            };
            try{$this->ntspRequest($path,['vin'=>$vin,'seq'=>$pending->seq,'clientType'=>1]+$fields,true,$mark);}
            catch(BusinessException $error){throw $error;}catch(\Throwable $error){if($error instanceof HttpException&&$error->httpStatus===401){throw $error;}if($sent){throw new CommandUncertainException($pending);}throw $error;}
            return new CommandTicket($vin,$pending->seq,$pending->action,true,0);
        });
    }
    private function ntspReceipt(CommandTicket $ticket,?float $timeout=null):CommandResult {
        $action=substr($ticket->action,strlen('jetour-ntsp:'));
        if($ticket->platform!==0||$ticket->action!=='jetour-ntsp:'.$action||!self::ntspTicketAction($action)||strlen($ticket->seq)>64||!preg_match('/^'.preg_quote($ticket->vin,'/').'-[0-9]+$/D',$ticket->seq)){throw new SdkException('Invalid Jetour NTSP ticket');}
        $this->boundNtsp($ticket->vin);
        $body=self::ntspObject($this->ntspRequest('/asd/v1/vehicle/control/result',['vin'=>$ticket->vin,'seq'=>$ticket->seq],false,null,$timeout),true);
        $pending=new CommandResult('pending');$content=$body->content??null;
        if(!$content instanceof \stdClass){return $pending;}
        if(property_exists($content,'vin')&&$content->vin!==$ticket->vin){throw new ProtocolException('Jetour NTSP receipt VIN mismatch');}
        $data=$content->data??null;
        if($data instanceof \stdClass&&property_exists($data,'seq')&&$data->seq!==$ticket->seq){throw new ProtocolException('Jetour NTSP receipt sequence mismatch');}
        if(($content->serviceType??null)==='5A02'||!$data instanceof \stdClass||!property_exists($data,'seq')){return $pending;}
        $code=is_string($data->result??null)||is_int($data->result??null)?(string)$data->result:'';
        $time=is_string($data->resultTime??null)||is_int($data->resultTime??null)?(string)$data->resultTime:'';
        $status=match($code){'1','3','4','6'=>'failed','5'=>'intermediate','2'=>in_array($data->hasAsy??null,[1,'1'],true)?'intermediate':'success',default=>'pending'};
        return new CommandResult($status,$code,$time,is_array($data->reason??null)?$data->reason:[]);
    }
    private const STATE_SIGNALS=['vehStatus','mileage','drivMileage','fuelLevel','soc','batteryCapacity',
        'electricEnduranceMileage','electricitySurplus','lfbfDoor','rhbfDoor','lrbfDoor','rrbfDoor','doorLock',
        'lockParameter','fortification','airCondSwitch','batteryVoltage'];
    private static function stateHasData(array $raw):bool {
        foreach(self::STATE_SIGNALS as $key){
            $value=$raw[$key]??null;
            if((is_string($value)&&$value!==''&&$value!=='0xFFFF')||is_bool($value)||is_int($value)||(is_float($value)&&is_finite($value))){return true;}
        }
        return false;
    }
    /** $ev: null=auto (fuel first, EV fallback, cached per VIN), true=EV, false=fuel. */
    public function state(string $vin,?bool $ev=null):array {return $this->operation(function()use($vin,$ev):array{
        $row=$this->boundVehicle($vin);if(self::platform($row)===0){return $this->ntspState($vin);}
        $paths=$ev===true?[self::STATE_EV]:($ev===false?[self::STATE]:
            (isset($this->statePaths[$vin])?[$this->statePaths[$vin],$this->statePaths[$vin]===self::STATE?self::STATE_EV:self::STATE]:[self::STATE,self::STATE_EV]));
        $empty=null;$raw=[];
        foreach($paths as $i=>$path){
            $raw=$this->request($path,['userId'=>$this->userId,'vin'=>$vin],$this->key);
            if(array_key_exists('vin',$raw)&&$raw['vin']!==$vin){throw new ProtocolException('Jetour state VIN mismatch');}
            if($ev===null&&!self::stateHasData($raw)){unset($this->statePaths[$vin]);$empty=$raw;continue;}
            if($ev===null){$this->statePaths[$vin]=$path;}
            break;
        }
        if($raw===[]){$raw=$empty??[];}
        return self::normalizeState($raw);
    });}
    public function permissions(string $vin):array {return $this->operation(function()use($vin):array{
        $this->bound($vin);$raw=$this->request(self::PERMISSIONS,['userId'=>$this->userId,'vin'=>$vin],$this->key);
        if(array_key_exists('vin',$raw)&&$raw['vin']!==$vin){throw new ProtocolException('Jetour permission VIN mismatch');}return $raw;
    });}
    public static function fromSession(array $session,?Transport $transport=null,float $timeout=20,?array $config=null):self {
        if(($session['version']??null)!==1||($session['provider']??null)!=='jetour'||!is_string($session['sdk_token']??null)||!is_string($session['device_id']??null)){throw new SdkException('Invalid Jetour session');}
        $pwd=$session['pwd_token']??$session['pcode_token']??null;
        return new self($session['sdk_token'],$session['device_id'],$transport,$timeout,$config,is_string($pwd)?$pwd:null);
    }
    public function scenes(string $vin):array {return $this->operation(fn():array=>$this->readVehicle(self::SCENES,$vin));}
    private function readVehicle(string $path,string $vin,array $extra=[],?float $timeout=null):array {
        $this->bound($vin);$result=$this->request($path,['userId'=>$this->userId,'vin'=>$vin]+$extra,$this->key,null,$timeout);
        if(array_key_exists('vin',$result)&&$result['vin']!==$vin){throw new ProtocolException('Jetour response VIN mismatch');}return $result;
    }
    public function submitControl(string $vin,string $action,array $params,string $modelCode,string $pcode='',?callable $beforeSubmit=null):CommandTicket {
        return $this->submitCommand($vin,STSP::command($action,$params),$modelCode,$pcode,$action,$beforeSubmit);
    }
    public function submitFeature(string $vin,string $feature,array $params,string $modelCode,string $pcode='',?callable $beforeSubmit=null):CommandTicket {
        return $this->submitCommand($vin,STSPFeatures::command($feature,$params),$modelCode,$pcode,$feature,$beforeSubmit);
    }
    public function submitCommand(string $vin,array $command,string $modelCode,string $pcode='',string $action='command',?callable $beforeSubmit=null):CommandTicket {
        self::vin($vin);self::credential($modelCode,128);self::credential($action,128);
        if(strlen($pcode)>256){throw new SdkException('Invalid control credential');}$command=STSP::validateCommand($command);
        return $this->operation(function()use($vin,$command,$modelCode,$pcode,$action,$beforeSubmit):CommandTicket{
            $this->bound($vin);$pending=new CommandTicket($vin,'','jetour:'.$action,false,2);$sent=false;
            $mark=function()use($beforeSubmit,$pending,&$sent):void{if($beforeSubmit!==null){$beforeSubmit($pending);}$sent=true;};
            try{$ack=$this->request(self::CONTROL,['userId'=>$this->userId,'vin'=>$vin,'modelCode'=>$modelCode,'pcode'=>$pcode,'command'=>$command],$this->key,$mark);
                $seq=$ack['sendId']??null;if(!is_string($seq)||$seq==='0'){throw new ProtocolException('Missing Jetour sendId');}self::credential($seq,256);
            }catch(BusinessException $error){throw $error;}catch(\Throwable $error){if($sent){throw new CommandUncertainException($pending);}throw $error;}
            return new CommandTicket($vin,$seq,$pending->action,true,2);
        });
    }
    private function receipt(CommandTicket $ticket,?float $timeout=null):CommandResult {
        if($ticket->platform===0||str_starts_with($ticket->action,'jetour-ntsp:')){return $this->ntspReceipt($ticket,$timeout);}
        if($ticket->platform!==2||!str_starts_with($ticket->action,'jetour:')||$ticket->seq==='0'){throw new SdkException('Expected Jetour ticket');}self::credential($ticket->seq,256);
        $value=$this->readVehicle(self::RESULT,$ticket->vin,['sendId'=>$ticket->seq],$timeout);
        if(!is_string($value['status']??null)||$value['status']===''||($value['sendId']??null)!==$ticket->seq){throw new ProtocolException('Jetour receipt mismatch');}return STSP::result($value,$ticket);
    }
    public function commandResult(CommandTicket $ticket):CommandResult {return $this->operation(fn():CommandResult=>$this->receipt($ticket));}
    public function waitForCommand(CommandTicket $ticket,float $timeout=50,float $interval=3):CommandResult {
        if(!is_finite($timeout)||!is_finite($interval)||$timeout<=0||$timeout>600||$interval<=0||$interval>60){throw new SdkException('Invalid receipt deadline');}
        return $this->operation(function()use($ticket,$timeout,$interval):CommandResult{
            $deadline=hrtime(true)/1e9+$timeout;
            while(true){$remaining=$deadline-hrtime(true)/1e9;if($remaining<=0){throw new CommandTimeoutException($ticket);}
                $result=$this->receipt($ticket,$remaining);$remaining=$deadline-hrtime(true)/1e9;
                if($remaining<=0){throw new CommandTimeoutException($ticket);}if(in_array($result->status,['success','failed'],true)){return $result;}
                usleep((int)(min($interval,$remaining)*1e6));
            }
        });
    }
    /** Pure aliases: lockParameter must be bool; unlockStatus remains unknown. */
    public static function normalizeState(array $raw):array {
        $out=$raw;if(array_key_exists('doorLock',$raw)){$out['stspRawDoorLock']=$raw['doorLock'];}$out['doorLock']='0xFFFF';
        if(($raw['lockParameter']??null)===true){$out['doorLock']='0';}elseif(($raw['lockParameter']??null)===false){$out['doorLock']='1';}
        elseif(in_array($raw['fortification']??null,[0,0.0,'0',1,1.0,'1'],true)){$out['stspRawFortification']=$raw['fortification'];$out['doorLock']=in_array($raw['fortification'],[0,0.0,'0'],true)?'0':'1';}
        foreach(['lfbfDoor'=>'frontLeftDoor','rhbfDoor'=>'frontRightDoor','lrbfDoor'=>'backLeftDoor','rrbfDoor'=>'backRightDoor'] as $source=>$target){
            $out[$target]='0xFFFF';if(array_key_exists($source,$raw)){$value=$raw[$source];$out[$target]=in_array($value,[0,1,0.0,1.0,'0','1'],true)?$value:'0xFFFF';}
        }
        if(array_key_exists('trunkDoor',$raw)){$value=$raw['trunkDoor'];$out['stspRawTrunkDoor']=$value;$out['trunkDoor']=in_array($value,[1,1.0,'1'],true)?'1':(in_array($value,[0,0.0,'0',2,2.0,'2'],true)?'0':'0xFFFF');}
        foreach(['soc'=>'electricitySurplus','electricEnduranceMileage'=>'electricitymileage','latitude'=>'lat','longitude'=>'lon'] as $source=>$target){if(array_key_exists($source,$raw)){$out[$target]=$raw[$source];}if($source==='latitude'||$source==='longitude'){unset($out[$source]);}}return $out;
    }
}
