<?php
declare(strict_types=1);
require_once __DIR__.'/jetour_ntsp_controls.php';
use CheryVehicleSDK\{SdkException,BusinessException,HttpException,CommandUncertainException};
$catalogBaseline=$jetourChecks;
$catalogVectors=json_decode(file_get_contents(__DIR__.'/jetour_ntsp_vectors.json'),true,512,JSON_THROW_ON_ERROR);
function jetourCatalogTree(mixed $value):mixed {
 if(is_object($value)){$value=(array)$value;}
 if(is_array($value)){foreach($value as $key=>$item){$value[$key]=jetourCatalogTree($item);}if(!array_is_list($value)){ksort($value);}}
 return $value;
}
jetourCheck(count($catalogVectors['catalog_controls'])===53&&count($catalogVectors['catalog_extra_cases'])===8,'shared catalog vector coverage');
[$c,$h]=ntspControlFixture();$c->setNtspControlCredential('synthetic-ntsp-credential',600000);$actions=[];$paths=[];$lastSeq='';
foreach([...$catalogVectors['catalog_controls'],...$catalogVectors['catalog_extra_cases']] as $row){
 $before=count($h->calls);$original=$row['params'];$pending=null;
 $ticket=$c->submitNtspCommand(NTSP_TEST_VIN,$row['action'],$row['params'],function($ticket)use(&$pending,$h,$before):void{$pending=$ticket;jetourCheck(!$ticket->accepted&&$ticket->seq!==''&&count($h->calls)===$before,'catalog pending journal before send');});
 jetourCheck($ticket->accepted&&$ticket->seq===$pending->seq&&$ticket->seq!==$lastSeq&&$ticket->action==='jetour-ntsp:'.$row['action']&&$ticket->platform===0,'catalog accepted ticket');$lastSeq=$ticket->seq;
 jetourCheck(count($h->calls)===$before+1,'catalog emits one control request');[$path,$body]=$h->calls[$before];
 $expected=['vin'=>NTSP_TEST_VIN,'seq'=>$ticket->seq,'clientType'=>1]+$row['fields'];jetourCheck($path===$row['path']&&jetourCatalogTree($body)===jetourCatalogTree($expected),'catalog exact path/body/types '.$row['action']);jetourCheck($row['params']===$original,'catalog caller parameters unchanged');
 $h->receipt=ntspReceiptBody($ticket);jetourCheck($c->commandResult($ticket)->succeeded()&&count($h->calls)===$before+2&&$h->calls[$before+1][0]==='/asd/v1/vehicle/control/result','catalog receipt without original parameters');
 $actions[$row['action']]=true;$paths[$row['path']]=true;
}
jetourCheck(count($actions)===53&&count($paths)===47,'catalog covers 53 actions and 47 paths');

[$c,$h]=ntspControlFixture();$c->setNtspControlCredential('synthetic-ntsp-credential',600000);
$invalid=[['unknown',[]],['/asc/v1/vc/engineControl',[]],['unlock',[]],
 ['engine',['controlType'=>'0','vin'=>NTSP_TEST_VIN]],['engine',['controlType'=>'0','seq'=>'other']],['engine',['controlType'=>'0','clientType'=>1]],
 ['engine',['controlType'=>'1']],['engine',['controlType'=>1,'times'=>5]],['engine',['controlType'=>'1','times'=>0]],['engine',['controlType'=>'1','times'=>'5']],
 ['voltage',['controlType'=>0]],['voltage',[]],['air',['airControlType'=>'1','times'=>'0']],['air',['airControlType'=>'1','times'=>15]],
 ['window',['controlType'=>'3']],['window',['controlType'=>'0','lfType'=>'1']],['seat',[]],['seat',['mSeatHeating'=>'4']],['seat',['mSeatHeating'=>'1','times'=>0]],
 ['front_windshield',['frontWindshieldHeat'=>'1']],['sunroof',[]],['warm_power',['value'=>'2','code'=>'other']],['ota_upgrade_plan',['otaTaskId'=>'synthetic','planList'=>['date']]]];
foreach($invalid as [$action,$params]){$before=$h->base->calls;jetourReject(fn()=>$c->submitNtspCommand(NTSP_TEST_VIN,$action,$params),'invalid catalog input');jetourCheck($h->calls===[]&&$h->base->calls===$before,'invalid catalog input never starts HTTP');}
jetourReject(fn()=>$c->submitNtspCommand(strtolower(NTSP_TEST_VIN),'engine',['controlType'=>'0']),'invalid catalog VIN');jetourCheck($h->base->calls===0,'invalid VIN never sends HTTP');

foreach(['business','lost','malformed','missing-code','401'] as $mode){
 [$c,$h]=ntspControlFixture();$h->mode=$mode;$c->setNtspControlCredential('synthetic-ntsp-credential');$pending=null;
 try{$c->submitNtspCommand(NTSP_TEST_VIN,'engine',['controlType'=>'0'],function($ticket)use(&$pending):void{$pending=$ticket;});throw new RuntimeException('Catalog failure accepted');}
 catch(BusinessException $error){jetourCheck($mode==='business'&&$error->businessCode==='A08980'&&$error->serverMessage==='synthetic refusal','catalog business error retained');}
 catch(HttpException $error){jetourCheck($mode==='401'&&$error->httpStatus===401,'catalog authentication failure retained');}
 catch(CommandUncertainException $error){jetourCheck($mode!=='business'&&$mode!=='401'&&$error->ticket===$pending&&!$pending->accepted,'catalog uncertain original ticket');}
 jetourCheck(count($h->calls)===1&&$h->calls[0][0]==='/asc/v1/vc/engineControl','engine failure never retries or falls back to voltage');
 jetourReject(fn()=>$c->submitNtspCommand(NTSP_TEST_VIN,'voltage',['controlType'=>'0']),'catalog single-use credential consumed');jetourCheck(count($h->calls)===1,'catalog failure no second send');
}
foreach(['abort','credential','session','expiry'] as $mode){
 [$c,$h]=ntspControlFixture();$c->setNtspControlCredential('synthetic-ntsp-credential',$mode==='expiry'?10:60000);
 $callback=function()use($c,$h,$mode):void{if($mode==='abort'){throw new SdkException('journal aborted');}if($mode==='credential'){$c->setNtspControlCredential('synthetic-ntsp-credential',60000);}if($mode==='session'){$c->updateCredentials('changed-token',$h->base->device);}if($mode==='expiry'){usleep(20000);}};
 jetourReject(fn()=>$c->submitNtspCommand(NTSP_TEST_VIN,'voltage',['controlType'=>'0'],$callback),'catalog callback boundary');jetourCheck($h->calls===[],'catalog callback mutation/abort never sends control');
}
[$c,$h]=ntspControlFixture();$c->setControlCredential('stsp-only');jetourReject(fn()=>$c->submitNtspCommand(NTSP_TEST_VIN,'voltage',['controlType'=>'0']),'catalog does not substitute STSP credential');jetourCheck($h->calls===[],'STSP credential sends no NTSP command');
$c->setNtspControlCredential('synthetic-ntsp-credential',60000);foreach(['2',false,1] as $platform){$h->base->platform=$platform;jetourReject(fn()=>$c->submitNtspCommand(NTSP_TEST_VIN,'voltage',['controlType'=>'0']),'catalog platform binding');}
$h->base->platform='0';jetourReject(fn()=>$c->submitNtspCommand('LVVTEST0000000003','voltage',['controlType'=>'0']),'catalog foreign VIN');jetourCheck($h->calls===[],'unsupported/foreign VIN sends no catalog command');
echo 'PASS: '.($jetourChecks-$catalogBaseline)." Jetour NTSP catalog checks\n";
