<?php
declare(strict_types=1);
namespace CheryVehicleSDK;
final class ControlCatalog {
 public static function definitions(): array {return json_decode(file_get_contents(__DIR__.'/control_catalog.json'),true,512,JSON_THROW_ON_ERROR)['controls'];}
 public static function prepare(string $action,array $params): array {
  $spec=self::definitions()[$action]??null;if($spec===null){throw new SdkException('Unknown control');}
  foreach($params as $k=>$v){if(!array_key_exists($k,$spec['fields'])){throw new SdkException('Unknown or reserved control field');}}
  foreach($spec['constants'] as $k=>$v){if(array_key_exists($k,$params)&&$params[$k]!==$v){throw new SdkException('Fixed protocol field cannot be overridden');}$params[$k]=$v;}
  foreach($spec['branches']??[] as $trigger=>$allowed){if(isset($params[$trigger])){foreach($params as $k=>$v){if($v!==null&&!in_array($k,$allowed,true)){throw new SdkException('Incompatible control parameter branches');}}}}
  return self::object($params,$spec['fields']);
 }
 /** Reuses the existing NTSP semantic constraints after schema preparation. */
 public static function validateSemantics(string $action,array $params):void {
        if($action==='seat'){$intents=0;foreach($params as $field=>$value){if($field==='times'){continue;}STSP::seatGrade($value,str_starts_with($field,'thr')?4:3);$intents++;}if($intents===0){throw new SdkException('Seat requires at least one seat intent');}}
        if (in_array($action,['engine','window','tailgate'],true)&&!($action==='window'&&!array_key_exists('controlType',$params))) {
            $allowed=$action==='window'?['0','1','2']:['0','1'];
            if (!in_array($params['controlType']??null,$allowed,true)) { throw new SdkException('controlType must use the protocol string enum'); }
        }
        $needsTime=($action==='engine'&&($params['controlType']??null)==='1')||($action==='air'&&($params['airControlType']??null)==='1')||($action==='front_windshield'&&($params['frontWindshieldHeat']??null)==='1');
        if ($needsTime) {
            $t=$params['times']??null;
            $valid=$action==='air'?(is_string($t)&&ctype_digit($t)&&(int)$t>0):(is_int($t)&&$t>0);
            if (!$valid) { throw new SdkException($action==='air'?'air times must be a positive integer string':'times must be a positive integer'); }
        }
        if ($action==='seat'&&isset($params['times'])&&(!is_int($params['times'])||$params['times']<=0)) { throw new SdkException('seat times must be a positive integer'); }
        if ($action==='sunroof'&&(!is_string($params['skylightType']??null)||!is_string($params['controlType']??null))) { throw new SdkException('sunroof requires skylightType and controlType strings'); }
     }
 private static function object(array $input,array $fields): array {
  foreach($input as $k=>$v){if(!array_key_exists($k,$fields)){throw new SdkException('Unknown or reserved control field');}}
  $out=[];
  foreach($fields as $k=>$f){$v=$input[$k]??$f['default']??null;
   if($v===null){if($f['required']){throw new SdkException('Missing control field: '.$k);}continue;}
   $out[$k]=self::value($v,$f);
  }
  return $out;
 }
 private static function value(mixed $v,array $f): mixed {
  if(isset($f['enum'])&&!in_array((string)$v,$f['enum'],true)){throw new SdkException('Invalid control enum');}
  switch($f['type']){
   case 'string':if(is_string($v)){return $v;}break;
   case 'integer':if(is_int($v)){return $v;}break;
   case 'object':if(is_array($v)){return (object)self::object($v,$f['fields']??[]);}if(is_object($v)){return (object)self::object((array)$v,$f['fields']??[]);}break;
   case 'array':if(is_array($v)&&array_is_list($v)){return isset($f['items'])?array_map(fn($i)=>self::value($i,$f['items']),$v):$v;}break;
  }
  throw new SdkException('Invalid control field type');
 }
}
