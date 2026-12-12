#!/usr/bin/env python3
"""Check tracked release sources without printing matched secrets or making network calls."""
from pathlib import Path
import hashlib,json,re,subprocess,sys
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[1]

def cloud_boundary_violation(name, text=None):
 """Keep key implementations and device material outside this cloud release.

 Cloud capability/configuration fields may describe Bluetooth support. They
 are not evidence of a key implementation and are intentionally permitted.
 This check complements the credential scan; it does not authorize any file.
 """
 path=Path(name)
 parts=tuple(part.lower() for part in path.parts)
 if path.is_absolute() or '..' in parts:return 'invalid_release_path'
 excluded={'apple-ble','blekeylab','cheryblekeysdk','probe','cherycontrol','cherywatch'}
 if any(part in excluded or part.endswith(('.framework','.xcframework')) for part in parts):
  return 'excluded_bluetooth_key_component'
 filename=path.name.lower()
 if re.match(r'^(?:selfkey|selfpairing|paircode|ingeek|blekey)',filename):
  return 'excluded_bluetooth_key_component'
 if filename in {'bluetooth-key.md','ble-vendor-pairing.md','ble-status.md'}:
  return 'excluded_bluetooth_key_documentation'
 if re.search(r'(?:^|[._-])(?:authorized[._-]?key|key[._-]?material|downloaded[._-]?key|ble[._-]?profile|dk[._-]?profile|device[._-]?identity)(?:[._-]|$)',filename):
  return 'excluded_device_key_material'
 if path.suffix.lower() in {'.har','.pem','.key','.cer','.crt','.der','.pfx','.jks','.keystore','.keychain'}:
  return 'excluded_device_key_material'
 if text is None:return None
 # Only implementation/build files are checked for API/dependency entrypoints;
 # prose and cloud capability fields may still state that Bluetooth is present.
 implementation_ext={'.swift','.kt','.kts','.java','.go','.php','.py','.ets','.ts','.js','.cjs','.c','.h','.m','.mm','.yml','.yaml','.pbxproj'}
 if path.suffix.lower() in implementation_ext:
  entrypoints={
   'excluded_bluetooth_framework_import':r'(?m)^\s*(?:@(?:preconcurrency|testable)\s+)?(?:import|@import)\s+(?:CoreBluetooth|CheryBLEKeySDK|IngeekDigitalKit)\b',
   'excluded_bluetooth_key_api':r'\b(?:CB(?:CentralManager|Peripheral|Characteristic|Service)|Ingeek(?:DigitalKeyKit|ClassicHandshake|ProvisioningClient|DownloadedKeyMaterial)|IW_Generate(?:KeyPair))\b',
   'excluded_bluetooth_key_dependency':r'''(?:name|path|productName)\s*[:=]\s*["'](?:CheryBLEKeySDK|apple-ble(?:/[^"']*)?|BLEKeyLab)["']''',
   'excluded_bluetooth_key_build':r'--package-path\s+apple-ble\b',
   'excluded_bluetooth_gatt_implementation':r'(?i)\b(?:0000)?(?:FFF[012]|FFE[01])(?:-0000-1000-8000-00805F9B34FB)?\b',
  }
  for label,pattern in entrypoints.items():
   if re.search(pattern,text):return label
 if re.search(r'''(?i)["'](?:rawBLEIdentifier|raw_ble_identifier|bleId|ble_id|pairingCode|keyMaterial|key_material|privateKey|private_key|authorizedKey)["']\s*:\s*["'][^"']{6,}["']''',text):
  return 'literal_device_key_material'
 return None

tracked=subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).decode().split('\0')
paths=[p for p in tracked if p]
if not paths:raise SystemExit('No tracked files; add intended sources before checking')
patterns={
 'literal_bearer':r'Bearer\s+[A-Za-z0-9_.-]{35,}',
 'literal_jwt':r'eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}',
 'private_key':r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
 'personal_phone':r'(?<!\d)1[3-9]\d{9}(?!\d)',
 'personal_plate':r'(?<![\w])[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-Z][A-HJ-NP-Z0-9]{5,6}(?![A-Z0-9])',
 'literal_session_secret':r'''(?i)(?:accessToken|refreshToken|sdk_token|authorization|password)["']?\s*[:=]\s*["'][A-Za-z0-9._-]{25,}["']''',
 'local_home_path':r'/' + r'Users/[^/\s]+/',
}
forbidden_ext={'.apk','.ipa','.dex','.aar','.jar','.class','.a','.o','.p12','.p8','.mobileprovision','.keychain-db','.bin','.session','.pyc','.so','.dylib','.zip'}
reviewed_images={'assets/sponsor/wechat.jpg': '7eb05bd42ccfb2fc6c24b496e72fa3ba0b1254241d5da8083a810509d7a19380', 'assets/sponsor/alipay.jpg': 'ded6b7b62606b05ed6652ec594378d827310c9c639b0c40f353a3245cc94b371'}
hits=[]
for name in paths:
 p=ROOT/name
 if p.is_symlink():hits.append((name,'symlink'));continue
 boundary=cloud_boundary_violation(name)
 if boundary:hits.append((name,boundary));continue
 if name in reviewed_images:
  if hashlib.sha256(p.read_bytes()).hexdigest()!=reviewed_images[name]:hits.append((name,'unreviewed_public_image'))
  continue
 if p.suffix.lower() in forbidden_ext or '.private.' in p.name or '__pycache__' in p.parts or any(x in p.parts for x in ['secrets','backups','node_modules']):
  hits.append((name,'excluded_release_artifact'));continue
 try:text=p.read_text()
 except UnicodeDecodeError:hits.append((name,'unexpected_binary'));continue
 boundary=cloud_boundary_violation(name,text)
 if boundary:hits.append((name,boundary))
 for label,pattern in patterns.items():
  for m in re.finditer(pattern,text):hits.append((name+':'+str(text.count('\n',0,m.start())+1),label))
 # Detect plausible VIN literals while allowing only explicitly synthetic fixtures.
 for m in re.finditer(r'(?<![A-Za-z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Za-z0-9])',text):
  value=m.group()
  if value!='LAAAAAAAAAAAAAAAA' and not value.startswith('LVVTEST'):
   hits.append((name+':'+str(text.count('\n',0,m.start())+1),'possible_vehicle_identifier'))
configs=[ROOT/'python/src/chery_vehicle_sdk/protocol_defaults.json',ROOT/'go/protocol_defaults.json',ROOT/'php/src/protocol_defaults.json',ROOT/'apple/Sources/CheryVehicleSDK/protocol_defaults.json',ROOT/'android/src/main/assets/protocol_defaults.json',ROOT/'harmony/chery/src/main/resources/rawfile/chery_protocol_defaults.json']
if len({hashlib.sha256(p.read_bytes()).digest() for p in configs})!=1:hits.append(('protocol_defaults.json','language_copies_differ'))
stsp_configs=[ROOT/'protocol/stsp_defaults.json',ROOT/'python/src/chery_vehicle_sdk/stsp_defaults.json',ROOT/'go/stsp_defaults.json',ROOT/'php/src/stsp_defaults.json',ROOT/'apple/Sources/CheryVehicleSDK/stsp_defaults.json',ROOT/'android/src/main/assets/stsp_defaults.json',ROOT/'harmony/chery/src/main/resources/rawfile/chery_stsp_defaults.json']
if len({hashlib.sha256(p.read_bytes()).digest() for p in stsp_configs})!=1:hits.append(('stsp_defaults.json','language_copies_differ'))
for p in stsp_configs:
 d=json.loads(p.read_text())
 if set(d)!={'base_url','app_id','app_secret','public_key_base64','brand','jetour_ntsp'} or not d['base_url'].startswith('https://'):hits.append((str(p.relative_to(ROOT)),'invalid_stsp_protocol_config'))
 n=d.get('jetour_ntsp')
 if not isinstance(n,dict) or set(n)!={'base_url','brand','app_secret'}:
  hits.append((str(p.relative_to(ROOT)),'invalid_jetour_ntsp_config'));continue
 u=urlsplit(n.get('base_url',''))
 if u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment or u.path not in ('','/') or n.get('brand')!='jetour' or not isinstance(n.get('app_secret'),str) or not n['app_secret']:
  hits.append((str(p.relative_to(ROOT)),'invalid_jetour_ntsp_config'))
jetour_ntsp_vectors=[ROOT/p for p in ['protocol/jetour_ntsp_vectors.json','python/tests/jetour_ntsp_vectors.json','go/testdata/jetour_ntsp_vectors.json','php/tests/jetour_ntsp_vectors.json','apple/Tests/CheryVehicleSDKTests/jetour_ntsp_vectors.json','android/src/test/resources/jetour_ntsp_vectors.json','harmony/tests/jetour_ntsp_vectors.json']]
if len({hashlib.sha256(p.read_bytes()).digest() for p in jetour_ntsp_vectors})!=1:hits.append(('jetour_ntsp_vectors.json','language_copies_differ'))
for p in configs:
 d=json.loads(p.read_text())
 if set(d)!={'app_version','app_version_code','auth_base','bff_base','ntsp_base','brand','app_body_key_base64','ntsp_app_secret'}:hits.append((str(p.relative_to(ROOT)),'unexpected_protocol_config_field'))
if hits:
 for name,label in hits:print(name+': '+label)
 raise SystemExit(1)
print(f'PASS: {len(paths)} tracked files; cloud-only boundary and credential checks passed; protocol defaults consistent')
print('Fixed client protocol constants are intentionally included, as documented in README/SECURITY.')
