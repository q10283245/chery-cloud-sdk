"""Generate synthetic cross-platform Jetour NTSP state-read fixtures. No network."""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
fixture = {
    'schema_version': 1,
    'vin': 'LAAAAAAAAAAAAAAAA',
    'sdk_token': 'synthetic-sdk',
    'user_id': '1234567890123456',
    'profile': {'base_url': 'https://ntsp.example.invalid', 'brand': 'jetour', 'app_secret': 'synthetic-jetour-ntsp-secret'},
    'state': {'vin': 'LAAAAAAAAAAAAAAAA', 'doorLock': '0', 'frontLeftDoor': '1', 'engineState': '0', 'oilSurplus': '57', 'odometer': '12345', 'onlineState': '1'},
    'request': {'path': '/asd/v1/rt/data', 'body': {'vin': 'LAAAAAAAAAAAAAAAA'}, 'timestamp': '1797114900560', 'nonce': 'syntheticJetourNtspNonce1234567890'},
}
request = fixture['request']
profile = fixture['profile']
canonical = 'vin=' + fixture['vin'] + '&secretKey=' + profile['app_secret'] + '&nonce=' + request['nonce'] + '&timestamp=' + request['timestamp'] + '&x-App-Id=jetour'
request['sign'] = base64.b64encode(hmac.new(profile['app_secret'].encode(), canonical.encode(), hashlib.sha256).digest()).decode().upper()
paths = ['protocol/jetour_ntsp_vectors.json', 'python/tests/jetour_ntsp_vectors.json', 'go/testdata/jetour_ntsp_vectors.json',
         'php/tests/jetour_ntsp_vectors.json', 'apple/Tests/CheryVehicleSDKTests/jetour_ntsp_vectors.json',
         'android/src/test/resources/jetour_ntsp_vectors.json', 'harmony/tests/jetour_ntsp_vectors.json']
data = json.dumps(fixture, ensure_ascii=False, indent=2) + '\n'
for path in paths:
    target = ROOT / path
    if '--check' in sys.argv:
        if not target.exists() or target.read_text() != data:
            raise SystemExit('Outdated Jetour NTSP fixture: ' + path)
    else:
        target.write_text(data)
print('Checked seven synthetic Jetour NTSP fixtures' if '--check' in sys.argv else 'Generated seven synthetic Jetour NTSP fixtures')
