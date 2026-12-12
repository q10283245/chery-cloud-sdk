"""Generate synthetic cross-platform Jetour NTSP state-read fixtures. No network."""
import base64
import copy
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
fixture['controls'] = []
for action, path, fields in [('find_car', '/asc/v1/vc/findCar', {'controlType': 1}),
                             ('lock', '/asc/v1/vc/lockControl', {'lockType': '0'}),
                             ('unlock', '/asc/v1/vc/lockControl', {'lockType': '1'})]:
    body = {'vin': fixture['vin'], 'seq': fixture['vin'] + '-1797114900560', 'clientType': 1, **fields}
    text = '&'.join(k + '=' + str(body[k]) for k in sorted(body))
    text += '&secretKey=' + profile['app_secret'] + '&nonce=' + request['nonce'] + '&timestamp=' + request['timestamp'] + '&x-App-Id=jetour'
    sign = base64.b64encode(hmac.new(profile['app_secret'].encode(), text.encode(), hashlib.sha256).digest()).decode().upper()
    fixture['controls'].append({'action': action, 'path': path, 'fields': fields, 'body': body, 'sign': sign})
fixture['control_receipts'] = [
    {'result': '2', 'hasAsy': '0', 'status': 'success'},
    {'result': '2', 'hasAsy': '1', 'status': 'intermediate'},
    {'result': '5', 'hasAsy': '0', 'status': 'intermediate'},
    {'result': '3', 'hasAsy': '0', 'status': 'failed'},
    {'result': 'unknown', 'hasAsy': '0', 'status': 'pending'},
]
catalog = json.loads((ROOT / 'python/src/chery_vehicle_sdk/control_catalog.json').read_text())['controls']

def sample(field):
    if 'default' in field:
        return copy.deepcopy(field['default'])
    kind = field['type']
    values = field.get('enum')
    if values:
        return int(values[0]) if kind == 'integer' else values[0]
    if kind == 'integer':
        return 1
    if kind == 'object':
        return {key: sample(value) for key, value in field.get('fields', {}).items() if value.get('required')}
    if kind == 'array':
        return []
    return '0'

def catalog_case(action, params):
    spec = catalog[action]
    fields = copy.deepcopy(params)
    fields.update(copy.deepcopy(spec['constants']))
    for key, field in spec['fields'].items():
        if key not in fields and 'default' in field:
            fields[key] = copy.deepcopy(field['default'])
    return {'action': action, 'path': spec['path'], 'params': copy.deepcopy(params), 'fields': fields}

fixture['catalog_controls'] = []
for action, spec in catalog.items():
    params = {key: sample(field) for key, field in spec['fields'].items()
              if field.get('required') and key not in spec['constants']}
    if action == 'seat':
        params = {'mSeatHeating': '1', 'times': 15}
    fixture['catalog_controls'].append(catalog_case(action, params))
fixture['catalog_extra_cases'] = [catalog_case(action, params) for action, params in [
    ('engine', {'controlType': '1', 'times': 5}),
    ('engine', {'controlType': '0'}),
    ('voltage', {'controlType': '0'}),
    ('voltage', {'controlType': '1'}),
    ('air', {'airControlType': '1', 'airType': '1', 'times': '15', 'temperature': '24'}),
    ('air', {'airControlType': '0', 'airType': '1'}),
    ('window', {'controlType': '2'}),
    ('seat', {'mSeatHeating': '2', 'pSeatAiry': '1', 'times': 15}),
]]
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
