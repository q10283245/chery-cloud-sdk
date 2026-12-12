"""Schema for original NTSP control serializers, independent of model capability."""
import copy
import json
from functools import lru_cache
from importlib.resources import files

@lru_cache(maxsize=1)
def _catalog():
    return json.loads(files('chery_vehicle_sdk').joinpath('control_catalog.json').read_text())['controls']

def control_catalog():
    """Return a defensive copy. Presence does not establish vehicle support."""
    return copy.deepcopy(_catalog())

def prepare_control(action, params):
    spec = _catalog().get(action)
    if spec is None or not isinstance(params, dict):
        raise ValueError('Unknown control or invalid parameters')
    out = copy.deepcopy(params)
    if set(out) - set(spec['fields']):
        raise ValueError('Unknown or reserved control field')
    for key, value in spec['constants'].items():
        if key in out and out[key] != value:
            raise ValueError('Fixed protocol field cannot be overridden')
        out[key] = value
    for trigger, allowed in spec.get('branches', {}).items():
        if out.get(trigger) is not None and any(k not in allowed and v is not None for k,v in out.items()):
            raise ValueError('Incompatible control parameter branches')
    out = _object(out, spec['fields'])
    if action == 'seat' and not any(key != 'times' for key in out):
        raise ValueError('seat requires at least one seat field')
    return out

def validate_control_semantics(action, params):
    """Shared NTSP checks after schema preparation; does not infer capabilities."""
    if action in ('engine', 'window', 'tailgate') and not (action == 'window' and 'controlType' not in params):
        allowed = ('0', '1', '2') if action == 'window' else ('0', '1')
        if params.get('controlType') not in allowed:
            raise ValueError('controlType must use the protocol string enum')
    needs_time = ((action == 'engine' and params.get('controlType') == '1') or
                  (action == 'air' and params.get('airControlType') == '1') or
                  (action == 'front_windshield' and params.get('frontWindshieldHeat') == '1'))
    if needs_time:
        value = params.get('times')
        if action == 'air':
            if not isinstance(value, str) or not value.isascii() or not value.isdigit() or int(value) <= 0:
                raise ValueError('air times must be a positive integer string')
        elif type(value) is not int or value <= 0:
            raise ValueError('times must be a positive integer')
    if action == 'seat' and 'times' in params:
        if type(params['times']) is not int or params['times'] <= 0:
            raise ValueError('minutes must be a positive integer; supported durations depend on vehicle')
    if action == 'sunroof' and not all(isinstance(params.get(key), str) for key in ('skylightType', 'controlType')):
        raise ValueError('sunroof requires skylightType and controlType strings')

def _object(value, fields):
    if not isinstance(value, dict) or set(value) - set(fields):
        raise ValueError('Unknown control object field')
    out = copy.deepcopy(value)
    for key, field in fields.items():
        item = out.get(key)
        if item is None:
            if 'default' in field: item = copy.deepcopy(field['default'])
            elif field.get('required'):
                raise ValueError('Missing required control field: ' + key)
            else:
                out.pop(key, None)
                continue
        out[key] = _value(item, field)
    return out

def _value(value, field):
    kind = field['type']
    if kind == 'object': return _object(value, field.get('fields', {}))
    if kind == 'array':
        if not isinstance(value, list): raise ValueError('Expected control array')
        return [_value(v, field['items']) for v in value] if 'items' in field else copy.deepcopy(value)
    if not ((kind == 'string' and isinstance(value, str)) or (kind == 'integer' and type(value) is int)):
        raise ValueError('Invalid control field type')
    if field.get('enum') and str(value) not in field['enum']:
        raise ValueError('Invalid control field enum')
    return value
