#!/usr/bin/env python3
"""Inspect a local OEM HAR without networking or exporting credentials.

Only known NTSP routes and a small set of control values are reported. This
does not replay requests, decrypt traffic, or decide whether a user has access.
"""
import argparse
import base64
import json
from pathlib import Path
from urllib.parse import urlsplit

MAX_HAR = 64 * 1024 * 1024
MAX_PAYLOAD = 1024 * 1024
ROUTES = {
    '/asc/v1/vc/engineControl': 'engine',
    '/asd/v1/password/getPublicKey': 'password_public_key',
    '/asd/v1/password/valid': 'password_verification',
    '/asd/v1/baseData/vehicle/permissions': 'permissions',
    '/asd/v1/vehicle/control/result': 'control_receipt',
}
HEADERS = ('authorization', 'userid', 'x-rc-pwd', 'x-app-id', 'sign',
           'timestamp', 'nonce', 'pcode_token', 'pwd_token')
CONTROL_FIELDS = ('clientType', 'controlType', 'status', 'times', 'minutes',
                  'platform', 'method')


def _object(text):
    for _ in range(2):
        if not isinstance(text, str) or len(text) > MAX_PAYLOAD:
            break
        try:
            text = json.loads(text)
        except (ValueError, TypeError):
            return None
    return text if isinstance(text, dict) else None


def _payload(carrier):
    if not isinstance(carrier, dict):
        return None
    text = carrier.get('text')
    if carrier.get('encoding') == 'base64':
        if not isinstance(text, str) or len(text) > MAX_PAYLOAD:
            return None
        try:
            text = base64.b64decode(text, validate=True).decode('utf-8')
        except (ValueError, UnicodeError):
            return None
    return _object(text)


def _type(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'boolean'
    if isinstance(value, str):
        return 'string'
    if isinstance(value, int):
        return 'integer'
    if isinstance(value, float):
        return 'number'
    return 'object' if isinstance(value, dict) else 'array' if isinstance(value, list) else 'unknown'


def _control_field(name, value):
    result = {'type': _type(value)}
    # Arbitrary strings/numbers could contain personal data. Keep only the
    # documented small switch/duration values needed for schema comparison.
    allowed = range(0, 61) if name in ('times', 'minutes') else range(0, 3)
    if type(value) is int and value in allowed:
        result['value'] = value
    elif isinstance(value, str) and value in {str(i) for i in allowed}:
        result['value'] = value
    elif name == 'method' and value == 'engine':
        result['value'] = value
    return result


def summarize(har):
    log = har.get('log') if isinstance(har, dict) else None
    entries = log.get('entries') if isinstance(log, dict) else None
    if not isinstance(entries, list) or len(entries) > 100000:
        raise ValueError('Invalid HAR entry list')
    reports = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get('request'), dict):
            continue
        request = entry['request']
        try:
            url = urlsplit(request.get('url', ''))
            path, host = url.path, url.hostname
        except (ValueError, TypeError):
            continue
        if path not in ROUTES:
            continue
        headers = request.get('headers')
        headers = headers if isinstance(headers, list) else []
        present = {h['name'].lower() for h in headers
                   if isinstance(h, dict) and isinstance(h.get('name'), str) and h.get('value')}
        response = entry.get('response')
        response = response if isinstance(response, dict) else {}
        body = _payload(request.get('postData'))
        reply = _payload(response.get('content'))
        item = {
            'entry': index, 'operation': ROUTES[path], 'path': path,
            'host_profile': 'jetour_ntsp' if host == 'app-lioncloud.mychery.com' else 'other',
            'http_method': request.get('method') if request.get('method') in ('GET', 'POST') else 'other',
            'headers_present': [h for h in HEADERS if h in present],
            'request_json_object': body is not None,
        }
        if type(response.get('status')) is int:
            item['http_status'] = response['status']
        if body is not None:
            item['control_fields'] = {key: _control_field(key, body[key])
                                      for key in CONTROL_FIELDS if key in body}
            item['vin_present'] = isinstance(body.get('vin'), str) and bool(body['vin'])
            item['sequence_present'] = isinstance(body.get('seq'), str) and bool(body['seq'])
        if reply is not None:
            # Only emit the known result-code categories, never server prose.
            code = str(reply.get('code', ''))
            item['result'] = {'A08980': 'permission_rejected', '000000': 'success',
                              'A00079': 'accepted'}.get(code, 'other')
            raw = _object(reply.get('body'))
            if ROUTES[path] == 'password_verification' and raw is not None:
                item['jtw_token_present'] = isinstance(raw.get('jtwToken'), str) and bool(raw['jtwToken'])
                expiry = raw.get('expiresIn')
                item['cache_expiry_type'] = _type(expiry)
                # This is the App's cache duration in milliseconds, not the
                # lifetime in the public-key response or a JWT expiry claim.
                if type(expiry) is int and 0 <= expiry <= 7 * 86400000:
                    item['cache_expires_in_ms'] = expiry
                elif isinstance(expiry, str) and expiry.isascii() and expiry.isdecimal() and len(expiry) <= 9:
                    value = int(expiry)
                    if value <= 7 * 86400000:
                        item['cache_expires_in_ms'] = value
        reports.append(item)
    return {'offline_only': True, 'requests_sent': 0, 'entries': reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('har', type=Path)
    args = parser.parse_args()
    try:
        with args.har.open('rb') as handle:
            raw = handle.read(MAX_HAR + 1)
        if len(raw) > MAX_HAR:
            raise ValueError('HAR exceeds 64 MiB')
        result = summarize(json.loads(raw))
    except (OSError, ValueError, TypeError):
        parser.exit(2, 'Cannot inspect HAR: invalid, unreadable, or oversized input.\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
