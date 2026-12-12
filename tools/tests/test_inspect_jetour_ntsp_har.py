import base64
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('har_inspect', Path(__file__).parents[1] / 'inspect_jetour_ntsp_har.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def entry(path='/asc/v1/vc/engineControl', body=None, reply=None):
    return {'request': {'url': 'https://app-lioncloud.mychery.com' + path, 'method': 'POST',
                        'headers': [], 'postData': {'text': json.dumps(body or {})}},
            'response': {'status': 200, 'content': {'text': json.dumps(reply or {})}}}


def inspect(*entries):
    return module.summarize({'log': {'entries': list(entries)}})


class HarInspectionTests(unittest.TestCase):
    def test_switch_types_and_missing_duration_are_distinct(self):
        result = inspect(entry(body={'controlType': '0', 'times': 15}), entry(body={'controlType': 0}))
        first, second = result['entries']
        self.assertEqual({'type': 'string', 'value': '0'}, first['control_fields']['controlType'])
        self.assertEqual({'type': 'integer', 'value': 0}, second['control_fields']['controlType'])
        self.assertNotIn('times', second['control_fields'])
        self.assertEqual(0, result['requests_sent'])

    def test_does_not_export_secrets_vin_sequences_queries_or_server_prose(self):
        secret = 'DO_NOT_EXPORT_7w4Zf0qP'
        value = entry(body={'controlType': '0', 'times': 15, 'vin': secret, 'seq': secret,
                            'password': secret, secret: secret, 'method': secret},
                      reply={'code': 'A08980', 'message': secret, 'body': {'private': secret}})
        value['request']['url'] += '?token=' + secret
        value['request']['headers'] = [{'name': name, 'value': secret}
                                       for name in ('Authorization', 'userId', 'x-Rc-Pwd', 'Cookie', 'sign')]
        result = inspect(value)
        text = json.dumps(result)
        self.assertNotIn(secret, text)
        self.assertTrue(result['entries'][0]['vin_present'])
        self.assertEqual('permission_rejected', result['entries'][0]['result'])
        self.assertEqual(['authorization', 'userid', 'x-rc-pwd', 'sign'], result['entries'][0]['headers_present'])

    def test_password_token_cache_milliseconds_are_separate_from_public_key_ttl(self):
        public = entry('/asd/v1/password/getPublicKey', reply={'code': '000000', 'body': {'expiresIn': 3600}})
        valid = entry('/asd/v1/password/valid', reply={'code': '000000', 'body': json.dumps({'jtwToken': 'private', 'expiresIn': '120000'})})
        result = inspect(public, valid)['entries']
        self.assertNotIn('cache_expires_in_ms', result[0])
        self.assertEqual(120000, result[1]['cache_expires_in_ms'])
        self.assertEqual('string', result[1]['cache_expiry_type'])
        self.assertTrue(result[1]['jtw_token_present'])

    def test_invalid_cache_ttl_is_not_assumed_to_be_thirty_minutes(self):
        for ttl in (None, True, -1, 'unknown', 1.5):
            with self.subTest(ttl=ttl):
                result = inspect(entry('/asd/v1/password/valid', reply={'body': {'expiresIn': ttl}}))
                self.assertNotIn('cache_expires_in_ms', result['entries'][0])

    def test_base64_response_and_accepted_are_not_execution_success(self):
        value = entry(reply={'code': 'A00079'})
        text = value['response']['content']['text'].encode()
        value['response']['content'] = {'encoding': 'base64', 'text': base64.b64encode(text).decode()}
        self.assertEqual('accepted', inspect(value)['entries'][0]['result'])

    def test_malformed_payloads_and_unknown_routes_are_not_raw_exported(self):
        value = entry()
        value['request']['postData']['text'] = 'private-invalid-json'
        value['response']['content'] = {'encoding': 'base64', 'text': '@@private@@'}
        result = inspect(value, entry('/other/private'))
        self.assertEqual(1, len(result['entries']))
        self.assertFalse(result['entries'][0]['request_json_object'])
        self.assertNotIn('private', json.dumps(result))

    def test_control_field_unknown_values_are_types_only(self):
        result = inspect(entry(body={'controlType': 'private', 'times': 1700000000, 'status': True}))
        fields = result['entries'][0]['control_fields']
        self.assertEqual({'type': 'string'}, fields['controlType'])
        self.assertEqual({'type': 'integer'}, fields['times'])
        self.assertEqual({'type': 'boolean'}, fields['status'])

    def test_malformed_header_container_is_ignored(self):
        value = entry()
        for headers in (123, 'private', {'Authorization': 'private'}, None):
            with self.subTest(headers=headers):
                value['request']['headers'] = headers
                self.assertEqual([], inspect(value)['entries'][0]['headers_present'])

    def test_invalid_har_structure_is_rejected(self):
        for value in (None, [], {}, {'log': []}, {'log': {'entries': None}}):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    module.summarize(value)


if __name__ == '__main__':
    unittest.main()
