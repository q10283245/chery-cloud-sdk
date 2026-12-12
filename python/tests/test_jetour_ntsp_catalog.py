import copy
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
from chery_vehicle_sdk import CommandTicket, JetourSTSPClient, control_catalog
from chery_vehicle_sdk.errors import (AuthenticationError, BusinessError, CommandUncertain,
                                     ProtocolError, UnsupportedFeature)
from test_jetour_ntsp import VECTORS
from test_jetour_ntsp_controls import ControlGateway


class JetourNTSPCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def client(self, platform='0', *, ready=True):
        h = ControlGateway(self.private, platform)
        c = JetourSTSPClient(sdk_token='tokenA', device_id='fixture-device', config=h.config, http=h)
        if ready:
            c.set_ntsp_control_credential('synthetic-ntsp-credential', expires_in_ms=120000)
        return c, h

    def test_every_catalog_route_and_parameter_shape_is_callable_once(self):
        self.assertEqual({c['action'] for c in VECTORS['catalog_controls']}, set(control_catalog()))
        c, h = self.client()
        journal = []
        cases = VECTORS['catalog_controls'] + VECTORS['catalog_extra_cases']
        for case in cases:
            before = len(h.native)
            params = copy.deepcopy(case['params'])
            ticket = c.submit_ntsp_command(VECTORS['vin'], case['action'], params, before_submit=journal.append)
            self.assertEqual(len(h.native), before + 1)
            self.assertEqual(h.native[-1]['path'], case['path'])
            self.assertEqual(h.native[-1]['body'], {'vin': VECTORS['vin'], 'seq': ticket.seq, 'clientType': 1, **case['fields']})
            self.assertEqual(h.native[-1]['headers']['x-Rc-Pwd'], 'synthetic-ntsp-credential')
            self.assertEqual(ticket.action, 'jetour-ntsp:' + case['action'])
            self.assertTrue(ticket.accepted)
            self.assertEqual(ticket.platform, 0)
            self.assertEqual(journal[-1].seq, ticket.seq)
            self.assertFalse(journal[-1].accepted)
            self.assertEqual(params, case['params'])
        self.assertEqual(len(cases), len({ticket.seq for ticket in journal}))

    def test_invalid_catalog_and_reserved_parameters_precede_http(self):
        for action, params in (
            ('/asc/v1/vc/engineControl', {'controlType': '0'}),
            ('unknown', {}), ('engine', {'controlType': '2'}), ('engine', {'controlType': '1'}),
            ('engine', {'controlType': '1', 'times': True}), ('air', {'airControlType': '1', 'times': 15}),
            ('window', {'controlType': '3'}), ('seat', {}), ('seat', {'mSeatHeating': '1', 'times': -1}),
            ('sunroof', {'controlType': '0'}), ('engine', {'controlType': '0', 'vin': VECTORS['vin']}),
            ('engine', {'controlType': '0', 'seq': 'override'}), ('engine', {'controlType': '0', 'clientType': 2}),
        ):
            c, h = self.client()
            with self.subTest(action=action, params=params), self.assertRaises((ValueError, UnsupportedFeature)):
                c.submit_ntsp_command(VECTORS['vin'], action, params)
            self.assertEqual(h.calls, [])
            self.assertEqual(h.native, [])

    def test_current_binding_platform_and_credential_remain_required(self):
        c, h = self.client(ready=False)
        with self.assertRaises(AuthenticationError):
            c.submit_ntsp_command(VECTORS['vin'], 'engine', {'controlType': '0'})
        self.assertEqual(h.native, [])
        c, h = self.client('2')
        with self.assertRaises(UnsupportedFeature):
            c.submit_ntsp_command(VECTORS['vin'], 'engine', {'controlType': '0'})
        self.assertEqual(h.native, [])
        c, h = self.client()
        with self.assertRaises(AuthenticationError):
            c.submit_ntsp_command('LVVTEST0000000003', 'voltage', {'controlType': '0'})
        self.assertEqual(h.native, [])

    def test_before_submit_can_abort_or_invalidate_credential(self):
        c, h = self.client()
        def abort(ticket):
            raise RuntimeError('synthetic journal failure')
        with self.assertRaises(RuntimeError):
            c.submit_ntsp_command(VECTORS['vin'], 'engine', {'controlType': '0'}, before_submit=abort)
        self.assertEqual(h.native, [])
        def change(ticket):
            c.set_ntsp_control_credential('synthetic-new-credential', expires_in_ms=120000)
        with self.assertRaises(AuthenticationError):
            c.submit_ntsp_command(VECTORS['vin'], 'engine', {'controlType': '0'}, before_submit=change)
        self.assertEqual(h.native, [])

    def test_oem_business_refusal_preserved_without_alternate_commands(self):
        c, h = self.client()
        h.code = 'A08980'
        with self.assertRaises(BusinessError) as caught:
            c.submit_ntsp_command(VECTORS['vin'], 'engine', {'controlType': '0'})
        self.assertEqual(caught.exception.code, 'A08980')
        self.assertEqual(len(h.native), 1)
        self.assertEqual(h.native[0]['path'], '/asc/v1/vc/engineControl')
        self.assertNotIn('times', h.native[0]['body'])

    def test_uncertain_catalog_ticket_can_only_query_original_receipt(self):
        for mode in ('lost', 'bad-json', 'missing-code'):
            c, h = self.client()
            h.mode = mode
            with self.assertRaises(CommandUncertain) as caught:
                c.submit_ntsp_command(VECTORS['vin'], 'voltage', {'controlType': '0'})
            ticket = caught.exception.ticket
            self.assertEqual(ticket.action, 'jetour-ntsp:voltage')
            self.assertFalse(ticket.accepted)
            self.assertEqual(len(h.native), 1)
            h.mode = ''
            self.assertTrue(c.command_result(ticket).succeeded)
            self.assertEqual(len(h.native), 2)
            self.assertEqual(h.native[-1]['body'], {'vin': ticket.vin, 'seq': ticket.seq})
            self.assertNotIn('x-Rc-Pwd', h.native[-1]['headers'])

    def test_receipts_accept_known_catalog_actions_without_control_params(self):
        c, h = self.client(ready=False)
        for action in control_catalog():
            ticket = CommandTicket(VECTORS['vin'], VECTORS['vin'] + '-1', 'jetour-ntsp:' + action, platform=0)
            self.assertTrue(c.command_result(ticket).succeeded)
        before = len(h.native)
        unknown = CommandTicket(VECTORS['vin'], VECTORS['vin'] + '-1', 'jetour-ntsp:arbitrary', platform=0)
        with self.assertRaises(ValueError):
            c.command_result(unknown)
        self.assertEqual(len(h.native), before)


if __name__ == '__main__':
    unittest.main()
