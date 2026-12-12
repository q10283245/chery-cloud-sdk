"""Synthetic checks for the public source privacy gate; no real identifiers."""
import ast
from pathlib import Path
import re
import unittest


class ReleasePrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        module = ast.parse((Path(__file__).resolve().parents[1] / 'check_release.py').read_text())
        assignment = next(node for node in module.body if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == 'patterns' for target in node.targets))
        cls.patterns = {ast.literal_eval(key): ast.literal_eval(value)
                        for key, value in zip(assignment.value.keys, assignment.value.values)
                        if ast.literal_eval(key) in ('personal_phone', 'personal_plate')}
        function = next(node for node in module.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'cloud_boundary_violation')
        namespace = {'Path': Path, 're': re}
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<release-boundary>', 'exec'), namespace)
        cls.boundary = staticmethod(namespace['cloud_boundary_violation'])

    def test_personal_identifier_patterns(self):
        self.assertIsNotNone(re.search(self.patterns['personal_plate'], '京' + 'A' + '12345'))
        self.assertIsNotNone(re.search(self.patterns['personal_plate'], '沪' + 'B' + '123456'))
        self.assertIsNotNone(re.search(self.patterns['personal_phone'], '13' + '8' + '0' * 8))
        self.assertIsNone(re.search(self.patterns['personal_plate'], 'vehicle_plate_unknown'))

    def test_key_code_material_and_captures_are_excluded(self):
        self.assertIsNotNone(self.boundary('sample' + '.har'))
        self.assertIsNotNone(self.boundary('apple-ble/Source.swift'))
        self.assertIsNotNone(self.boundary('src/sample.swift', 'import ' + 'CoreBluetooth'))

    def test_cloud_capability_description_is_allowed(self):
        self.assertIsNone(self.boundary('src/profile.py', 'bluetooth_key_supported = None'))


if __name__ == '__main__':
    unittest.main()
