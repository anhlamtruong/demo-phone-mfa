import ast
import inspect
import textwrap
import unittest
from types import SimpleNamespace
from scripts import patch_phone_harness_ocr


class NativeToolbarFilterTests(unittest.TestCase):
    def setUp(self):
        tree = ast.parse(inspect.getsource(patch_phone_harness_ocr.main))
        assignment = next(node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                          and any(isinstance(t, ast.Name) and t.id == "robust_filter" for t in node.targets))
        source = ast.literal_eval(assignment.value)
        function = source[source.index("    def window_control"):source.index("    return [(role,")]
        namespace = {"_AS": SimpleNamespace(AXUIElementCopyAttributeValue=lambda node, key, _out: (0, node.get(key)))}
        exec(textwrap.dedent(function), namespace)
        self.control = namespace["window_control"]

    def test_native_toolbar_attributes_are_checked_separately(self):
        self.assertTrue(self.control("AXButton", {"AXTitle": "Home Screen", "AXDescription": "Home Screen"}))
        self.assertTrue(self.control("AXButton", {"AXDescription": "App Switcher"}))
        self.assertTrue(self.control("AXButton", {"AXSubrole": "AXCloseButton"}))

    def test_real_interstitials_are_preserved(self):
        self.assertFalse(self.control("AXButton", {"AXTitle": "Connect"}))
        self.assertFalse(self.control("AXStaticText", {"AXTitle": "Home Screen"}))
        self.assertFalse(self.control("AXImage", {"AXDescription": "iPhoneOff"}))
        self.assertFalse(self.control("AXSecureTextField", {"AXTitle": "Password"}))


if __name__ == "__main__":
    unittest.main()
