import hashlib
import json
import unittest
from unittest.mock import patch

from backend import onboarding
from backend.duo_reader import card_account_digest, target_cards


class SourceCodeBridgeTests(unittest.TestCase):
    def test_target_matches_account_and_issuer_without_inventory(self):
        rows = [{"label": "GitHub - Third-Party", "account": "Other"},
                {"label": "GitHub - Third-Party", "account": "Tester"}]
        self.assertEqual(target_cards(rows, "github", "tester"), [rows[1]])
        self.assertEqual(target_cards(rows, "facebook", "tester"), [])

    def test_tester_selected_top_alias_is_bound_to_label_and_position(self):
        rows = [{"label": "GitHub - Third-Party", "account": "Phone alias"},
                {"label": "GitHub - Third-Party", "account": "Another"}]
        binding = card_account_digest("Phone alias")
        self.assertEqual(target_cards(rows, "github", "Web username", binding), [rows[0]])
        self.assertEqual(target_cards(list(reversed(rows)), "github", "Web username", binding), [])
        self.assertEqual(target_cards(rows, "facebook", "Web username", binding), [])

    def request(self):
        return {'request_id':'00000000-0000-4000-8000-000000000001','service':'github','account':'fixture@example.invalid'}

    def test_only_a_fresh_unique_code_is_returned_with_request_binding(self):
        output='CODE:123456\nDUO_STATUS:'+json.dumps({'fresh_cycle':True})+'\n'
        with patch.object(onboarding,'run_phone_script',return_value=output) as run:
            result=onboarding.read_source_code(self.request())
        self.assertEqual(result['request_id'],self.request()['request_id'])
        self.assertEqual(result['account_digest'],hashlib.sha256(self.request()['account'].encode()).hexdigest())
        self.assertEqual(result['code'],'123456')
        script=run.call_args.args[0]
        compile(script,'<source-code>','exec')
        self.assertIn("if len(matches) != 1",script)
        self.assertIn("run_target(REQUEST['service'], REQUEST['account'], BINDING)",script)
        active_script = script[script.rindex("\nREQUEST ="):]
        self.assertLess(active_script.index("ensure_device()"), active_script.index("if connection_state() != 'ready':"))
        self.assertNotIn("cards = scan_cards()",script)
        self.assertEqual(run.call_args.kwargs['operation'],'source_code')

    def test_unfresh_ambiguous_or_missing_results_are_rejected(self):
        for output in ['CODE:123456\n','CODE:123456\nCODE:654321\nDUO_STATUS:{"fresh_cycle":true}',
                       'CODE:123456\nDUO_STATUS:{"fresh_cycle":false}','FAIL\n']:
            with patch.object(onboarding,'run_phone_script',return_value=output), self.assertRaises(ValueError):
                onboarding.read_source_code(self.request())

    def test_request_cannot_select_arbitrary_service_or_code_source(self):
        for key,value in [('service','unknown'),('request_id','../x'),('account','')]:
            request=self.request();request[key]=value
            with patch.object(onboarding,'run_phone_script') as run,self.assertRaises(ValueError):
                onboarding.read_source_code(request)
            run.assert_not_called()


if __name__=='__main__':
    unittest.main()
