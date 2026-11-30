import hashlib
import json
import unittest
from unittest.mock import patch

from backend import onboarding


class SourceCodeBridgeTests(unittest.TestCase):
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
        self.assertIn('prepared=True, emit_status=False',script)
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
