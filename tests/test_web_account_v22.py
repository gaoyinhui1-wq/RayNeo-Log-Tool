import json
import tempfile
import unittest
from pathlib import Path
from rayneo.web_account import BrowserClient, WEB_URLS
from rayneo.ai_providers import PROVIDERS
from rayneo.gpt_analysis import analyze

class WebAccountTests(unittest.TestCase):
    def test_all_providers(self):
        self.assertEqual(set(WEB_URLS),set(PROVIDERS))
        self.assertTrue(all(url.startswith('https://') for url in WEB_URLS.values()))
    def test_browser_handoff_and_verified_result(self):
        requests=[]
        def request(provider,stage,prompt,complete):
            requests.append((provider,stage,prompt))
            if stage==1: complete('{"terms":["auth"]}')
            else:
                self.assertIn('F1:L2',prompt)
                complete(json.dumps(dict(analysis='鉴权失败',conclusion='鉴权失败',evidence=[dict(id='F1:L2',reason='失败'),dict(id='F1:L99',reason='无效')],developer_feedback='检查鉴权失败')))
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'demo.log'; f.write_text('2026-12-01 12:00:00 start\n2026-12-01 12:00:01 auth failed\n',encoding='utf-8')
            out=analyze(BrowserClient('DeepSeek',request),'web',[str(f)],'鉴权',dict(mode='全部日志',points=[],minutes=10,start=None,end=None))
            self.assertEqual([r[1] for r in requests],[1,2])
            self.assertTrue(all(r[0]=='DeepSeek' for r in requests))
            self.assertIn('auth failed',out['source_text'])
            self.assertIn('已剔除 1 个无效引用',out['report_text'])
    def test_cancel_and_empty(self):
        with self.assertRaises(InterruptedError): BrowserClient('GPT',lambda p,s,t,cb:cb(None)).infer('web','a','b')
        with self.assertRaises(ValueError): BrowserClient('GPT',lambda p,s,t,cb:cb(' ')).infer('web','a','b')
        with self.assertRaises(InterruptedError): BrowserClient('GPT',lambda *a:None).infer('web','a','b',lambda:True)
if __name__=='__main__': unittest.main()
