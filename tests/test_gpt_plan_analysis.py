import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime
from rayneo.gpt_analysis import analyze, scope_match
from rayneo.chatgpt_plan import PlanClient

class FakeGPT:
    def __init__(self): self.calls=[]
    def infer(self, model, instruction, text, cancelled):
        self.calls.append(text)
        if len(self.calls)==1: return json.dumps({'terms':['reconnect','ANCS']})
        return json.dumps({'analysis':'回连样本','metrics':'样本 1 个','conclusion':'需结合证据','limitations':'有限样本','evidence':[{'id':'F1:L4','reason':'事件'},{'id':'F1:L9999','reason':'虚构'}]})

class GPTAnalysisTests(unittest.TestCase):
    def test_direct_gpt_and_verified_lines(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'demo.log'
            path.write_text('2026-12-01 12:00:00 start\n2026-12-01 12:00:01 reconnect start\n2026-12-01 12:00:02 BLE connected\n2026-12-01 12:00:03 ANCS failure\n',encoding='utf-8')
            client=FakeGPT()
            result=analyze(client,'model',[str(path)],'上镜及回连',dict(mode='全部日志',points=[],minutes=10,start=None,end=None))
            self.assertEqual(len(client.calls),2)
            self.assertIn('F1:L4',client.calls[1])
            self.assertEqual(len(result['incidents']),1)
            self.assertEqual(result['incidents'][0]['line'],3)
            self.assertIn('2026-12-01 12:00:03 ANCS failure',result['report_text'])
            self.assertIn('已剔除 1 个无效引用',result['report_text'])
    def test_range(self):
        scope=dict(mode='按时间分析',points=[datetime(2026,12,1,12)],minutes=2)
        self.assertTrue(scope_match(datetime(2026,12,1,12,1),scope))
        self.assertFalse(scope_match(datetime(2026,12,1,12,3),scope))
    def test_stream_requires_completion(self):
        with tempfile.TemporaryDirectory() as d:
            c=PlanClient(d)
            with patch.object(c,'token',return_value='fake'), patch('rayneo.chatgpt_plan._http',return_value=io.BytesIO(b'data: {"type":"response.output_text.delta","delta":"abc"}\n')):
                with self.assertRaises(RuntimeError): c.infer('model','instruction','text')
            stream=b'data: {"type":"response.output_text.delta","delta":"abc"}\ndata: {"type":"response.completed"}\n'
            with patch.object(c,'token',return_value='fake'), patch('rayneo.chatgpt_plan._http',return_value=io.BytesIO(stream)) as req:
                self.assertEqual(c.infer('model','instruction','text'),'abc')
                self.assertFalse(req.call_args.args[1]['store'])
                self.assertTrue(req.call_args.args[1]['stream'])
    def test_no_plan_permission(self):
        with tempfile.TemporaryDirectory() as d:
            c=PlanClient(d)
            c.active='test';c.accounts['test']={'access_token':'fake','scopes':[]}
            with self.assertRaises(RuntimeError): c.token()

if __name__=='__main__': unittest.main()
