import io,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
from rayneo.ai_providers import APIClient,PROVIDERS
from rayneo.gpt_analysis import analyze

class ProviderTests(unittest.TestCase):
    def test_each_api_adapter(self):
        for name,(base,_,_,_) in PROVIDERS.items():
            if name=='GPT': continue
            with self.subTest(name=name):
                client=APIClient(name,dict(base=base,model='test-model',key='test-key',direct=True))
                response={'stop_reason':'end_turn','content':[{'type':'text','text':'{"ok":true}'}]} if name=='Claude' else {'choices':[{'finish_reason':'stop','message':{'content':'{"ok":true}'}}]}
                opener=MagicMock(); opener.open.return_value=io.BytesIO(json.dumps(response).encode())
                with patch('rayneo.ai_providers.build_opener',return_value=opener):
                    self.assertEqual(client.infer('test-model','instruction','log'),' {"ok":true}'.strip())
                req=opener.open.call_args.args[0]; body=json.loads(req.data)
                self.assertEqual(body['model'],'test-model')
                self.assertEqual(req.full_url,base+('/messages' if name=='Claude' else '/chat/completions'))
                self.assertEqual(req.get_header('X-api-key') if name=='Claude' else req.get_header('Authorization'),'test-key' if name=='Claude' else 'Bearer test-key')
    def test_untrusted_base_blocked(self):
        with self.assertRaises(ValueError): APIClient('DeepSeek',dict(base='https://evil.example/v1',model='x',key='x'))
    def test_incomplete_response_blocked(self):
        client=APIClient('DeepSeek',dict(base=PROVIDERS['DeepSeek'][0],model='x',key='x'))
        opener=MagicMock(); opener.open.return_value=io.BytesIO(b'{"choices":[{"finish_reason":"length","message":{"content":"partial"}}]}')
        with patch('rayneo.ai_providers.build_opener',return_value=opener):
            with self.assertRaises(RuntimeError): client.infer('x','x','x')
    def test_multi_anomaly_source_copy_and_feedback(self):
        class Model:
            def infer(self,model,instruction,text,cancelled):
                if '本轮只制定检索计划' in instruction: return json.dumps({'terms':['irrelevant']})
                assert 'F1:L2' in text and 'F1:L3' in text
                return json.dumps({'analysis':'鉴权失败后断开','anomalies':[{'title':'鉴权失败','analysis':'鉴权返回错误','evidence':[{'id':'F1:L2','reason':'认证失败'}]},{'title':'链路断开','analysis':'链路关闭','evidence':[{'id':'F1:L3','reason':'断开'},{'id':'F1:L999','reason':'fake'}]}],'relationship':'需要核对失败与断开的关联','conclusion':'鉴权失败；断开关系待确认','developer_feedback':'请检查鉴权失败原因','metrics':'','limitations':''})
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'demo.log'; f.write_text('2026-12-01 12:00:00 start\n2026-12-01 12:00:01 auth failed\n2026-12-01 12:00:02 disconnect\n',encoding='utf-8')
            result=analyze(Model(),'x',[str(f)],'鉴权',dict(mode='全部日志',points=[],minutes=10,start=None,end=None))
            self.assertIn('1. 鉴权失败',result['report_text']); self.assertIn('2. 链路断开',result['report_text']); self.assertIn('已剔除 1 个无效引用',result['report_text']); self.assertNotIn('L999',result['source_text']); self.assertIn('auth failed',result['source_text']); self.assertEqual(result['developer_feedback'],'请检查鉴权失败原因')
            self.assertNotIn('专项分析',result['report_text'])
if __name__=='__main__': unittest.main()
