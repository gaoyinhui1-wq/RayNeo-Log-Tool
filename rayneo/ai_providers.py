"""Explicit provider selection; no implicit fallback, no browser credential scraping."""
import json
import os
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

PROVIDERS = {
    'GPT': ('', '', '', ''),
    'DeepSeek': ('https://api.deepseek.com/v1', 'deepseek-chat', 'DEEPSEEK_API_KEY', 'https://platform.deepseek.com/'),
    '豆包': ('https://ark.cn-beijing.volces.com/api/v3', '', 'ARK_API_KEY', 'https://console.volcengine.com/ark/'),
    '千问': ('https://dashscope.aliyuncs.com/compatible-mode/v1', 'qwen-plus', 'DASHSCOPE_API_KEY', 'https://bailian.console.aliyun.com/'),
    'Kimi': ('https://api.moonshot.cn/v1', '', 'MOONSHOT_API_KEY', 'https://platform.moonshot.cn/'),
    'Gemini': ('https://generativelanguage.googleapis.com/v1beta/openai', '', 'GEMINI_API_KEY', 'https://aistudio.google.com/'),
    'Claude': ('https://api.anthropic.com/v1', '', 'ANTHROPIC_API_KEY', 'https://platform.claude.com/'),
    'Grok': ('https://api.x.ai/v1', '', 'XAI_API_KEY', 'https://console.x.ai/'),
}
DOMESTIC = {'DeepSeek','豆包','千问','Kimi'}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None

class ProviderStore:
    def __init__(self):
        self.path = Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'RayNeoLogTool' / 'providers.dpapi'
        self.config = {}
        if os.name == 'nt' and self.path.exists():
            from .chatgpt_plan import _protect
            try: self.config = json.loads(_protect(self.path.read_bytes(), True))
            except Exception: raise RuntimeError('无法读取本机 AI 配置，请检查 Windows 用户或重置 providers.dpapi') from None
    def get(self, name):
        base, model, env, _ = PROVIDERS[name]
        c = dict(base=base, model=model, key=os.environ.get(env,''), direct=False)
        c.update(self.config.get(name,{}))
        if not c['key']: c['key'] = os.environ.get(env,'')
        return c
    def put(self, name, config):
        self.config[name] = dict(config)
        if os.name == 'nt':
            from .chatgpt_plan import _protect
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.path.with_suffix('.tmp')
            temp.write_bytes(_protect(json.dumps(self.config,ensure_ascii=False).encode()))
            os.replace(temp,self.path)

class APIClient:
    def __init__(self, name, config):
        self.name, self.config = name, dict(config)
        base = self.config['base'].rstrip('/')
        p = urlsplit(base)
        if p.scheme != 'https' or not p.hostname or p.username or p.password or p.query or p.fragment:
            raise ValueError('接口地址必须为 HTTPS Base URL，不能包含账号、密码或查询参数')
        official = urlsplit(PROVIDERS[name][0]).hostname
        if p.hostname != official and not (name=='千问' and p.hostname.endswith('.cn-beijing.maas.aliyuncs.com')):
            raise ValueError('仅允许该厂商官方接口域名')
        if not self.config.get('key'): raise ValueError('请先配置 '+name+' API Key')
        if not self.config.get('model'): raise ValueError('请填写厂商控制台中实际可用的模型 ID')
        self.base=base
    def infer(self, model, instructions, text, cancelled=lambda:False):
        if cancelled(): raise InterruptedError()
        headers={'Content-Type':'application/json','Accept':'application/json'}
        if self.name=='Claude':
            headers.update({'x-api-key':self.config['key'],'anthropic-version':'2023-06-01'})
            endpoint='/messages'
            body=dict(model=model, system=instructions, messages=[dict(role='user',content=text)],max_tokens=8192)
        else:
            headers['Authorization']='Bearer '+self.config['key']
            endpoint='/chat/completions'
            body=dict(model=model,messages=[dict(role='system',content=instructions),dict(role='user',content=text)],stream=False,max_tokens=8192)
        handlers=[NoRedirect()]
        if self.config.get('direct'): handlers.append(ProxyHandler({}))
        try:
            with build_opener(*handlers).open(Request(self.base+endpoint,data=json.dumps(body,ensure_ascii=False).encode(),headers=headers),timeout=120) as r:
                obj=json.load(r)
        except HTTPError as e:
            raise RuntimeError(f'{self.name} 请求失败 HTTP {e.code}；检查 Key、模型 ID、额度及网络。未切换其他模型。') from None
        except (URLError,TimeoutError,OSError):
            raise RuntimeError(f'{self.name} 网络连接失败；检查网络、系统代理及接口可达性。') from None
        if cancelled(): raise InterruptedError()
        if self.name=='Claude':
            if obj.get('stop_reason') not in ('end_turn','stop_sequence'): raise RuntimeError('Claude 输出未完整结束')
            result=''.join(b.get('text','') for b in obj.get('content',[]) if b.get('type')=='text')
        else:
            choices=obj.get('choices') or []
            if not choices or choices[0].get('finish_reason')!='stop': raise RuntimeError(self.name+' 输出未完整结束')
            result=choices[0].get('message',{}).get('content')
        if not isinstance(result,str) or not result.strip(): raise RuntimeError(self.name+' 未返回有效文本')
        return result
