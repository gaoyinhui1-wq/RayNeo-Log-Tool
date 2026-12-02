"""User-controlled browser handoff. Never reads browser cookies or private tokens."""
import threading

WEB_URLS = {
    'GPT': 'https://chatgpt.com/',
    'DeepSeek': 'https://chat.deepseek.com/',
    '豆包': 'https://www.doubao.com/chat/',
    '千问': 'https://www.qianwen.com/',
    'Kimi': 'https://www.kimi.com/',
    'Gemini': 'https://gemini.google.com/',
    'Claude': 'https://claude.ai/',
    'Grok': 'https://grok.com/',
}

class BrowserClient:
    web_ui = True
    def __init__(self, provider, request):
        self.provider, self.request = provider, request
        self.round = 0

    def infer(self, model, instructions, text, cancelled=lambda:False):
        if cancelled(): raise InterruptedError()
        self.round += 1
        ready = threading.Event()
        reply = {}
        def complete(value):
            reply['value'] = value
            ready.set()
        prompt = instructions + '\n\n以下是本轮分析材料：\n' + text
        self.request(self.provider, self.round, prompt, complete)
        while not ready.wait(.1):
            if cancelled(): raise InterruptedError()
        if cancelled() or reply.get('value') is None: raise InterruptedError()
        result = reply['value'].strip()
        if not result: raise ValueError('没有输入网页模型回复')
        return result
