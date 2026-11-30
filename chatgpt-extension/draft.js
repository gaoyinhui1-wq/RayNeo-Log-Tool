(async () => {
  const link = /^#rayneo=(\d{1,5})\.([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (!link) return;
  const port = Number(link[1]);
  const token = link[2];
  history.replaceState(history.state, "", location.pathname + location.search);

  const send = action => chrome.runtime.sendMessage({action, port, token});
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  async function waitFor(find, timeout) {
    const until = Date.now() + timeout;
    do {
      const value = find();
      if (value) return value;
      await sleep(200);
    } while (Date.now() < until);
    return null;
  }

  const banner = document.createElement("div");
  banner.setAttribute("role", "status");
  banner.style.cssText = "position:fixed;right:18px;top:16px;z-index:2147483647;" +
    "background:#163448;color:#fff;border-radius:8px;padding:12px 16px;font:14px system-ui;max-width:360px";
  document.body.append(banner);

  function notice(text, attachment) {
    banner.textContent = text;
    if (attachment) {
      const download = document.createElement("a");
      download.textContent = "下载日志附件";
      download.style.cssText = "display:block;color:#bce6ff;margin-top:8px";
      download.download = attachment.name;
      const url = URL.createObjectURL(attachment);
      download.href = url;
      download.addEventListener("click", () => setTimeout(() => URL.revokeObjectURL(url), 3000), {once: true});
      banner.append(download);
    }
    const close = document.createElement("button");
    close.textContent = "关闭提示";
    close.style.cssText = "display:block;color:inherit;margin-top:8px;font-size:12px";
    close.addEventListener("click", () => banner.remove());
    banner.append(close);
  }

  function inputBox() {
    const candidates = document.querySelectorAll("#prompt-textarea, textarea#mobile-composer-prompt, form textarea[name=prompt]");
    return Array.from(candidates).find(editor =>
      (editor instanceof HTMLTextAreaElement || editor.isContentEditable) &&
      editor.getClientRects().length && !editor.disabled && !editor.readOnly);
  }

  function fillQuestion(editor, question) {
    if ((editor.value ?? editor.textContent).trim()) return false;
    editor.focus();
    if (editor instanceof HTMLTextAreaElement) {
      const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
      setter.call(editor, question);
      editor.dispatchEvent(new InputEvent("input", {bubbles: true, data: question, inputType: "insertText"}));
    } else {
      document.execCommand("insertText", false, question);
    }
    const normalized = text => text.replace(/\s+/g, "");
    return normalized(editor.value ?? editor.textContent) === normalized(question);
  }

  function addAttachment(editor, file) {
    const transfer = new DataTransfer();
    transfer.items.add(file);
    const choices = Array.from(document.querySelectorAll('input[type="file"]'));
    const acceptsText = input => !input.disabled && !input.webkitdirectory &&
      (!input.accept || /(?:\.txt\b|text\/|\*\/\*)/i.test(input.accept));
    const form = editor.closest("form");
    const input = choices.find(item => acceptsText(item) && form?.contains(item)) ?? choices.find(acceptsText);
    if (input) {
      input.files = transfer.files;
      input.dispatchEvent(new Event("change", {bubbles: true}));
    } else {
      editor.focus();
      editor.dispatchEvent(new ClipboardEvent("paste", {clipboardData: transfer, bubbles: true, cancelable: true}));
    }
  }

  notice("RayNeo 正在准备 ChatGPT 草稿…");
  const editor = await waitFor(inputBox, 20_000);
  if (!editor) {
    notice("等待 ChatGPT 输入框超时。登录后，从日志工具重新点「转入 ChatGPT」。");
    return;
  }

  const response = await send("read").catch(() => null);
  if (!response?.ok) {
    notice("本次 RayNeo 转入已失效。请从日志工具重新发起。");
    return;
  }
  const body = response.body;
  const file = new File([body.attachment], body.filename, {type: "text/plain;charset=utf-8"});
  let filled = false;
  try {
    filled = fillQuestion(editor, body.question);
    if (filled) addAttachment(editor, file);
  } catch {
    // The draft may have been replaced while the web app initialized.
  }
  const attached = filled && await waitFor(() => {
    const liveEditor = inputBox();
    const area = liveEditor?.closest("form") ?? document.querySelector("main");
    if (!area) return false;
    if (Array.from(area.querySelectorAll("[title], [aria-label]")).some(element =>
        !liveEditor?.contains(element) &&
        (element.getAttribute("title")?.includes(file.name) || element.getAttribute("aria-label")?.includes(file.name)))) return true;
    const text = document.createTreeWalker(area, NodeFilter.SHOW_TEXT);
    while (text.nextNode()) {
      const node = text.currentNode;
      if (!liveEditor?.contains(node) && node.textContent.includes(file.name)) return true;
    }
    return false;
  }, 8000);
  await send(attached ? "ready" : "incomplete").catch(() => null);
  if (attached) {
    notice(`问题和附件已放进草稿（${body.scope}）。附件加载完后点发送。`);
  } else {
    notice(filled ? "已填入问题。网页未确认附件已加入，请核对附件栏。" : "问题未能填入输入框，请核对现有草稿。", file);
  }
})();
