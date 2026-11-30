const MAX_TRANSFER = 8_000_000;

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!sender.url || new URL(sender.url).origin !== "https://chatgpt.com") return false;
  if (!message || !["read", "ready", "incomplete"].includes(message.action)) return false;
  if (!Number.isInteger(message.port) || message.port < 1 || message.port > 65535) return false;
  if (typeof message.token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(message.token)) return false;

  const endpoint = `http://127.0.0.1:${message.port}/handoff/${message.token}`;
  const reading = message.action === "read";
  fetch(reading ? endpoint : `${endpoint}/${message.action}`, {
    method: reading ? "GET" : "POST",
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    signal: AbortSignal.timeout(12_000),
  }).then(async response => {
    if (!response.ok) throw new Error("handoff unavailable");
    if (!reading) {
      reply({ok: true});
      return;
    }
    const length = Number(response.headers.get("Content-Length"));
    if (!Number.isFinite(length) || length <= 0 || length > MAX_TRANSFER) throw new Error("invalid length");
    const body = await response.json();
    if (body.filename !== "RayNeo-解压日志.txt" || typeof body.attachment !== "string" ||
        typeof body.question !== "string" || typeof body.scope !== "string") throw new Error("invalid content");
    reply({ok: true, body});
  }).catch(() => reply({ok: false}));
  return true;
});
