import { connect } from "cloudflare:sockets";
// 示例模板1 Webhook -> QQ 官方机器人 转发
// v59 D1 版：配置（渠道/入口/密钥/密码）仍存 KV；消息记录 + 操作日志存 D1（绑定名 DB），
// 省 KV write/list 额度（KV 免费 write/list 各 1000 次/天，D1 写 10 万行/天）。
// 未绑 DB 时自动退回 v58 的 KV 存法，老部署不绑 D1 也能直接升级、不会断。
// 旧 KV 里的 msg:<id> 全文页仍可读（/m/<id> 先查 D1 再查 KV），旧链接不断。
// 旧部署的 Cloudflare 绑定变量（QQ_APP_ID 等初始渠道变量、PATH_SECRET）首次请求时
// 自动迁移进 KV（幂等、已有 KV 配置不覆盖），迁移后只读 KV，旧变量可删（保留 KV 绑定）。

// token 缓存按 AppID 分桶，多机器人互不覆盖
const tokenCache = new Map();

// 消息记录（微信全文存档 msg:<id>）上限：最多保留 3000 条，超出删最旧（另有 30 天 TTL）
const MSG_ARCHIVE_LIMIT = 3000;

// 网页标签 logo（favicon）：墨绿米白鎏金印章「通」，内嵌 SVG，登录页/面板/全文页共用
const FAVICON_URI = "data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2064%2064%27%3E%3Cdefs%3E%3ClinearGradient%20id%3D%27g%27%20x1%3D%270%27%20y1%3D%270%27%20x2%3D%271%27%20y2%3D%271%27%3E%3Cstop%20offset%3D%270%27%20stop-color%3D%27%232a463a%27%2F%3E%3Cstop%20offset%3D%271%27%20stop-color%3D%27%2314231d%27%2F%3E%3C%2FlinearGradient%3E%3C%2Fdefs%3E%3Crect%20width%3D%2764%27%20height%3D%2764%27%20rx%3D%2714%27%20fill%3D%27url%28%23g%29%27%2F%3E%3Crect%20x%3D%275%27%20y%3D%275%27%20width%3D%2754%27%20height%3D%2754%27%20rx%3D%2710%27%20fill%3D%27none%27%20stroke%3D%27%23d9b45c%27%20stroke-width%3D%272%27%2F%3E%3Ctext%20x%3D%2732%27%20y%3D%2745%27%20font-family%3D%27Songti%20SC%2CSTSong%2CNoto%20Serif%20SC%2CSimSun%2Cserif%27%20font-size%3D%2734%27%20font-weight%3D%27700%27%20fill%3D%27%23f5edd8%27%20text-anchor%3D%27middle%27%3E%E9%80%9A%3C%2Ftext%3E%3C%2Fsvg%3E";
const FAVICON_LINKS = `<link rel="icon" type="image/svg+xml" href="${FAVICON_URI}">
<link rel="apple-touch-icon" href="${FAVICON_URI}">
<meta name="theme-color" content="#14231d">`;


async function getAccessToken(env, appId, appSecret) {
  const id = String(appId || "");
  const hit = tokenCache.get(id);
  if (hit && Date.now() < hit.exp) return hit.token;
  const res = await fetch("https://api.bot.qq.com/app/getAppAccessToken", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ appId, clientSecret: appSecret }),
  });
  const data = await res.json();
  if (!data.access_token) throw new Error("获取 QQ access_token 失败(APP_ID=" + id + "): " + JSON.stringify(data));
  tokenCache.set(id, {
    token: data.access_token,
    exp: Date.now() + Math.max(60, Number(data.expires_in || 7000) - 120) * 1000,
  });
  return data.access_token;
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// QQ 开放平台回调地址校验（op=13）用的 Ed25519 签名
async function signValidation(eventTs, plainToken, secret) {
  const enc = new TextEncoder();
  let s = secret;
  while (enc.encode(s).length < 32) s += s;
  const seed = enc.encode(s).slice(0, 32);
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ]);
  const keyData = new Uint8Array(prefix.length + 32);
  keyData.set(prefix);
  keyData.set(seed, prefix.length);
  const key = await crypto.subtle.importKey("pkcs8", keyData, { name: "Ed25519" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, enc.encode(eventTs + plainToken));
  return toHex(sig);
}

const qqCbLastWriteAt = {};
async function handleQqCallback(request, env, opts) {
  const o = opts || {};
  const appSecret = o.appSecret || env.QQ_APP_SECRET;
  const kvKey = o.kvKey || "last_cb";
  const raw = await request.text();
  // 回调留痕只作排查、首页已不展示：每小时最多写一次，省 KV write 额度。
  if (env.KV && Date.now() - (qqCbLastWriteAt[kvKey] || 0) >= 3600 * 1000) {
    qqCbLastWriteAt[kvKey] = Date.now();
    try {
      await env.KV.put(kvKey, JSON.stringify({
        t: Date.now(),
        ua: request.headers.get("user-agent"),
        appid: request.headers.get("x-bot-appid"),
        raw: raw.slice(0, 2000),
      }));
    } catch {}
  }
  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    return new Response("bad request", { status: 400 });
  }
  // 回调地址验证
  if (body.op === 13) {
    const d = body.d || {};
    try {
      const signature = await signValidation(String(d.event_ts || ""), String(d.plain_token || ""), appSecret);
      return new Response(JSON.stringify({ plain_token: d.plain_token, signature }), {
        headers: { "Content-Type": "application/json" },
      });
    } catch (err) {
      return new Response(JSON.stringify({ error: String((err && err.message) || err) }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  }
  // 事件推送：收到即确认，不处理具体内容
  return new Response("ok");
}

async function sendQq(env, title, content, bot) {
  const b = bot || {};
  const appId = b.appId || env.QQ_APP_ID;
  const appSecret = b.appSecret || env.QQ_APP_SECRET;
  const targetType = b.targetType || env.TARGET_TYPE;
  const targetId = b.targetId || env.TARGET_ID;
  if (!targetId || String(targetId).includes("PLACEHOLDER")) throw new Error("缺少 TARGET_ID（目标 openid / 群 openid 未配置）");
  let text = content ? (title ? title + "\n" + content : content) : title;
  if (text.length > 1900) text = text.slice(0, 1900) + "\n...(已截断)";
  const token = await getAccessToken(env, appId, appSecret);
  const target = targetType === "group"
    ? "https://api.bot.qq.com/v2/groups/" + targetId + "/messages"
    : "https://api.bot.qq.com/v2/users/" + targetId + "/messages";
  const res = await fetch(target, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": "QQBot " + token },
    body: JSON.stringify({
      content: text,
      msg_type: 0,
      msg_seq: Math.floor(Math.random() * 1000000),
    }),
  });
  return res;
}

// 微信测试号（mp.weixin.qq.com 接口测试号）模板消息
// 需要的绑定：WX_TPL_APPID / WX_TPL_SECRET / WX_TPL_ID / WX_TPL_OPENID
// token 缓存：KV 优先（wxtpl_token，TTL 约 115 分钟），KV 不可用时退回内存
const wxTplTokenMem = {}; // 按 appid 分开缓存，换测试号/多渠道不串 token

async function getWxTplToken(env, appId, appSecret, force) {
  const cacheKey = "wxtpl_token:" + appId;
  if (!force) {
    const mem = wxTplTokenMem[appId];
    if (mem && mem.token && Date.now() < mem.exp) return mem.token;
    if (env.KV) {
      try {
        const v = await env.KV.get(cacheKey);
        if (v) {
          const o = JSON.parse(v);
          if (o.token && Date.now() < o.exp) return o.token;
        }
      } catch {}
    }
  }
  const res = await fetch(
    "https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=" +
      encodeURIComponent(appId) + "&secret=" + encodeURIComponent(appSecret)
  );
  const data = await res.json();
  if (!data.access_token) throw new Error("获取微信 access_token 失败: " + JSON.stringify(data));
  const ttl = Math.max(300, Number(data.expires_in || 7200) - 300);
  wxTplTokenMem[appId] = { token: data.access_token, exp: Date.now() + ttl * 1000 };
  if (env.KV) {
    try {
      await env.KV.put(cacheKey, JSON.stringify({ token: data.access_token, exp: wxTplTokenMem[appId].exp }), { expirationTtl: ttl });
    } catch {}
  }
  return data.access_token;
}

// 微信 2023-05-04 起对模板消息做了阉割：自动去掉首行(first)、尾部备注(remark)、emoji，
// 中间字段每个最多 20 个字且不支持换行。所以模板卡片只能放「摘要」；想整段原文直接进微信
// 只能走客服消息（明文聊天消息，2048 字节、多行、emoji 都保留；需 48h 内有互动，超时返回 45015）。
function wxTokenRetry(env, appId, appSecret, sendFn) {
  return (async () => {
    let token = await getWxTplToken(env, appId, appSecret, false);
    let r = await sendFn(token);
    // 40001 token 失效 / 42001 token 过期 → 强制刷新后重试一次
    if (r && [40001, 42001, 40014, 41001].includes(r.errcode)) {
      token = await getWxTplToken(env, appId, appSecret, true);
      r = await sendFn(token);
    }
    return r;
  })();
}

function wxErrHint(code) {
  const hints = {
    45015: "客服消息超出48小时互动窗口：在微信里给测试号发一条消息，或改走模板卡片（via=template）",
    43004: "接收者未关注测试号：先扫码关注测试号再发",
    40003: "openid 不对：填关注测试号后页面显示的 openid",
    40037: "template_id 不对：填测试号页面模板列表里的模板ID",
    47003: "模板字段对不上：测试号模板内容须含 {{keyword1.DATA}} 和 {{keyword2.DATA}}",
    40125: "AppSecret 不对：核对测试号 Secret",
    40013: "AppID 不对：核对测试号 AppID",
    40164: "调用 IP 不在白名单：测试号一般不用，正式号去公众平台加白名单",
    43101: "用户未订阅/拒绝接收模板消息",
  };
  return hints[code] || "";
}
// 模板卡片摘要：去 emoji / 变体符号，换行压成空格，截 20 字以内（微信硬限制）
function wxSummary(text, max) {
  const lim = max || 20;
  let s = String(text || "")
    .replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}\u{20E3}]/gu, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!s) return "-";
  const chars = Array.from(s);
  return chars.length > lim ? chars.slice(0, lim - 1).join("") + "…" : s;
}

// 模板卡片正文：微信客户端只显示很短一段（2026-12-27 实测：keyword1 塞 1800 字全文，
// 用户手机端看到「还是不能直接显示」）→ 模板卡片只放 20 字摘要，全文放 /m/<id> 详情页，
// 模板消息的 url 字段指向详情页，点卡片即可看全文。
function randomId(n) {
  const len = n || 12;
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  const abc = "abcdefghijklmnopqrstuvwxyz0123456789";
  let s = "";
  for (let i = 0; i < len; i++) s += abc[bytes[i] % abc.length];
  return s;
}

// ===== D1 存储（消息记录 + 操作日志）=====
// 绑定名固定 DB。表首次使用自动建（CREATE IF NOT EXISTS），部署时只需绑 D1，不用手动跑 SQL；
// 手动建表 SQL 见部署说明，效果一样。
let d1Ready = null;
async function ensureD1(env) {
  if (!env.DB) return false;
  if (!d1Ready) {
    d1Ready = (async () => {
      await env.DB.batch([
        env.DB.prepare("CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, t INTEGER NOT NULL, route TEXT, title TEXT, content TEXT, time TEXT, record TEXT NOT NULL)"),
        env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_messages_t ON messages(t DESC)"),
        env.DB.prepare("CREATE TABLE IF NOT EXISTS op_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, action TEXT, detail TEXT)"),
        env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_op_logs_t ON op_logs(t DESC)"),
      ]);
      return true;
    })().catch((e) => { d1Ready = null; throw e; });
  }
  return d1Ready;
}
// 清理超限/过期消息：D1 一句 DELETE 搞定，不再 KV list 全量扫描。
async function pruneMsgArchive(env) {
  try {
    if (await ensureD1(env)) {
      const cutoff = Date.now() - 2592000 * 1000; // 30 天
      await env.DB.batch([
        env.DB.prepare("DELETE FROM messages WHERE t < ?").bind(cutoff),
        env.DB.prepare("DELETE FROM messages WHERE id NOT IN (SELECT id FROM messages ORDER BY t DESC LIMIT ?)").bind(MSG_ARCHIVE_LIMIT),
      ]);
      return;
    }
  } catch {}
  if (!env.KV) return;
  try {
    let keys = [], cursor;
    do {
      const l = await env.KV.list({ prefix: "msg:", cursor, limit: 1000 });
      keys = keys.concat(l.keys || []);
      cursor = l.list_complete === false ? l.cursor : null;
    } while (cursor);
    if (keys.length <= MSG_ARCHIVE_LIMIT) return;
    keys.sort((a, b) => ((a.metadata && a.metadata.t) || 0) - ((b.metadata && b.metadata.t) || 0));
    const excess = keys.slice(0, keys.length - MSG_ARCHIVE_LIMIT);
    await Promise.all(excess.map(k => env.KV.delete(k.name).catch(() => {})));
  } catch {}
}
// 存档一条消息全文（保留 30 天、最多 3000 条），随后后台清理，不拖慢投递。
// 有 D1 写 D1（1 行写）；D1 写失败或未绑 DB 时退回 KV msg:<id>，不丢记录。
let lastPruneAt = 0;
async function archiveMsg(env, mid, record) {
  let stored = false;
  try {
    if (await ensureD1(env)) {
      await env.DB.prepare(
        "INSERT OR REPLACE INTO messages (id, t, route, title, content, time, record) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).bind(mid, record.t || Date.now(), record.route || "", record.title || "", record.content || "",
        record.time || "", JSON.stringify(record)).run();
      stored = true;
    }
  } catch {}
  if (!stored) {
    if (!env.KV) return;
    try {
      await env.KV.put("msg:" + mid, JSON.stringify(record),
        { expirationTtl: 2592000, metadata: { t: record.t, route: record.route, title: record.title } });
    } catch { return; }
  }
  if (Date.now() - lastPruneAt < 3600 * 1000) return;
  lastPruneAt = Date.now();
  const p = pruneMsgArchive(env);
  if (env.__ctx && env.__ctx.waitUntil) env.__ctx.waitUntil(p); else await p;
}
// 读一条消息存档：先 D1，再 KV（兼容升级前的旧记录/旧全文链接）
async function readMsgRecord(env, id) {
  try {
    if (await ensureD1(env)) {
      const row = await env.DB.prepare("SELECT record FROM messages WHERE id = ?").bind(id).first();
      if (row && row.record) return JSON.parse(row.record);
    }
  } catch {}
  if (env.KV) {
    try { const v = await env.KV.get("msg:" + id); if (v) return JSON.parse(v); } catch {}
  }
  return null;
}
async function deleteMsgRecord(env, id) {
  try {
    if (await ensureD1(env))
      await env.DB.prepare("DELETE FROM messages WHERE id = ?").bind(id).run();
  } catch {}
  if (env.KV) { try { await env.KV.delete("msg:" + id); } catch {} }
}
// 操作日志写 D1（上限 200 条）；未绑 DB / 写失败退回 KV op_log 数组
async function appendOpLogD1(env, action, detail) {
  if (!(await ensureD1(env))) return false;
  await env.DB.batch([
    env.DB.prepare("INSERT INTO op_logs (t, action, detail) VALUES (?, ?, ?)")
      .bind(Date.now(), String(action || "").slice(0, 40), String(detail || "").slice(0, 300)),
    env.DB.prepare("DELETE FROM op_logs WHERE id NOT IN (SELECT id FROM op_logs ORDER BY t DESC, id DESC LIMIT 200)"),
  ]);
  return true;
}
async function readOpLogs(env) {
  try {
    if (await ensureD1(env)) {
      const r = await env.DB.prepare("SELECT t, action, detail FROM op_logs ORDER BY t DESC, id DESC LIMIT 200").all();
      const rows = (r && r.results) || [];
      if (rows.length) return rows;
    }
  } catch {}
  if (env.KV) {
    try {
      const v = await env.KV.get("op_log");
      const list = v ? JSON.parse(v) : [];
      if (Array.isArray(list)) return list;
    } catch {}
  }
  return [];
}

function escapeHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// 微信卡片点进来的全文页：/m/<id>（KV 里 msg:<id> 存 JSON）
function renderMsgPage(msg) {
  const title = escapeHtml(msg.title || "通知");
  const content = escapeHtml(msg.content || "");
  const time = escapeHtml(msg.time || "");
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>${title}</title>
${FAVICON_LINKS}
<script>document.documentElement.setAttribute('data-theme','light');</script>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 18px 16px 40px; font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Helvetica Neue", Arial, sans-serif; background: radial-gradient(700px 360px at 85% -10%,rgba(34,211,238,.16),transparent 60%),#050a14; color:#e6f4ff; -webkit-text-size-adjust: 100%; }
  .card { max-width: 680px; margin: 0 auto; background: rgba(13,25,45,.78); border:1px solid rgba(56,189,248,.28); border-radius: 16px; padding: 20px 18px; box-shadow: 0 18px 44px -22px rgba(0,0,0,.9),0 0 32px -18px rgba(34,211,238,.55); }
  h1 { margin: 0 0 6px; font-size: 19px; line-height: 1.4; font-weight: 700; word-break: break-word; }
  .time { margin: 0 0 14px; font-size: 12px; color:#7fa3c4; }
  .content { margin: 0; font-size: 16px; line-height: 1.75; white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere; }
  .foot { max-width: 680px; margin: 14px auto 0; text-align: center; font-size: 12px; color:#557696; }
  [data-theme="light"] body { background: radial-gradient(700px 360px at 85% -10%,rgba(34,211,238,.3),transparent 60%),linear-gradient(rgba(2,132,199,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(2,132,199,.06) 1px,transparent 1px),#eaf4fc; background-size:auto,36px 36px,36px 36px,auto; color:#0b2239; }
  [data-theme="light"] .card { background: rgba(255,255,255,.84); border-color:rgba(2,132,199,.28); box-shadow: 0 18px 44px -24px rgba(2,80,140,.5),0 0 32px -18px rgba(14,165,233,.5); }
  [data-theme="light"] .time { color:#527b9c; }
  [data-theme="light"] .foot { color:#7ea6c4; }
</style>
<style>/* v11 亮色 */:root{color-scheme:light}body{background:radial-gradient(700px 360px at 85% -10%,rgba(56,189,248,.35),transparent 60%),linear-gradient(rgba(7,89,133,.07) 1px,transparent 1px),linear-gradient(90deg,rgba(7,89,133,.07) 1px,transparent 1px),#e8f2fb!important;background-size:auto,36px 36px,36px 36px,auto!important;color:#0a1f33!important}.card{background:#fff!important;border:1.5px solid rgba(7,89,133,.3)!important;box-shadow:0 18px 44px -24px rgba(8,47,73,.5)!important}.time{color:#3d607c!important}.foot{color:#527691!important}</style>
<style id="ink-gold-theme">
/* v25 墨绿米白 · 鎏金新中式 */
:root{color-scheme:light}
body{background:radial-gradient(900px 480px at 85% -10%,rgba(185,138,47,.16),transparent 60%),radial-gradient(700px 420px at -10% 30%,rgba(47,125,95,.12),transparent 60%),#f6f1e7!important;color:#1c2b24!important;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans SC",sans-serif!important}
.card{background:#fffdf8!important;border:1px solid #e2d9c6!important;border-top:3px solid #b98a2f!important;border-radius:18px!important;box-shadow:0 1px 2px rgba(20,35,29,.05),0 18px 44px -16px rgba(20,35,29,.3)!important}
h1{font-family:"Songti SC","STSong","Noto Serif SC","SimSun",serif!important;letter-spacing:.04em!important;color:#14231d!important}
.time{color:#8a6414!important;letter-spacing:.08em!important}
.content{color:#1c2b24!important}
.foot{color:#9aa79c!important;letter-spacing:.24em!important}
</style>
</head>
<body>
<div class="card">
  <h1>${title}</h1>
  <p class="time">${time}</p>
  <div class="content">${content || "（无正文）"}</div>
</div>
<div class="foot">webhook.example.com</div>
</body>
</html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
}

// 客服消息（明文文本，支持换行/emoji/长文；48h 互动窗口内可用，否则 45015）
async function sendWxCustom(env, payload) {
  const appId = env.WX_TPL_APPID;
  const appSecret = env.WX_TPL_SECRET;
  const openid = payload.to || env.WX_TPL_OPENID;
  const miss = [];
  if (!appId) miss.push("WX_TPL_APPID");
  if (!appSecret) miss.push("WX_TPL_SECRET");
  if (!openid) miss.push("WX_TPL_OPENID");
  if (miss.length) throw new Error("微信测试号未配置：" + miss.join(" / "));
  let text = payload.title ? (payload.content ? payload.title + "\n" + payload.content : payload.title) : (payload.content || "");
  const enc = new TextEncoder();
  if (enc.encode(text).length > 2000) {
    let s = text;
    while (enc.encode(s).length > 1960) s = s.slice(0, Math.floor(s.length * 0.9));
    text = s + "\n…（已截断）";
  }
  const body = { touser: openid, msgtype: "text", text: { content: text } };
  return wxTokenRetry(env, appId, appSecret, async (token) => {
    const res = await fetch("https://api.weixin.qq.com/cgi-bin/message/custom/send?access_token=" + encodeURIComponent(token), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  });
}

async function sendWxTemplate(env, payload) {
  const appId = env.WX_TPL_APPID;
  const appSecret = env.WX_TPL_SECRET;
  const tplId = payload.templateId || env.WX_TPL_ID;
  const openid = payload.to || env.WX_TPL_OPENID;
  const miss = [];
  if (!appId) miss.push("WX_TPL_APPID");
  if (!appSecret) miss.push("WX_TPL_SECRET");
  if (!tplId) miss.push("WX_TPL_ID");
  if (!openid) miss.push("WX_TPL_OPENID");
  if (miss.length) throw new Error("微信测试号未配置：" + miss.join(" / "));
  // 模板：{{first.DATA}} 内容:{{keyword1.DATA}} 时间:{{keyword2.DATA}} {{remark.DATA}}
  // 微信会去掉 first / remark；keyword1 在客户端只显示很短一段（实测长文被裁），
  // 所以这里只放 20 字摘要，全文靠 url 指向的 /m/<id> 详情页（点卡片打开）。
  const now = new Date(Date.now() + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19);
  const defaults = {
    first: { value: wxSummary(payload.title, 20) },
    keyword1: { value: wxSummary(payload.content || payload.title, 20) },
    keyword2: { value: now },
    remark: { value: "webhook.example.com" },
  };
  // 调用方自带 data 时逐字段覆盖，缺的字段用默认值补上，避免消息显示不全
  const custom = payload.data && typeof payload.data === "object" ? payload.data : null;
  const data = custom ? Object.assign({}, defaults, custom) : defaults;
  for (const k of Object.keys(data)) {
    if (data[k] == null) delete data[k];
    else if (typeof data[k] !== "object") data[k] = { value: String(data[k]) };
    else if (data[k].value != null) data[k] = { ...data[k], value: String(data[k].value) };
  }
  const body = { touser: openid, template_id: tplId, data };
  if (payload.url) body.url = String(payload.url);
  return wxTokenRetry(env, appId, appSecret, async (token) => {
    const res = await fetch("https://api.weixin.qq.com/cgi-bin/message/template/send?access_token=" + encodeURIComponent(token), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  });
}

function parseFlexiblePayload(raw, defaultTitle) {
  let title = "";
  let content = "";
  try {
    const data = JSON.parse(raw);
    if (typeof data === "string") {
      content = data;
    } else if (data && typeof data === "object") {
      title = String(data.title || data.subject || "");
      content = String(data.content || data.body || data.msg || data.message || data.text || "");
      if (!title && !content) content = raw;
    }
  } catch {
    content = raw;
  }
  if (defaultTitle) title = title ? defaultTitle + " " + title : defaultTitle;
  return { title, content };
}

// NAS 系统通知 Webhook（系统通知 → 通知设置 → 新增 Webhook 机器人 → 其他机器人）
// 通用格式：{"eventId","providerType","providerId","eventType","occurredAtMs","level","title","body","data"}
// 同时兼容误选成 企业微信/钉钉（msgtype）或 飞书（msg_type）时的 payload
function parseFnosPayload(raw) {
  let d;
  try { d = JSON.parse(raw); } catch { return { title: "【NAS】系统通知", body: raw }; }
  if (!d || typeof d !== "object") return { title: "【NAS】系统通知", body: raw };
  const s = (o, ...ks) => { for (const k of ks) { if (o && typeof o[k] === "string" && o[k]) return o[k]; } return ""; };
  // 1) fnOS 通用格式
  if (d.eventId !== undefined || d.body !== undefined || d.title !== undefined || d.level !== undefined) {
    const level = String(d.level || "").toLowerCase();
    const tag = level && level !== "normal" ? "[" + level + "] " : "";
    let body = s(d, "body", "content", "message");
    if (!body && d.data) body = typeof d.data === "string" ? d.data : JSON.stringify(d.data);
    return { title: "【NAS】" + tag + (s(d, "title", "subject") || "系统通知"), body };
  }
  // 2) 企业微信 / 钉钉格式：{msgtype:"text"|"markdown", text|markdown:{content,title}}
  if (d.msgtype) {
    const t = d.text || d.markdown || {};
    return { title: "【NAS】" + (s(t, "title") || "系统通知"), body: s(t, "content", "text") };
  }
  // 3) 飞书格式：{msg_type:"text", content:{text}} 或 content 为 JSON 字符串
  if (d.msg_type) {
    let c = d.content;
    if (typeof c === "string") { try { c = JSON.parse(c); } catch {} }
    const body = (c && typeof c === "object") ? (s(c, "text") || JSON.stringify(c)) : String(c || "");
    return { title: "【NAS】" + (s(d, "title") || "系统通知"), body };
  }
  // 4) 兜底
  return { title: "【NAS】" + (s(d, "title", "subject") || "系统通知"), body: s(d, "body", "content", "message", "text") || raw };
}

// 第二个机器人（QQ机器人2：路由器 / Lucky / OpenWrt / 示例模板2 运维通知）统一推送处理
async function handleSecondBot(request, env, url, defaultTitle) {
  try {
    const raw = await request.text();
    const payload = parseFlexiblePayload(raw, defaultTitle);
    const res = await sendQq(env, payload.title, payload.content, {
      appId: env.QQ2_APP_ID,
      appSecret: env.QQ2_APP_SECRET,
      targetType: url.searchParams.get("type") || env.QQ2_TARGET_TYPE || "user",
      targetId: url.searchParams.get("id") || env.QQ2_TARGET_ID,
    });
    const result = await res.text();
    return new Response(result, { status: res.status, headers: { "Content-Type": "application/json" } });
  } catch (err) {
    return new Response(JSON.stringify({ error: String((err && err.message) || err) }), {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  }
}

// ===== 管理面板（/admin/<PATH_SECRET>）=====
// 单页控制台：状态总览 / 测试发送 / 消息记录 / 入口管理 / 渠道对接。接口在 /admin_api/<PATH_SECRET>/*。
function renderAdminPage(sec) {
  // 源码在 admin_page.html，改完执行 python build_admin.py 重新注入
  const tpl = "<!DOCTYPE html>\n<html lang=\"zh-CN\" data-theme=\"light\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>webhook · 通知转发控制台</title>\n<script>document.documentElement.setAttribute('data-theme','light');</script>\n<style>\n:root{\n  --font:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"PingFang SC\",\"Hiragino Sans GB\",\"Microsoft YaHei\",sans-serif;\n  --mono:ui-monospace,\"SF Mono\",\"JetBrains Mono\",Consolas,monospace;\n  --bg:#faf5ec; --surface:#fffdf8; --surface2:#f3ecdd; --surface3:#eadfc9;\n  --ink:#241c15; --ink2:#4a3f33; --muted:#857463; --faint:#b3a28c;\n  --line:#e4d7bf; --line2:#d3bf9c;\n  --accent:#e4572e; --accent-ink:#fff7ed; --accent-soft:#fdeadd;\n  --ok:#1d7a4f; --ok-soft:#e2f2e7; --warn:#b45309; --warn-soft:#fdf0d7;\n  --bad:#c22f2f; --bad-soft:#fbe7e4; --info:#16697a; --info-soft:#e0f0f2;\n  --hero-bg:#241c15; --hero-ink:#faf5ec; --hero-muted:#c9b8a3;\n  --shadow:0 1px 0 rgba(36,28,21,.04),0 14px 30px -22px rgba(90,60,20,.45);\n  --r:18px; --ease:cubic-bezier(.2,.7,.2,1);\n}\n[data-theme=\"dark\"]{\n  --bg:#17120e; --surface:#221b15; --surface2:#2a2119; --surface3:#362a20;\n  --ink:#f3ead9; --ink2:#d8c8ae; --muted:#a68f72; --faint:#77644e;\n  --line:#3a2e22; --line2:#52402c;\n  --accent:#ff7a45; --accent-ink:#2a1508; --accent-soft:#3d2415;\n  --ok:#4cc38a; --ok-soft:#17301f; --warn:#f5b04c; --warn-soft:#38270d;\n  --bad:#ff7b72; --bad-soft:#3a1a16; --info:#5cc8d7; --info-soft:#123038;\n  --hero-bg:#f3ead9; --hero-ink:#241c15; --hero-muted:#6d5b45;\n  --shadow:0 1px 0 rgba(0,0,0,.3),0 16px 34px -24px rgba(0,0,0,.8);\n}\n*{box-sizing:border-box}\nhtml{scroll-behavior:smooth}\nbody{margin:0;font-family:var(--font);background:var(--bg);color:var(--ink);font-size:14px;line-height:1.55;-webkit-font-smoothing:antialiased}\nbutton,input,select,textarea{font:inherit;color:inherit}\na{color:var(--accent);text-decoration:none}\na:hover{text-decoration:underline}\n.ic{width:16px;height:16px;flex:none;display:inline-block;vertical-align:-3px}\n.mono{font-family:var(--mono);font-size:.92em;word-break:break-all}\n::selection{background:var(--accent-soft)}\n/* ===== 顶栏（原 sidebar 改横排） ===== */\n.app{display:block;min-height:100vh}\n.sidebar{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:18px;padding:12px 22px;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}\n.brand{display:flex;align-items:center;gap:11px;flex:none}\n.brand-mark{width:38px;height:38px;border-radius:50%;display:grid;place-items:center;color:var(--accent-ink);background:var(--accent);box-shadow:0 6px 16px -6px var(--accent)}\n.brand-mark .ic{width:19px;height:19px}\n.brand-name{font-weight:800;font-size:17px;letter-spacing:.01em;line-height:1.15}\n.brand-sub{font-size:11px;color:var(--muted);letter-spacing:.08em}\n.nav{display:flex;gap:4px;margin:0 auto;background:var(--surface2);border:1px solid var(--line);border-radius:99px;padding:4px}\n.nav-label{display:none}\n.nav-item{display:flex;align-items:center;gap:7px;padding:8px 16px;border:0;border-radius:99px;background:transparent;color:var(--ink2);cursor:pointer;font-size:13.5px;font-weight:600;white-space:nowrap;transition:all .18s var(--ease)}\n.nav-item .ic{width:16px;height:16px;opacity:.75}\n.nav-item:hover{color:var(--ink)}\n.nav-item[aria-current=\"page\"]{background:var(--ink);color:var(--bg)}\n.nav-item[aria-current=\"page\"] .ic{opacity:1}\n.nav-item .count{font-size:11px;font-family:var(--mono);background:var(--accent);color:var(--accent-ink);padding:0 7px;border-radius:99px;line-height:1.7}\n.sidebar-foot{display:flex;align-items:center;gap:12px;flex:none;margin-left:auto}\n.nav{margin-left:auto}\n.side-status{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted)}\n.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px var(--ok-soft);flex:none}\n.dot.warn{background:var(--warn);box-shadow:0 0 0 3px var(--warn-soft)}\n.dot.bad{background:var(--bad);box-shadow:0 0 0 3px var(--bad-soft)}\n.dot.idle{background:var(--faint);box-shadow:0 0 0 3px var(--surface2)}\n.icon-btn{display:inline-grid;place-items:center;width:36px;height:36px;border-radius:50%;border:1px solid var(--line);background:var(--surface);color:var(--ink2);cursor:pointer;transition:all .15s}\n.icon-btn:hover{border-color:var(--line2);color:var(--ink);transform:translateY(-1px)}\n.icon-btn .ic{width:17px;height:17px}\n/* ===== 主区 ===== */\n.main{display:block}\n.topbar{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;max-width:1100px;margin:0 auto;padding:34px 24px 6px}\n.topbar h1{margin:0;font-size:30px;font-weight:800;letter-spacing:-.02em;line-height:1.15}\n.topbar p{margin:5px 0 0;font-size:13.5px;color:var(--muted)}\n.content{max-width:1100px;margin:0 auto;padding:18px 24px 70px}\n.panel{display:flex;flex-direction:column;gap:16px;animation:up .3s var(--ease)}\n.panel[hidden]{display:none}\n@keyframes up{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}\n.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:20px 22px;min-width:0}\n.card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;flex-wrap:wrap}\n.card-title{display:flex;align-items:center;gap:8px;font-size:15px;font-weight:750}\n.card-title .ic{color:var(--accent)}\n.card-sub{font-size:12px;color:var(--muted)}\n/* hero 深色块 */\n.hero{display:flex;align-items:center;justify-content:space-between;gap:20px;flex-wrap:wrap;padding:26px 28px;border-radius:24px;background:var(--hero-bg);color:var(--hero-ink);box-shadow:var(--shadow)}\n.hero-main{display:flex;align-items:center;gap:16px;min-width:0}\n.pulse{position:relative;width:48px;height:48px;border-radius:50%;display:grid;place-items:center;background:var(--accent);color:var(--accent-ink);flex:none}\n.pulse.warn{background:var(--warn);color:#fff}\n.pulse .ic{width:23px;height:23px}\n.pulse::before{content:\"\";position:absolute;inset:0;border-radius:50%;border:1.5px solid var(--accent);animation:ping 2.6s var(--ease) infinite}\n@keyframes ping{0%{transform:scale(1);opacity:.5}80%,100%{transform:scale(1.45);opacity:0}}\n.hero h2{margin:0;font-size:20px;font-weight:800;letter-spacing:-.01em}\n.hero p{margin:3px 0 0;font-size:13px;color:var(--hero-muted)}\n.hero-chips{display:flex;gap:8px;flex-wrap:wrap}\n.chip{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-family:var(--mono);color:var(--hero-ink);border:1px solid color-mix(in srgb,var(--hero-ink) 28%,transparent);padding:5px 12px;border-radius:99px;max-width:100%}\n/* stats */\n.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}\n.stat{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:16px 18px;display:flex;flex-direction:column;gap:5px;min-width:0}\n.stat-top{display:flex;align-items:center;justify-content:space-between;gap:8px}\n.stat-label{font-size:12px;color:var(--muted);font-weight:600;letter-spacing:.04em}\n.stat-icon{width:30px;height:30px;border-radius:10px;display:grid;place-items:center;background:var(--accent-soft);color:var(--accent)}\n.stat-icon .ic{width:16px;height:16px}\n.stat-value{font-size:21px;font-weight:800;letter-spacing:-.01em;line-height:1.25;word-break:break-word}\n.stat-foot{font-size:12px;color:var(--muted);word-break:break-word}\n.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:16px}\n.grid-main{display:grid;grid-template-columns:1.15fr .85fr;gap:16px;align-items:start}\n/* pills / badges */\n.pill{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;font-weight:700;padding:2px 10px;border-radius:99px;line-height:1.8}\n.pill.ok{background:var(--ok-soft);color:var(--ok)}\n.pill.warn{background:var(--warn-soft);color:var(--warn)}\n.pill.bad{background:var(--bad-soft);color:var(--bad)}\n.pill.info{background:var(--info-soft);color:var(--info)}\n.pill.neutral{background:var(--surface2);color:var(--muted)}\n.badge-route{font-family:var(--mono);font-size:11.5px;font-weight:700;background:var(--ink);color:var(--bg);padding:2px 9px;border-radius:7px}\n/* 配置网格 */\n.conf-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px}\n.conf{display:flex;align-items:center;justify-content:space-between;gap:10px;background:var(--surface2);border:1px solid var(--line);border-radius:13px;padding:11px 14px;min-width:0}\n.conf-k{font-family:var(--mono);font-size:12px;color:var(--ink2);word-break:break-all}\n.conf-v{flex:none}\n/* 入口列表 */\n.ep-list{display:flex;flex-direction:column}\n.ep{display:flex;align-items:center;gap:12px;padding:11px 6px;border-bottom:1px dashed var(--line);min-width:0}\n.ep:last-child{border-bottom:0}\n.ep-method{font-family:var(--mono);font-size:11px;font-weight:800;letter-spacing:.05em;padding:3px 8px;border-radius:7px;background:var(--info-soft);color:var(--info);flex:none;min-width:52px;text-align:center}\n.ep-url{font-family:var(--mono);font-size:12.5px;word-break:break-all;flex:1;min-width:0}\n.ep-note{font-size:12px;color:var(--muted);flex:none;max-width:38%;text-align:right}\n.ep .icon-btn{width:30px;height:30px;flex:none}\n/* 表单 */\n.form-grid{display:flex;flex-direction:column;gap:16px}\n.field{display:flex;flex-direction:column;gap:7px}\n.field label{font-size:13px;font-weight:700}\n.hint{font-size:12px;color:var(--muted)}\n.input{width:100%;background:var(--surface2);border:1px solid var(--line);border-radius:13px;padding:11px 14px;font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s;appearance:none}\n.input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft);background:var(--surface)}\ntextarea.input{resize:vertical;min-height:110px;line-height:1.6}\n.select-wrap{position:relative}\n.select-wrap svg{position:absolute;right:13px;top:50%;transform:translateY(-50%);width:16px;height:16px;color:var(--muted);pointer-events:none}\nselect.input{padding-right:38px;cursor:pointer}\n.seg{display:inline-flex;gap:3px;background:var(--surface2);border:1px solid var(--line);border-radius:99px;padding:3px;flex-wrap:wrap}\n.seg button{border:0;background:transparent;padding:7px 15px;border-radius:99px;font-size:13px;font-weight:600;color:var(--ink2);cursor:pointer;transition:all .15s;font-family:var(--mono)}\n.seg button:hover{color:var(--ink)}\n.seg button[aria-pressed=\"true\"]{background:var(--accent);color:var(--accent-ink)}\n.send-bar{display:flex;align-items:center;gap:14px;flex-wrap:wrap}\n.btn{display:inline-flex;align-items:center;gap:7px;padding:10px 18px;border-radius:99px;border:1px solid var(--line2);background:var(--surface);color:var(--ink);font-size:13.5px;font-weight:700;cursor:pointer;transition:all .15s var(--ease)}\n.btn:hover{transform:translateY(-1px);border-color:var(--ink2)}\n.btn:disabled{opacity:.55;cursor:wait;transform:none}\n.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink);padding:11px 26px;font-size:14.5px;box-shadow:0 8px 18px -8px var(--accent)}\n.btn.primary:hover{filter:brightness(1.06)}\n.btn.ghost{background:transparent}\n.btn.sm{padding:7px 14px;font-size:12.5px}\n.btn.danger{color:var(--bad);border-color:var(--bad-soft);background:var(--bad-soft)}\n.btn.danger-solid{background:var(--bad);border-color:var(--bad);color:#fff}\n.toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap}\n.search-box{position:relative}\n.search-box svg{position:absolute;left:12px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--faint);pointer-events:none}\n.search-box .input{padding:9px 14px 9px 35px;border-radius:99px}\n/* 响应 / 代码 */\n.code{background:var(--hero-bg);color:var(--hero-ink);border-radius:14px;padding:15px 17px;font-family:var(--mono);font-size:12.5px;line-height:1.65;overflow:auto;white-space:pre-wrap;word-break:break-word;margin:0;max-height:480px}\n.resp-empty{display:flex;flex-direction:column;align-items:center;gap:10px;text-align:center;color:var(--muted);font-size:13px;padding:38px 16px;border:1.5px dashed var(--line2);border-radius:14px}\n.resp-empty .ic{width:26px;height:26px;color:var(--faint)}\n.resp-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:11px}\n.spinner{width:15px;height:15px;border-radius:50%;border:2px solid var(--line2);border-top-color:var(--accent);animation:spin .7s linear infinite;display:inline-block;vertical-align:-3px}\n@keyframes spin{to{transform:rotate(360deg)}}\n/* 推送/回调块 */\n.push,.cb-block{display:flex;flex-direction:column;gap:7px}\n.push-top{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.push-url{font-family:var(--mono);font-size:12px;word-break:break-all}\n.kvline{font-size:12.5px;color:var(--ink2);word-break:break-word}\n.raw{margin-top:4px}\n.empty{color:var(--muted);font-size:13px;padding:22px 8px;text-align:center}\n/* 消息列表 */\n.msg-list{display:flex;flex-direction:column}\n.msg{display:flex;align-items:center;gap:14px;padding:13px 6px;border-bottom:1px dashed var(--line);min-width:0}\n.msg:last-child{border-bottom:0}\n.msg-main{flex:1;min-width:0;display:flex;flex-direction:column;gap:3px}\n.msg-title{font-weight:700;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.msg-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px;color:var(--muted)}\n.msg-actions{display:flex;gap:7px;flex:none;flex-wrap:wrap}\n.msg-check{width:17px;height:17px;flex:none;cursor:pointer;accent-color:var(--accent)}\n/* KV 表格 */\n.tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px}\n.kv-tbl{width:100%;border-collapse:collapse;font-size:13px;min-width:520px}\n.kv-tbl th{text-align:left;font-size:11.5px;letter-spacing:.06em;color:var(--muted);background:var(--surface2);padding:10px 14px;font-weight:700}\n.kv-tbl td{padding:11px 14px;border-top:1px solid var(--line);vertical-align:middle}\n.kv-key{font-family:var(--mono);font-size:12.5px;word-break:break-all}\n/* 骨架 */\n.skel{border-radius:8px;background:linear-gradient(90deg,var(--surface2) 25%,var(--surface3) 50%,var(--surface2) 75%);background-size:200% 100%;animation:shim 1.4s infinite;margin-bottom:9px}\n@keyframes shim{to{background-position:-200% 0}}\n.dim{opacity:.45;pointer-events:none}\n/* 抽屉 */\n.scrim{position:fixed;inset:0;background:rgba(24,16,8,.45);backdrop-filter:blur(3px);opacity:0;pointer-events:none;transition:opacity .25s;z-index:50}\n.scrim.open{opacity:1;pointer-events:auto}\n.drawer{position:fixed;top:0;right:0;height:100dvh;width:min(520px,94vw);background:var(--surface);z-index:60;transform:translateX(105%);transition:transform .32s var(--ease);display:flex;flex-direction:column;box-shadow:-24px 0 50px -30px rgba(0,0,0,.5);border-left:1px solid var(--line)}\n.drawer.open{transform:none}\n.drawer-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:18px 20px;border-bottom:1px solid var(--line)}\n.drawer-head h3{margin:0;font-size:15px;font-family:var(--mono);word-break:break-all}\n.drawer-body{flex:1;overflow:auto;padding:18px 20px;display:flex;flex-direction:column;gap:12px}\n.drawer-foot{display:flex;gap:10px;padding:16px 20px;border-top:1px solid var(--line);flex-wrap:wrap}\n/* 弹窗 */\n.modal{position:fixed;inset:0;z-index:70;display:grid;place-items:center;padding:20px;background:rgba(24,16,8,.45);backdrop-filter:blur(3px);opacity:0;pointer-events:none;transition:opacity .22s}\n.modal.open{opacity:1;pointer-events:auto}\n.modal-card{background:var(--surface);border:1px solid var(--line);border-radius:22px;padding:26px;width:min(400px,100%);box-shadow:var(--shadow);transform:translateY(10px) scale(.98);transition:transform .25s var(--ease)}\n.modal.open .modal-card{transform:none}\n.modal-icon{width:46px;height:46px;border-radius:50%;display:grid;place-items:center;background:var(--bad-soft);color:var(--bad);margin-bottom:14px}\n.modal-icon .ic{width:21px;height:21px}\n.modal-card h3{margin:0 0 6px;font-size:17px}\n.modal-card p{margin:0;color:var(--muted);font-size:13.5px;word-break:break-all}\n.modal-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:22px}\n.modal-icon.warn{background:#fef3c7!important;color:#b45309!important}\n.modal-card{border-radius:20px!important}\n.modal-actions .btn{min-width:104px;justify-content:center;padding:11px 20px}\n@media(max-width:480px){.modal{padding:14px}.modal-card{padding:22px 18px}.modal-actions{flex-direction:column-reverse}.modal-actions .btn{width:100%}}\n/* toast */\n.toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,16px);z-index:80;background:var(--ink);color:var(--bg);font-size:13.5px;font-weight:600;padding:11px 20px;border-radius:99px;box-shadow:0 16px 34px -14px rgba(0,0,0,.5);opacity:0;pointer-events:none;transition:all .28s var(--ease);max-width:92vw;text-align:center}\n.toast.show{opacity:1;transform:translate(-50%,0)}\n.toast.ok{background:var(--ok);color:#fff}\n.toast.bad{background:var(--bad);color:#fff}\n/* ===== 手机 ===== */\n@media (max-width:860px){\n  .stats{grid-template-columns:1fr 1fr}\n  .grid-2,.grid-main{grid-template-columns:1fr}\n  .side-status span:last-child{display:none}\n  .brand-sub{display:none}\n}\n@media (max-width:680px){\n  .sidebar{padding:10px 14px;gap:10px}\n  .nav{position:fixed;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:40;margin:0;justify-content:space-between;background:color-mix(in srgb,var(--surface) 92%,transparent);backdrop-filter:blur(14px);box-shadow:0 18px 38px -18px rgba(0,0,0,.45);padding:5px}\n  .nav-item{flex:1;justify-content:center;padding:10px 4px;font-size:12.5px;gap:5px}\n  .nav-item .ic{display:none}\n  .topbar{padding:24px 16px 2px}\n  .topbar h1{font-size:25px}\n  .content{padding:14px 14px 110px}\n  .card{padding:17px 16px}\n  .hero{padding:21px 19px;border-radius:20px}\n  .ep-note{display:none}\n  .msg{flex-wrap:wrap}\n  .toast{bottom:96px}\n}\ndetails.raw summary{cursor:pointer;font-size:12.5px;color:var(--muted);font-weight:600;padding:4px 0}\ndetails.raw .code{margin-top:8px}\n.stat-foot{display:flex;align-items:center;gap:7px;flex-wrap:wrap}\n.pill .ic{width:12px;height:12px}\n\n/* ===== 入口管理 / 渠道对接 ===== */\n.route-row{display:flex;gap:10px;align-items:center;padding:13px 2px;border-bottom:1px solid var(--line)}\n.route-row:last-child{border-bottom:0}\n.route-main{flex:1;min-width:0}\n.route-name{font-weight:700;display:flex;gap:8px;align-items:center;flex-wrap:wrap}\n.route-url{font-family:var(--mono);font-size:11.5px;color:var(--muted);word-break:break-all;margin-top:2px}\n.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}\n.form-grid .full{grid-column:1/-1}\n.chan-group{margin-bottom:16px}\n.chan-group h4{margin:0 0 12px;font-size:14px;color:var(--accent)}\n.src-tag{font-size:11px;font-weight:700;padding:1px 8px;border-radius:99px;background:var(--surface2);color:var(--muted)}\n.src-tag.kv{background:var(--accent-soft);color:var(--accent)}\n.src-tag.off{background:var(--bad-soft);color:var(--bad)}\n.route-row.disabled{opacity:.55}\n.deleted-box{margin-top:14px;padding-top:10px;border-top:1px dashed var(--line)}\n.deleted-title{font-size:12px;color:var(--muted);font-weight:600;margin-bottom:2px}\n.deleted-box .route-row{padding:8px 2px;opacity:.65}\n.deleted-box .route-name{font-size:13px}\n.chan-drawer{animation:fadeUp .28s var(--ease);border:1px solid var(--line);border-radius:14px;padding:16px;background:var(--surface2)}\n.chan-drawer h4{margin:0 0 12px;font-size:14px;color:var(--accent)}\n.cb-box{border:1px dashed var(--line2);border-radius:12px;padding:12px 14px;margin:0 0 14px;background:var(--surface)}\n.cb-box b{font-size:13px}.cb-box .route-url{font-size:12px}\n.chan-guide{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:14px 0;background:var(--surface)}\n.chan-guide b{font-size:13px}.chan-guide ol{margin:8px 0 0;padding-left:20px;color:var(--ink2);font-size:13px;line-height:1.75}\n.chan-guide code{font-family:var(--mono);font-size:12px;word-break:break-all}\n.tpl-box{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:14px 0;background:var(--surface)}\n.claw-box{border:1px dashed var(--line2);border-radius:12px;padding:12px 14px;margin:14px 0;background:var(--surface)}\n.claw-box b{font-size:13px}\n.claw-qr{width:220px;height:220px;margin:12px auto;background:#fff;border-radius:10px;padding:8px;box-sizing:border-box}\n.claw-qr svg,.claw-qr img{width:100%;height:100%;display:block}\n.claw-status{text-align:center;color:var(--ink2);font-size:13px;margin:8px 0 0}\n.tpl-box b{font-size:13px}\n.tpl-row{display:grid;grid-template-columns:1fr 1.4fr auto;gap:8px;margin-top:8px;align-items:center}\n@media (max-width:680px){.tpl-row{grid-template-columns:1fr auto}.tpl-row .tpl-id{grid-column:1/-1}}\n@media (max-width:680px){.form-grid{grid-template-columns:1fr}.nav-item{font-size:11.5px;padding:9px 2px;gap:3px}.topbar-actions .btn{padding:8px 12px}}\n</style>\n<style id=\"tech-theme\">\n/* ===== 科技风 v8：深蓝黑 + 霓虹青 + 玻璃拟态 ===== */\n:root,[data-theme=\"dark\"],[data-theme=\"light\"]{\n  --bg:#050a14; --surface:rgba(13,25,45,.72); --surface2:rgba(18,34,60,.66); --surface3:rgba(24,45,78,.7);\n  --ink:#e6f4ff; --ink2:#b9d6f2; --muted:#7fa3c4; --faint:#557696;\n  --line:rgba(56,189,248,.18); --line2:rgba(56,189,248,.38);\n  --accent:#22d3ee; --accent-ink:#03202b; --accent-soft:rgba(34,211,238,.14);\n  --ok:#34d399; --ok-soft:rgba(52,211,153,.14); --warn:#fbbf24; --warn-soft:rgba(251,191,36,.14);\n  --bad:#fb7185; --bad-soft:rgba(251,113,133,.14); --info:#38bdf8; --info-soft:rgba(56,189,248,.14);\n  --hero-bg:linear-gradient(120deg,rgba(8,47,73,.9),rgba(12,20,50,.9)); --hero-ink:#e6f4ff; --hero-muted:#8fc7e8;\n  --shadow:0 0 0 1px rgba(56,189,248,.06),0 18px 40px -24px rgba(0,0,0,.85),0 0 32px -18px rgba(34,211,238,.45);\n  --mono:ui-monospace,\"SF Mono\",\"JetBrains Mono\",Consolas,monospace;\n}\nbody{background:\n  radial-gradient(900px 480px at 85% -10%,rgba(34,211,238,.16),transparent 60%),\n  radial-gradient(800px 420px at -10% 0%,rgba(59,130,246,.14),transparent 58%),\n  linear-gradient(rgba(56,189,248,.045) 1px,transparent 1px),\n  linear-gradient(90deg,rgba(56,189,248,.045) 1px,transparent 1px),\n  var(--bg);\n  background-size:auto,auto,36px 36px,36px 36px,auto;background-attachment:fixed;color:var(--ink)}\n.sidebar{background:rgba(6,14,28,.78);backdrop-filter:blur(16px);border-bottom:1px solid var(--line);box-shadow:0 10px 36px -24px rgba(34,211,238,.55)}\n.brand-mark{background:linear-gradient(135deg,#0891b2,#2563eb);box-shadow:0 0 18px rgba(34,211,238,.55);border-radius:12px}\n.brand-name{letter-spacing:.04em;text-shadow:0 0 14px rgba(34,211,238,.35)}\n.nav{background:rgba(10,22,42,.72);border:1px solid var(--line);box-shadow:inset 0 1px 0 rgba(125,211,252,.12)}\n.nav-item{color:var(--ink2)}\n.nav-item:hover{color:#fff;background:rgba(34,211,238,.1)}\n.nav-item[aria-current=\"page\"]{background:linear-gradient(120deg,rgba(8,145,178,.9),rgba(37,99,235,.9));color:#e0faff;box-shadow:0 0 16px rgba(34,211,238,.45)}\n.nav-item .count{background:var(--accent);color:var(--accent-ink)}\n.topbar h1{letter-spacing:.02em;text-shadow:0 0 18px rgba(56,189,248,.3)}\n.card,.stat,.hero{background:var(--surface);border:1px solid var(--line);backdrop-filter:blur(14px);box-shadow:var(--shadow);border-radius:16px}\n.card:hover,.stat:hover{border-color:var(--line2)}\n.hero{background:var(--hero-bg);border-color:rgba(56,189,248,.35)}\n.stat-value,.hero h2{font-family:var(--mono);letter-spacing:.01em}\n.stat-icon{color:var(--accent);filter:drop-shadow(0 0 6px rgba(34,211,238,.6))}\n.chip{background:rgba(10,25,47,.8);border:1px solid var(--line);color:var(--ink2);font-family:var(--mono)}\n.btn{background:rgba(15,32,58,.85);border:1px solid var(--line);color:var(--ink);border-radius:10px;transition:all .15s}\n.btn:hover{border-color:var(--accent);box-shadow:0 0 12px rgba(34,211,238,.35);color:#fff}\n.btn.primary{background:linear-gradient(120deg,#0891b2,#2563eb);border-color:transparent;color:#e0faff;box-shadow:0 0 18px rgba(34,211,238,.45)}\n.btn.danger{color:var(--bad);border-color:rgba(251,113,133,.4)}\n.btn.danger-solid{background:linear-gradient(120deg,#e11d48,#be123c);color:#fff}\n.input,select.input,textarea.input{background:rgba(6,16,32,.85);border:1px solid var(--line);color:var(--ink);border-radius:10px}\n.input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(34,211,238,.18),0 0 14px rgba(34,211,238,.3)}\n.input::placeholder{color:var(--faint)}\n.pill,.src-tag{background:var(--accent-soft);color:var(--accent);border:1px solid rgba(34,211,238,.3)}\n.pill.ok{background:var(--ok-soft);color:var(--ok);border-color:rgba(52,211,153,.35)}\n.pill.bad{background:var(--bad-soft);color:var(--bad);border-color:rgba(251,113,133,.35)}\n.dot{background:var(--ok);box-shadow:0 0 8px var(--ok)}\n.dot.warn{background:var(--warn);box-shadow:0 0 8px var(--warn)}\n.dot.bad{background:var(--bad);box-shadow:0 0 8px var(--bad)}\n.dot.idle{background:var(--faint);box-shadow:none}\n.pulse{background:rgba(52,211,153,.14);color:var(--ok);box-shadow:0 0 20px rgba(52,211,153,.35)}\n.pulse.warn{background:rgba(251,191,36,.14);color:var(--warn);box-shadow:0 0 20px rgba(251,191,36,.35)}\n.route-row,.ep,.conf,.msg,.cb-block{background:rgba(10,22,42,.55);border:1px solid rgba(56,189,248,.12);border-radius:12px}\n.route-url,.ep-url,.mono,.code{font-family:var(--mono);color:#7dd3fc}\n.chan-drawer,.deleted-box{background:rgba(8,20,40,.66);border:1px solid var(--line);border-radius:14px}\n.drawer,.modal-card{background:rgba(9,19,38,.94);border:1px solid var(--line2);backdrop-filter:blur(18px);box-shadow:0 24px 60px -20px rgba(0,0,0,.9),0 0 36px -16px rgba(34,211,238,.5)}\n.scrim{background:rgba(2,6,16,.66);backdrop-filter:blur(3px)}\n.toast{background:rgba(8,25,47,.94);border:1px solid var(--accent);color:var(--ink);box-shadow:0 0 22px rgba(34,211,238,.45)}\n.code{background:rgba(3,10,22,.9);border:1px solid rgba(56,189,248,.16);color:#a5e3ff}\n.seg{background:rgba(10,22,42,.72);border:1px solid var(--line)}\n.seg button[aria-pressed=\"true\"]{background:linear-gradient(120deg,#0891b2,#2563eb);color:#e0faff;box-shadow:0 0 12px rgba(34,211,238,.4)}\n.skel{background:linear-gradient(90deg,rgba(56,189,248,.08),rgba(56,189,248,.2),rgba(56,189,248,.08))}\n::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:rgba(56,189,248,.3);border-radius:99px}\n@media (max-width:760px){.nav{background:rgba(6,14,28,.92);border:1px solid var(--line2);box-shadow:0 12px 36px -12px rgba(34,211,238,.5)}}\n\n</style>\n<style id=\"tech-theme-light\">\n/* ===== 科技风 v9 亮色：浅蓝白 + 青蓝 + 玻璃白 ===== */\n[data-theme=\"light\"]{color-scheme:light;\n  --bg:#eaf4fc; --surface:rgba(255,255,255,.78); --surface2:rgba(232,244,253,.82); --surface3:rgba(219,234,254,.9);\n  --ink:#0b2239; --ink2:#24506e; --muted:#527b9c; --faint:#8fb0c9;\n  --line:rgba(2,132,199,.2); --line2:rgba(2,132,199,.42);\n  --accent:#0284c7; --accent-ink:#ffffff; --accent-soft:rgba(14,165,233,.13);\n  --ok:#059669; --ok-soft:rgba(5,150,105,.12); --warn:#b45309; --warn-soft:rgba(217,119,6,.13);\n  --bad:#dc2626; --bad-soft:rgba(220,38,38,.1); --info:#0369a1; --info-soft:rgba(2,132,199,.12);\n  --hero-bg:linear-gradient(120deg,rgba(224,242,254,.96),rgba(219,234,254,.92)); --hero-ink:#082f49; --hero-muted:#3d6b8c;\n  --shadow:0 0 0 1px rgba(2,132,199,.05),0 18px 40px -26px rgba(2,80,140,.45),0 0 32px -20px rgba(14,165,233,.55);\n}\n[data-theme=\"dark\"]{color-scheme:dark}\n[data-theme=\"light\"] body{background:\n  radial-gradient(900px 480px at 85% -10%,rgba(34,211,238,.28),transparent 60%),\n  radial-gradient(800px 420px at -10% 0%,rgba(59,130,246,.2),transparent 58%),\n  linear-gradient(rgba(2,132,199,.07) 1px,transparent 1px),\n  linear-gradient(90deg,rgba(2,132,199,.07) 1px,transparent 1px),\n  var(--bg);\n  background-size:auto,auto,36px 36px,36px 36px,auto;background-attachment:fixed;color:var(--ink)}\n[data-theme=\"light\"] .sidebar{background:rgba(255,255,255,.76);box-shadow:0 10px 36px -26px rgba(2,132,199,.65)}\n[data-theme=\"light\"] .brand-name{text-shadow:none}\n[data-theme=\"light\"] .nav{background:rgba(255,255,255,.72);box-shadow:inset 0 1px 0 rgba(255,255,255,.9)}\n[data-theme=\"light\"] .nav-item:hover{color:var(--ink);background:rgba(14,165,233,.13)}\n[data-theme=\"light\"] .nav-item[aria-current=\"page\"]{background:linear-gradient(120deg,#0891b2,#2563eb);color:#fff;box-shadow:0 0 16px rgba(14,165,233,.45)}\n[data-theme=\"light\"] .topbar h1{text-shadow:none}\n[data-theme=\"light\"] .card,[data-theme=\"light\"] .stat{box-shadow:var(--shadow)}\n[data-theme=\"light\"] .hero{border-color:rgba(2,132,199,.3)}\n[data-theme=\"light\"] .stat-icon{filter:drop-shadow(0 0 5px rgba(14,165,233,.45))}\n[data-theme=\"light\"] .chip{background:rgba(255,255,255,.82)}\n[data-theme=\"light\"] .btn{background:rgba(255,255,255,.88)}\n[data-theme=\"light\"] .btn:hover{color:var(--ink);box-shadow:0 0 12px rgba(14,165,233,.35)}\n[data-theme=\"light\"] .btn.primary{color:#fff}\n[data-theme=\"light\"] .input,[data-theme=\"light\"] select.input,[data-theme=\"light\"] textarea.input{background:rgba(255,255,255,.9)}\n[data-theme=\"light\"] .input:focus{box-shadow:0 0 0 3px rgba(14,165,233,.2),0 0 14px rgba(14,165,233,.28)}\n[data-theme=\"light\"] .pill,[data-theme=\"light\"] .src-tag{border-color:rgba(2,132,199,.32)}\n[data-theme=\"light\"] .route-row,[data-theme=\"light\"] .ep,[data-theme=\"light\"] .conf,[data-theme=\"light\"] .msg,[data-theme=\"light\"] .cb-block{background:rgba(255,255,255,.62);border-color:rgba(2,132,199,.15)}\n[data-theme=\"light\"] .route-url,[data-theme=\"light\"] .ep-url,[data-theme=\"light\"] .mono{color:#0369a1}\n[data-theme=\"light\"] .chan-drawer,[data-theme=\"light\"] .deleted-box{background:rgba(240,249,255,.78)}\n[data-theme=\"light\"] .drawer,[data-theme=\"light\"] .modal-card{background:rgba(255,255,255,.95);box-shadow:0 24px 60px -24px rgba(2,80,140,.5),0 0 36px -18px rgba(14,165,233,.5)}\n[data-theme=\"light\"] .scrim,[data-theme=\"light\"] .modal{background:rgba(15,45,75,.36)}\n[data-theme=\"light\"] .toast{background:rgba(255,255,255,.96);color:var(--ink)}\n[data-theme=\"light\"] .code{background:rgba(240,249,255,.92);border-color:rgba(2,132,199,.2);color:#075985}\n[data-theme=\"light\"] .seg{background:rgba(255,255,255,.76)}\n[data-theme=\"light\"] .seg button[aria-pressed=\"true\"]{color:#fff}\n[data-theme=\"light\"] .skel{background:linear-gradient(90deg,rgba(2,132,199,.08),rgba(2,132,199,.2),rgba(2,132,199,.08))}\n[data-theme=\"light\"] ::-webkit-scrollbar-thumb{background:rgba(2,132,199,.35)}\n@media (max-width:760px){[data-theme=\"light\"] .nav{background:rgba(255,255,255,.94);box-shadow:0 12px 36px -14px rgba(2,132,199,.55)}}\n\n/* v10: 亮色顶栏按钮对比度修复 */\n[data-theme=\"light\"] #themeToggle{background:#ffffff;border:1.5px solid rgba(2,132,199,.65);color:#075985;box-shadow:0 4px 14px -6px rgba(2,80,140,.55),inset 0 1px 0 #fff}\n[data-theme=\"light\"] #themeToggle .ic{width:19px;height:19px;stroke-width:2.4}\n[data-theme=\"light\"] #themeToggle:hover{background:#e0f2fe;border-color:#0284c7;color:#0c4a6e;box-shadow:0 6px 18px -6px rgba(2,132,199,.65)}\n[data-theme=\"light\"] #themeToggle:focus-visible{outline:3px solid rgba(14,165,233,.45);outline-offset:2px}\n[data-theme=\"light\"] .topbar-actions .btn.ghost{background:#ffffff;border:1.5px solid rgba(2,132,199,.55);color:#0b3a5c;box-shadow:0 4px 14px -8px rgba(2,80,140,.5)}\n[data-theme=\"light\"] .topbar-actions .btn.ghost:hover{background:#e0f2fe;border-color:#0284c7;color:#082f49}\n[data-theme=\"light\"] .topbar-actions .btn.ghost:focus-visible{outline:3px solid rgba(14,165,233,.45);outline-offset:2px}\n[data-theme=\"light\"] .topbar-actions .btn.ghost .ic{color:#0369a1;stroke-width:2.4}\n</style>\n\n<style id=\"light-only-v11\">\n/* ===== v11 只保留亮色科技风：高对比配色 ===== */\n:root,[data-theme=\"dark\"],[data-theme=\"light\"]{color-scheme:light;\n  --bg:#e8f2fb; --surface:#ffffff; --surface2:#eef6fd; --surface3:#dcecf8;\n  --ink:#0a1f33; --ink2:#1e425f; --muted:#3d607c; --faint:#527691;\n  --line:rgba(7,89,133,.28); --line2:rgba(7,89,133,.55);\n  --accent:#075985; --accent-ink:#ffffff; --accent-soft:#e0f2fe;\n  --ok:#166534; --ok-soft:#dcfce7; --warn:#92400e; --warn-soft:#fef3c7;\n  --bad:#b91c1c; --bad-soft:#fee2e2; --info:#075985; --info-soft:#e0f2fe;\n  --hero-bg:linear-gradient(120deg,#e0f2fe,#dbeafe); --hero-ink:#082f49; --hero-muted:#2c5878;\n  --shadow:0 1px 2px rgba(8,47,73,.08),0 16px 36px -24px rgba(8,47,73,.45);\n}\nbody{background:\n  radial-gradient(900px 480px at 85% -10%,rgba(56,189,248,.35),transparent 60%),\n  radial-gradient(800px 420px at -10% 0%,rgba(59,130,246,.22),transparent 58%),\n  linear-gradient(rgba(7,89,133,.07) 1px,transparent 1px),\n  linear-gradient(90deg,rgba(7,89,133,.07) 1px,transparent 1px),\n  var(--bg)!important;\n  background-size:auto,auto,36px 36px,36px 36px,auto!important;background-attachment:fixed!important;color:var(--ink)!important}\n.sidebar{background:rgba(255,255,255,.92)!important;border-bottom:1.5px solid var(--line)!important;box-shadow:0 10px 30px -24px rgba(8,47,73,.6)!important}\n.brand-mark{background:linear-gradient(135deg,#075985,#1d4ed8)!important;color:#fff!important;box-shadow:0 6px 16px -6px rgba(7,89,133,.7)!important}\n.brand-name{color:var(--ink)!important;text-shadow:none!important}\n.brand-sub,.side-status{color:var(--muted)!important}\n.nav{background:#eef6fd!important;border:1.5px solid var(--line)!important;box-shadow:none!important}\n.nav-item{color:#1e425f!important;font-weight:700!important}\n.nav-item:hover{color:#082f49!important;background:#dbeafe!important}\n.nav-item[aria-current=\"page\"]{background:linear-gradient(120deg,#075985,#1d4ed8)!important;color:#fff!important;box-shadow:0 6px 16px -8px rgba(7,89,133,.8)!important}\n.nav-item .count{background:#075985!important;color:#fff!important}\n.nav-item[aria-current=\"page\"] .count{background:#fff!important;color:#075985!important}\n.topbar h1{color:var(--ink)!important;text-shadow:none!important}\n.topbar p{color:var(--muted)!important}\n.card,.stat{background:#fff!important;border:1.5px solid var(--line)!important;box-shadow:var(--shadow)!important;backdrop-filter:none!important}\n.hero{background:var(--hero-bg)!important;border:1.5px solid rgba(7,89,133,.35)!important;color:var(--hero-ink)!important}\n.hero p{color:var(--hero-muted)!important}\n.chip{background:#fff!important;border:1.5px solid var(--line)!important;color:#1e425f!important}\n.stat-icon{color:#075985!important;filter:none!important}\n/* 按钮：主按钮深蓝实底白字，对比度 6.7:1 以上 */\n.btn{background:#fff!important;border:1.5px solid rgba(7,89,133,.55)!important;color:#0a2f4d!important;font-weight:700!important;box-shadow:0 2px 8px -4px rgba(8,47,73,.35)!important}\n.btn:hover{background:#e0f2fe!important;border-color:#075985!important;color:#082f49!important;box-shadow:0 6px 16px -8px rgba(7,89,133,.6)!important}\n.btn.primary{background:linear-gradient(120deg,#075985,#1d4ed8)!important;border:1.5px solid #0c4a6e!important;color:#fff!important;font-weight:800!important;box-shadow:0 8px 20px -8px rgba(7,89,133,.75)!important}\n.btn.primary:hover{background:linear-gradient(120deg,#0c4a6e,#1e40af)!important;color:#fff!important;filter:none!important}\n.btn.primary .ic{color:#fff!important}\n.btn.ghost{background:#fff!important}\n.btn.danger{background:#fef2f2!important;border-color:rgba(185,28,28,.55)!important;color:#991b1b!important}\n.btn.danger:hover{background:#fee2e2!important;color:#7f1d1d!important}\n.btn.danger-solid{background:#b91c1c!important;border-color:#7f1d1d!important;color:#fff!important}\n.btn:disabled{opacity:.65!important}\n.btn:focus-visible,.nav-item:focus-visible,.seg button:focus-visible{outline:3px solid rgba(2,132,199,.55)!important;outline-offset:2px}\n.icon-btn{background:#fff!important;border:1.5px solid rgba(7,89,133,.55)!important;color:#075985!important}\n#themeToggle{display:none!important}\n.input,select.input,textarea.input{background:#fff!important;border:1.5px solid rgba(7,89,133,.45)!important;color:#0a1f33!important}\n.input::placeholder{color:#527691!important;opacity:1}\n.input:focus{border-color:#075985!important;box-shadow:0 0 0 3px rgba(2,132,199,.3)!important;outline:none}\nlabel{color:#1e425f}\na{color:#075985!important;font-weight:600}\n.pill,.src-tag{background:#e0f2fe!important;color:#075985!important;border:1px solid rgba(7,89,133,.4)!important;font-weight:700}\n.pill.ok{background:#dcfce7!important;color:#166534!important;border-color:rgba(22,101,52,.4)!important}\n.pill.warn{background:#fef3c7!important;color:#92400e!important;border-color:rgba(146,64,14,.4)!important}\n.pill.bad,.src-tag.off{background:#fee2e2!important;color:#991b1b!important;border-color:rgba(185,28,28,.4)!important}\n.src-tag.kv{background:#075985!important;color:#fff!important}\n.seg{background:#eef6fd!important;border:1.5px solid var(--line)!important}\n.seg button{color:#1e425f!important;font-weight:700!important}\n.seg button:hover{color:#082f49!important;background:#dbeafe!important}\n.seg button[aria-pressed=\"true\"]{background:linear-gradient(120deg,#075985,#1d4ed8)!important;color:#fff!important}\n.code{background:#f0f7fd!important;border:1.5px solid var(--line)!important;color:#0c3a5c!important}\n.route-row,.ep,.conf,.msg,.cb-block{background:#fff!important;border-color:var(--line)!important}\n.route-url,.ep-url,.mono{color:#075985!important}\n.chan-drawer,.deleted-box{background:#f0f7fd!important;border:1.5px solid var(--line)!important}\n.chan-group h4,.chan-drawer h4{color:#075985!important}\n.drawer,.modal-card{background:#fff!important;color:var(--ink)!important;border-color:var(--line)!important}\n.scrim,.modal{background:rgba(8,47,73,.45)!important}\n.toast{background:#0a2f4d!important;color:#fff!important;font-weight:700}\n.toast.ok{background:#166534!important;color:#fff!important}\n.toast.bad{background:#b91c1c!important;color:#fff!important}\n.kv-tbl th{background:#eef6fd!important;color:#1e425f!important}\n.search-box svg{color:#527691!important}\n.spinner{border-color:#c7dff2!important;border-top-color:#075985!important}\n.dot{background:#16a34a!important;box-shadow:0 0 0 3px #dcfce7!important}\n.dot.warn{background:#d97706!important;box-shadow:0 0 0 3px #fef3c7!important}\n.dot.bad{background:#dc2626!important;box-shadow:0 0 0 3px #fee2e2!important}\n.dot.idle{background:#94a3b8!important;box-shadow:none!important}\n@media (max-width:680px){.nav{background:rgba(255,255,255,.97)!important;box-shadow:0 16px 36px -16px rgba(8,47,73,.55)!important}}\n</style>\n<style id=\"ink-gold-theme\">\n/* ===== v25 墨绿米白 · 鎏金新中式 ===== */\n:root,[data-theme=\"dark\"],[data-theme=\"light\"]{color-scheme:light;\n  --font:-apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Hiragino Sans GB\",\"Microsoft YaHei\",\"Noto Sans SC\",sans-serif;\n  --bg:#f6f1e7; --surface:#fffdf8; --surface2:#efe7d8; --surface3:#e7dcc4;\n  --ink:#14231d; --ink2:#2a463a; --muted:#5f6f63; --faint:#7c8a7e;\n  --line:#e2d9c6; --line2:#cdbd97;\n  --accent:#b98a2f; --accent-ink:#fffaf0; --accent-soft:#f3e8cf;\n  --ok:#22614a; --ok-soft:#e0efe6; --warn:#8a6414; --warn-soft:#f3e8cf;\n  --bad:#a83a28; --bad-soft:#f7e3de; --info:#2a463a; --info-soft:#e0efe6;\n  --hero-bg:linear-gradient(150deg,#2a463a,#14231d); --hero-ink:#f2ead6; --hero-muted:#b9c8ba;\n  --shadow:0 1px 2px rgba(20,35,29,.05),0 12px 32px -12px rgba(20,35,29,.18);\n  --r:18px;\n}\nbody{background:radial-gradient(900px 480px at 85% -10%,rgba(185,138,47,.14),transparent 60%),radial-gradient(700px 420px at -10% 30%,rgba(47,125,95,.10),transparent 60%),#f6f1e7!important;color:#1c2b24!important;font-family:-apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Hiragino Sans GB\",\"Microsoft YaHei\",\"Noto Sans SC\",sans-serif!important}\n::selection{background:#f3e8cf!important}\na{color:#8a6414!important}\n/* 顶栏：深墨绿 + 鎏金 */\n.sidebar{background:linear-gradient(160deg,#1d332a,#14231d)!important;border-bottom:1px solid rgba(217,180,92,.45)!important;box-shadow:0 14px 34px -20px rgba(20,35,29,.65)!important;backdrop-filter:none!important}\n.brand-mark{background:linear-gradient(150deg,#2a463a,#14231d)!important;color:#d9b45c!important;border-radius:11px!important;box-shadow:inset 0 0 0 1px rgba(217,180,92,.55),0 6px 16px -8px rgba(0,0,0,.6)!important;font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important}\n.brand-name{color:#f2ead6!important;font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;letter-spacing:.12em!important;text-shadow:none!important}\n.brand-sub{color:#d9b45c!important;letter-spacing:.28em!important}\n.nav{background:rgba(255,255,255,.07)!important;border:1px solid rgba(217,180,92,.3)!important;box-shadow:none!important}\n.nav-item{color:#cfe0d4!important;font-weight:600!important;border-radius:99px!important}\n.nav-item:hover{color:#fff!important;background:rgba(217,180,92,.16)!important}\n.nav-item[aria-current=\"page\"]{background:linear-gradient(160deg,#d9b45c,#b98a2f)!important;color:#14231d!important;box-shadow:0 6px 16px -8px rgba(185,138,47,.8)!important}\n.nav-item[aria-current=\"page\"] .ic{color:#14231d!important}\n.nav-item .count{background:rgba(217,180,92,.22)!important;color:#d9b45c!important}\n.nav-item[aria-current=\"page\"] .count{background:#14231d!important;color:#d9b45c!important}\n.side-status{color:#a9b8ac!important}\n.dot{background:#3fae7c!important;box-shadow:0 0 0 4px rgba(63,174,124,.22)!important}\n.dot.warn{background:#d9b45c!important;box-shadow:0 0 0 4px rgba(217,180,92,.22)!important}\n.dot.bad{background:#e0654a!important;box-shadow:0 0 0 4px rgba(224,101,74,.22)!important}\n.dot.idle{background:#7c8a7e!important;box-shadow:none!important}\n.icon-btn{background:rgba(255,255,255,.08)!important;border:1px solid rgba(217,180,92,.4)!important;color:#e9dfc8!important;border-radius:12px!important}\n.icon-btn:hover{background:rgba(217,180,92,.18)!important;color:#fff!important;border-color:#d9b45c!important}\n#themeToggle{display:none!important}\n/* 主区标题衬线 */\n.topbar h1{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;letter-spacing:.06em!important;color:#14231d!important;text-shadow:none!important}\n.topbar p{color:#5f6f63!important}\n.topbar-actions .btn.ghost{background:#fffdf8!important;border:1px solid #d4c8ad!important;color:#14231d!important;box-shadow:0 1px 2px rgba(20,35,29,.06),0 4px 14px -6px rgba(20,35,29,.14)!important}\n.topbar-actions .btn.ghost:hover{border-color:#b98a2f!important;background:#fdfaf2!important;color:#14231d!important}\n.topbar-actions .btn.ghost .ic{color:#b98a2f!important}\n/* 卡片 */\n.card,.stat{background:#fffdf8!important;border:1px solid #e2d9c6!important;border-radius:18px!important;box-shadow:0 1px 2px rgba(20,35,29,.05),0 12px 32px -12px rgba(20,35,29,.18)!important;backdrop-filter:none!important}\n.card-title{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;letter-spacing:.08em!important;color:#14231d!important}\n.card-title .ic{color:#b98a2f!important}\n.card-sub{color:#7c8a7e!important}\n.hero{background:linear-gradient(150deg,#2a463a,#14231d)!important;border:1px solid rgba(217,180,92,.45)!important;color:#f2ead6!important;border-radius:18px!important;box-shadow:0 16px 36px -18px rgba(20,35,29,.6)!important}\n.hero h2{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;letter-spacing:.06em!important}\n.hero p{color:#b9c8ba!important}\n.pulse{background:rgba(217,180,92,.16)!important;color:#d9b45c!important;box-shadow:inset 0 0 0 1px rgba(217,180,92,.5)!important}\n.pulse::before{border-color:#d9b45c!important}\n.pulse.warn{background:rgba(224,101,74,.16)!important;color:#eda58f!important}\n.chip{background:rgba(255,255,255,.07)!important;border:1px solid rgba(217,180,92,.4)!important;color:#e9dfc8!important}\n.stat{position:relative!important;overflow:hidden!important}\n.stat::before{content:\"\";position:absolute;inset:0 auto 0 0;width:3px;background:linear-gradient(#d9b45c,#b98a2f)}\n.stat-label{letter-spacing:.2em!important;color:#5f6f63!important}\n.stat-icon{background:#f3e8cf!important;color:#b98a2f!important;filter:none!important;border-radius:10px!important}\n.stat-value{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;color:#14231d!important}\n.stat-foot{color:#7c8a7e!important}\n/* 按钮 */\n.btn{background:#fffdf8!important;border:1px solid #d4c8ad!important;color:#14231d!important;border-radius:12px!important;font-weight:600!important;box-shadow:0 1px 2px rgba(20,35,29,.06),0 4px 14px -6px rgba(20,35,29,.14)!important}\n.btn:hover{border-color:#b98a2f!important;background:#fdfaf2!important;color:#14231d!important;transform:translateY(-1px)}\n.btn.primary{background:linear-gradient(160deg,#2a463a,#14231d)!important;border:1px solid #14231d!important;color:#f5edd8!important;font-weight:700!important;box-shadow:0 10px 22px -10px rgba(20,35,29,.55)!important}\n.btn.primary:hover{background:linear-gradient(160deg,#35634f,#1d332a)!important;color:#fff!important;filter:none!important}\n.btn.primary .ic{color:#d9b45c!important}\n.btn.ghost{background:transparent!important;box-shadow:none!important}\n.btn.danger{background:#fffaf8!important;border-color:#e5c4bc!important;color:#a83a28!important}\n.btn.danger:hover{background:#f7e3de!important;border-color:#b3402e!important;color:#8f2f20!important}\n.btn.danger-solid{background:linear-gradient(160deg,#c04a34,#a83a28)!important;border-color:#8f2f20!important;color:#fff!important}\n.btn:disabled{opacity:.6!important}\n.btn:focus-visible,.nav-item:focus-visible,.seg button:focus-visible,.icon-btn:focus-visible{outline:3px solid rgba(185,138,47,.45)!important;outline-offset:2px}\n/* 表单 */\n.field label{font-size:12px!important;letter-spacing:.18em!important;color:#5f6f63!important;font-weight:600!important}\n.hint{color:#7c8a7e!important}\n.input,select.input,textarea.input{background:#fffefb!important;border:1px solid #d4c8ad!important;border-radius:12px!important;color:#1c2b24!important}\n.input::placeholder{color:#a8b3a2!important;opacity:1}\n.input:focus{border-color:#b98a2f!important;box-shadow:0 0 0 4px rgba(185,138,47,.15)!important;outline:none!important;background:#fffefb!important}\n.select-wrap svg,.search-box svg{color:#7c8a7e!important}\nlabel{color:#43544a}\n.seg{background:#efe7d8!important;border:1px solid #e2d9c6!important}\n.seg button{color:#43544a!important;font-weight:600!important}\n.seg button:hover{color:#14231d!important;background:rgba(185,138,47,.14)!important}\n.seg button[aria-pressed=\"true\"]{background:linear-gradient(160deg,#2a463a,#14231d)!important;color:#f5edd8!important;box-shadow:none!important}\n/* 标签 */\n.pill,.src-tag{background:#f3e8cf!important;color:#8a6414!important;border:1px solid rgba(185,138,47,.4)!important;font-weight:600!important}\n.pill.ok{background:#e0efe6!important;color:#22614a!important;border-color:rgba(47,125,95,.4)!important}\n.pill.warn{background:#f3e8cf!important;color:#8a6414!important;border-color:rgba(185,138,47,.45)!important}\n.pill.bad,.src-tag.off{background:#f7e3de!important;color:#a83a28!important;border-color:rgba(179,64,46,.4)!important}\n.pill.info{background:#e0efe6!important;color:#2a463a!important;border-color:rgba(47,125,95,.4)!important}\n.pill.neutral{background:#efe7d8!important;color:#5f6f63!important;border-color:#e2d9c6!important}\n.src-tag.kv{background:#14231d!important;color:#d9b45c!important;border-color:#14231d!important}\n.badge-route{background:#14231d!important;color:#d9b45c!important}\n/* 列表行 */\n.route-row,.ep,.msg{border-bottom:1px solid #efe8d8!important}\n.route-row:hover,.ep:hover,.msg:hover{background:#fdfaf2!important}\n.route-name{color:#14231d!important}\n.route-url,.ep-url{color:#7c8a7e!important}\n.mono{color:#43544a!important}\n.ep-method{background:#e0efe6!important;color:#22614a!important}\n.ep-note,.msg-meta{color:#7c8a7e!important}\n.msg-title{color:#14231d!important}\n.conf{background:#fffefb!important;border:1px solid #e2d9c6!important;border-radius:15px!important}\n.conf-k{color:#43544a!important}\n.chan-drawer,.deleted-box{background:#fdfaf2!important;border:1px solid #e2d9c6!important;border-radius:15px!important}\n.chan-group h4,.chan-drawer h4{color:#8a6414!important;font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;letter-spacing:.06em!important}\n.cb-block,.push{background:#fffefb!important;border:1px solid #e2d9c6!important;border-radius:15px!important}\n.kvline{color:#43544a!important}\n.empty{color:#7c8a7e!important}\n.resp-empty{border-color:#d4c8ad!important;color:#7c8a7e!important}\n.resp-empty .ic{color:#cdbd97!important}\n.code{background:#14231d!important;border:1px solid rgba(217,180,92,.35)!important;color:#f2ead6!important;border-radius:14px!important}\n.spinner{border-color:#e2d9c6!important;border-top-color:#b98a2f!important}\n.kv-tbl th{background:#efe7d8!important;color:#43544a!important}\n.tbl-wrap{border-color:#e2d9c6!important;border-radius:15px!important}\n.skel{background:linear-gradient(90deg,#efe7d8 25%,#f6f1e7 50%,#efe7d8 75%)!important;background-size:200% 100%!important}\ndetails.raw summary{color:#5f6f63!important}\n/* 抽屉 / 弹窗 / toast */\n.scrim,.modal{background:rgba(20,35,29,.48)!important}\n.drawer{background:#fffdf8!important;border-left:1px solid #e2d9c6!important;color:#1c2b24!important}\n.drawer-head{border-bottom:1px solid #e2d9c6!important}\n.drawer-head h3{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;color:#14231d!important}\n.drawer-foot{border-top:1px solid #e2d9c6!important}\n.modal-card{background:#fffdf8!important;border:1px solid #e2d9c6!important;border-radius:18px!important;color:#1c2b24!important;box-shadow:0 24px 50px -20px rgba(20,35,29,.45)!important}\n.modal-card h3{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",\"SimSun\",serif!important;letter-spacing:.05em!important;color:#14231d!important}\n.modal-card p{color:#5f6f63!important}\n.modal-icon{background:#f7e3de!important;color:#a83a28!important;border-radius:13px!important}\n.modal-icon.warn{background:#f3e8cf!important;color:#8a6414!important}\n.toast{background:#14231d!important;color:#f2ead6!important;border:1px solid rgba(217,180,92,.45)!important;border-radius:14px!important;font-weight:600!important;box-shadow:0 18px 38px -14px rgba(20,35,29,.55)!important}\n.toast.ok{background:#1d4a38!important;color:#e6f4ec!important}\n.toast.bad{background:#8f2f20!important;color:#fdeee9!important}\n::-webkit-scrollbar-thumb{background:#cdbd97!important;border-radius:99px}\n@media (max-width:680px){\n  .nav{background:rgba(20,35,29,.96)!important;border:1px solid rgba(217,180,92,.4)!important;border-radius:20px!important;box-shadow:0 18px 38px -12px rgba(20,35,29,.55)!important;padding:7px 5px!important}\n  .nav-item{color:#a9b8ac!important;border-radius:13px!important}\n  .nav-item[aria-current=\"page\"]{background:rgba(217,180,92,.16)!important;color:#d9b45c!important;box-shadow:none!important}\n  .topbar h1{font-size:26px!important}\n  .content{padding-bottom:112px!important}\n}\n\n/* QQ 目标类型：独立一行，排在「QQ机器人」那一行后面那一行（添加在类型行下方，修改在标题行下方），不与 QQ机器人挤在一行 */\n.qq-target-type-row[hidden]{display:none!important}\n.chan-edit-title-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:0 0 12px}\n.chan-edit-title-row h4{margin:0}\n\n/* ===== 入口渠道多选 · 抽屉式 ===== */\n.chan-count{display:inline-block;margin-left:6px;padding:0 9px;border-radius:99px;background:linear-gradient(160deg,#d9b45c,#b98a2f);color:#14231d;font-size:11.5px;font-weight:800;line-height:1.8;vertical-align:1px}\n.chan-count:empty{display:none}\n.chan-hint{margin-left:8px;font-size:12px;font-weight:400;color:var(--muted)}\n.chan-trigger{width:100%;display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:9px 12px;border:1px solid var(--line);border-radius:11px;background:#fff;cursor:pointer;text-align:left;font:inherit;transition:border-color .16s,box-shadow .16s;-webkit-tap-highlight-color:transparent}\n.chan-trigger:hover{border-color:#b98a2f}\n.chan-trigger:focus-visible{outline:2px solid #b98a2f;outline-offset:2px}\n.chan-trigger .chan-tags{display:flex;flex-wrap:wrap;gap:6px;flex:1;min-width:0}\n.chan-tag{display:inline-flex;align-items:center;gap:5px;padding:3px 6px 3px 10px;border-radius:99px;background:#14231d;color:#f6f1e7;font-size:12.5px;font-weight:700;line-height:1.6}\n.chan-tag .chan-tag-tpl{color:#d9b45c;font-weight:400;font-size:11.5px}\n.chan-tag .chan-tag-x{width:16px;height:16px;border-radius:50%;display:grid;place-items:center;background:rgba(246,241,231,.18);color:#f6f1e7;font-size:11px;line-height:1}\n.chan-tag .chan-tag-x:hover{background:#b98a2f;color:#14231d}\n.chan-trigger .chan-empty{color:#9aa79c;font-size:13px;padding:3px 0}\n.chan-trigger .chan-chev{flex:none;color:#8a6414;font-weight:800;font-size:13px;white-space:nowrap}\n.chan-mask{position:fixed;inset:0;background:rgba(20,35,29,.45);backdrop-filter:blur(2px);opacity:0;pointer-events:none;transition:opacity .22s;z-index:72}\n.chan-mask.show{opacity:1;pointer-events:auto}\n.chan-drawer-panel{position:fixed;z-index:73;background:#fffdf8;display:flex;flex-direction:column;box-shadow:0 -12px 40px -12px rgba(20,35,29,.4);transition:transform .26s cubic-bezier(.32,.72,.24,1);left:0;right:0;bottom:0;max-height:82vh;border-radius:22px 22px 0 0;transform:translateY(105%);visibility:hidden}\n.chan-drawer-panel.show{transform:none;visibility:visible}\n@media(min-width:720px){.chan-drawer-panel{left:auto;top:0;bottom:0;width:400px;max-height:none;border-radius:22px 0 0 22px;transform:translateX(105%);box-shadow:-16px 0 44px -16px rgba(20,35,29,.4)}.chan-drawer-panel.show{transform:none}.chan-grab{display:none}}\n.chan-grab{width:44px;height:5px;border-radius:99px;background:#e2d9c6;margin:10px auto 0;flex:none}\n.chan-d-head{display:flex;align-items:center;gap:8px;padding:16px 20px 12px;border-bottom:1px solid #efe7d8;flex:none}\n.chan-d-head .chan-d-title{font-family:\"Songti SC\",\"STSong\",\"Noto Serif SC\",serif;font-size:17px;font-weight:700;letter-spacing:.06em;color:#14231d}\n.chan-d-head .chan-d-close{margin-left:auto;width:32px;height:32px;border:0;border-radius:50%;background:#efe7d8;color:#5f6f63;font-size:15px;cursor:pointer}\n.chan-d-head .chan-d-close:hover{background:#e2d9c6;color:#14231d}\n.chan-d-tip{padding:10px 20px 0;color:#5f6f63;font-size:12.5px;line-height:1.7;flex:none}\n.chan-d-body{overflow-y:auto;padding:12px 14px 8px;flex:1}\n.chan-d-row{display:flex;align-items:center;gap:12px;padding:12px;border-radius:14px;cursor:pointer;user-select:none;-webkit-tap-highlight-color:transparent;transition:background .16s}\n.chan-d-row:hover{background:#fdf6e0}\n.chan-d-row.on{background:linear-gradient(90deg,#fdf6e0,#fffdf8)}\n.chan-d-row .chan-seal{width:34px;height:34px;flex:none;border-radius:10px;display:grid;place-items:center;background:#efe7d8;color:#5f6f63;font-family:\"Songti SC\",\"STSong\",serif;font-weight:700;font-size:15px;transition:all .16s}\n.chan-d-row.on .chan-seal{background:#14231d;color:#d9b45c}\n.chan-d-row .chan-d-main{flex:1;min-width:0}\n.chan-d-row .chan-d-name{font-weight:700;color:#14231d}\n.chan-d-row .chan-d-type{font-size:11.5px;color:#5f6f63;letter-spacing:.08em;margin-top:1px}\n.chan-d-row.on .chan-d-type{color:#8a6414}\n.chan-d-check{width:24px;height:24px;flex:none;border-radius:8px;border:1.5px solid #d8cdb2;background:#fff;display:grid;place-items:center;color:transparent;font-size:14px;font-weight:900;transition:all .16s}\n.chan-d-row.on .chan-d-check{background:linear-gradient(160deg,#d9b45c,#b98a2f);border-color:#b98a2f;color:#14231d}\n.chan-wx-sub{display:none;padding:2px 12px 14px 58px}\n.chan-wx-sub.show{display:block}\n.chan-wx-sub select{width:100%;padding:9px 11px;border:1px solid #e2d9c6;border-radius:10px;background:#fff;font:inherit;font-size:13px;cursor:pointer}\n.chan-d-foot{display:flex;gap:10px;padding:14px 20px calc(14px + env(safe-area-inset-bottom));border-top:1px solid #efe7d8;background:#fffdf8;flex:none}\n.chan-d-foot button{flex:1;border-radius:99px;padding:12px 0;font:inherit;font-weight:800;cursor:pointer}\n.chan-btn-cancel{border:1px solid #e2d9c6;background:#fff;color:#5f6f63}\n.chan-btn-ok{border:0;background:linear-gradient(160deg,#d9b45c,#b98a2f);color:#14231d}\n.chan-btn-ok:disabled{opacity:.45;cursor:not-allowed}\n@media(max-width:480px){.chan-hint{display:block;margin:2px 0 0}.chan-wx-sub{padding-left:12px}}\n</style>\n</head>\n<body>\n<svg width=\"0\" height=\"0\" style=\"position:absolute\" aria-hidden=\"true\" focusable=\"false\">\n  <symbol id=\"i-grid\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"1.6\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"1.6\"/><rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"1.6\"/><rect x=\"14\" y=\"14\" width=\"7\" height=\"7\" rx=\"1.6\"/></symbol>\n  <symbol id=\"i-send\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M22 2 11 13\"/><path d=\"M22 2 15 22l-4-9-9-4Z\"/></symbol>\n  <symbol id=\"i-inbox\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"3\" y=\"4\" width=\"18\" height=\"5\" rx=\"1.2\"/><path d=\"M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9\"/><path d=\"M10 13h4\"/></symbol>\n  <symbol id=\"i-db\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><ellipse cx=\"12\" cy=\"5\" rx=\"8\" ry=\"3\"/><path d=\"M4 5v7c0 1.66 3.58 3 8 3s8-1.34 8-3V5\"/><path d=\"M4 12v7c0 1.66 3.58 3 8 3s8-1.34 8-3v-7\"/></symbol>\n  <symbol id=\"i-refresh\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M21 12a9 9 0 1 1-2.64-6.36\"/><path d=\"M21 3v6h-6\"/></symbol>\n  <symbol id=\"i-copy\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"9\" y=\"9\" width=\"12\" height=\"12\" rx=\"2\"/><path d=\"M5 15V5a2 2 0 0 1 2-2h10\"/></symbol>\n  <symbol id=\"i-external\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M15 3h6v6\"/><path d=\"M10 14 21 3\"/><path d=\"M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6\"/></symbol>\n  <symbol id=\"i-trash\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M3 6h18\"/><path d=\"M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2\"/><path d=\"M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6\"/><path d=\"M10 11v6M14 11v6\"/></symbol>\n  <symbol id=\"i-search\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"11\" cy=\"11\" r=\"7\"/><path d=\"m20 20-3.5-3.5\"/></symbol>\n  <symbol id=\"i-sun\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/></symbol>\n  <symbol id=\"i-moon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z\"/></symbol>\n  <symbol id=\"i-check\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M20 6 9 17l-5-5\"/></symbol>\n  <symbol id=\"i-alert\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 9v4\"/><path d=\"M12 17h.01\"/><path d=\"M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z\"/></symbol>\n  <symbol id=\"i-x\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M18 6 6 18M6 6l12 12\"/></symbol>\n  <symbol id=\"i-link\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7\"/><path d=\"M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7\"/></symbol>\n  <symbol id=\"i-bolt\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M13 2 3 14h9l-1 8 10-12h-9l1-8Z\"/></symbol>\n  <symbol id=\"i-zap\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14Z\"/></symbol>\n  <symbol id=\"i-chevron\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"m6 9 6 6 6-6\"/></symbol>\n  <symbol id=\"i-globe\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M2 12h20\"/><path d=\"M12 2a15 15 0 0 1 0 20a15 15 0 0 1 0-20\"/></symbol>\n  <symbol id=\"i-clock\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 7v5l3 2\"/></symbol>\n  <symbol id=\"i-activity\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M22 12h-4l-3 9L9 3l-3 9H2\"/></symbol>\n  <symbol id=\"i-shield\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z\"/><path d=\"m9 12 2 2 4-4\"/></symbol>\n  <symbol id=\"i-eye\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/></symbol>\n</svg>\n\n<div class=\"app\">\n  <aside class=\"sidebar\">\n    <div class=\"brand\">\n      <div class=\"brand-mark\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-bolt\"></use></svg></div>\n      <div>\n        <div class=\"brand-name\">webhook</div>\n        <div class=\"brand-sub\">通知转发控制台</div>\n      </div>\n    </div>\n    <nav class=\"nav\" aria-label=\"主导航\">\n      <div class=\"nav-label\">控制台</div>\n      <button class=\"nav-item\" data-tab=\"overview\" aria-current=\"page\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-grid\"></use></svg>概览</button>\n      <button class=\"nav-item\" data-tab=\"send\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-send\"></use></svg>测试发送</button>\n      <button class=\"nav-item\" data-tab=\"msgs\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-inbox\"></use></svg>消息记录<span class=\"count\" id=\"navMsgCount\" hidden></span></button>\n      <button class=\"nav-item\" data-tab=\"routes\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-link\"></use></svg>入口管理</button>\n      <button class=\"nav-item\" data-tab=\"channels\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-zap\"></use></svg>渠道对接</button>\n      <button class=\"nav-item\" data-tab=\"oplog\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-clock\"></use></svg>操作日志</button>\n      <button class=\"nav-item\" data-tab=\"backup\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-db\"></use></svg>备份恢复</button>\n    </nav>\n    <div class=\"sidebar-foot\">\n      <div class=\"side-status\"><span class=\"dot idle\" id=\"sideDot\"></span><span id=\"sideText\">检查中…</span></div>\n      \n    </div>\n  </aside>\n\n  <div class=\"main\">\n    <header class=\"topbar\">\n      <div>\n        <h1 id=\"pageTitle\">概览</h1>\n        <p id=\"pageSub\">系统运行状态与全部入口</p>\n      </div>\n      <div class=\"topbar-actions\">\n        <button class=\"btn ghost\" id=\"adminPwdOpen\" type=\"button\">改密码</button>\n        <button class=\"btn ghost\" id=\"adminLogout\" type=\"button\">退出</button>\n        <button class=\"btn ghost\" id=\"btnRefresh\" type=\"button\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-refresh\"></use></svg>刷新</button>\n      </div>\n    </header>\n\n    <main class=\"content\">\n      <!-- ============ 概览 ============ -->\n      <section id=\"tab-overview\" class=\"panel\" aria-label=\"概览\">\n        <div class=\"hero\" id=\"hero\">\n          <div class=\"hero-main\">\n            <div class=\"pulse\" id=\"heroPulse\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-activity\"></use></svg></div>\n            <div>\n              <h2 id=\"heroTitle\">正在检查状态…</h2>\n              <p id=\"heroSub\">读取 Worker 配置与入口状态</p>\n            </div>\n          </div>\n          <div class=\"hero-chips\">\n            <span class=\"chip\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-globe\"></use></svg><span id=\"heroHost\">—</span></span>\n            <span class=\"chip\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-clock\"></use></svg><span id=\"heroTime\">—</span></span>\n          </div>\n        </div>\n\n        <div class=\"stats\" id=\"stats\">\n          <div class=\"stat\"><div class=\"skel\" style=\"height:12px;width:50%\"></div><div class=\"skel\" style=\"height:24px;width:70%;margin:0\"></div><div class=\"skel\" style=\"height:10px;width:85%;margin:0\"></div></div>\n          <div class=\"stat\"><div class=\"skel\" style=\"height:12px;width:50%\"></div><div class=\"skel\" style=\"height:24px;width:70%;margin:0\"></div><div class=\"skel\" style=\"height:10px;width:85%;margin:0\"></div></div>\n          <div class=\"stat\"><div class=\"skel\" style=\"height:12px;width:50%\"></div><div class=\"skel\" style=\"height:24px;width:70%;margin:0\"></div><div class=\"skel\" style=\"height:10px;width:85%;margin:0\"></div></div>\n          <div class=\"stat\"><div class=\"skel\" style=\"height:12px;width:50%\"></div><div class=\"skel\" style=\"height:24px;width:70%;margin:0\"></div><div class=\"skel\" style=\"height:10px;width:85%;margin:0\"></div></div>\n        </div>\n\n        <div class=\"card\">\n          <div class=\"card-head\">\n            <div class=\"card-title\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-link\"></use></svg>全部入口</div>\n            <div class=\"search-box\" style=\"width:min(260px,100%)\">\n              <svg aria-hidden=\"true\"><use href=\"#i-search\"></use></svg>\n              <input id=\"epSearch\" class=\"input\" placeholder=\"筛选入口…\" aria-label=\"筛选入口\" autocomplete=\"off\">\n            </div>\n          </div>\n          <div class=\"ep-list\" id=\"eps\"></div>\n        </div>\n      </section>\n\n      <!-- ============ 测试发送 ============ -->\n      <section id=\"tab-send\" class=\"panel\" aria-label=\"测试发送\" hidden>\n        <div class=\"grid-main\">\n          <div class=\"card\">\n            <div class=\"card-head\">\n              <div class=\"card-title\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-bolt\"></use></svg>发送测试消息</div>\n              <span class=\"card-sub\">请求会真实发到业务端点</span>\n            </div>\n            <div class=\"form-grid\">\n              <div class=\"field\">\n                <label for=\"sTarget\">目标端点</label>\n                <div class=\"select-wrap\">\n                  <select id=\"sTarget\" class=\"input\"></select>\n                  <svg aria-hidden=\"true\"><use href=\"#i-chevron\"></use></svg>\n                </div>\n              </div>\n              <div class=\"field\" id=\"viaField\">\n                <label id=\"viaLabel\">微信投递方式</label>\n                <div class=\"seg\" role=\"group\" aria-labelledby=\"viaLabel\" id=\"viaSeg\">\n                  <button type=\"button\" data-via=\"auto\" aria-pressed=\"true\">auto</button>\n                  <button type=\"button\" data-via=\"template\" aria-pressed=\"false\">template</button>\n                  <button type=\"button\" data-via=\"custom\" aria-pressed=\"false\">custom</button>\n                </div>\n                <span class=\"hint\" id=\"viaHint\">auto：先试客服消息，失败自动回落模板卡片</span>\n              </div>\n              <div class=\"field\" id=\"titleField\">\n                <label for=\"sTitle\">标题</label>\n                <input id=\"sTitle\" class=\"input\" value=\"控制台测试\" autocomplete=\"off\">\n              </div>\n              <div class=\"field\" id=\"contentField\">\n                <label for=\"sContent\">内容</label>\n                <textarea id=\"sContent\" class=\"input\" rows=\"5\">来自 webhook 控制台的测试消息\n第二行：点开看全文\nemoji 🍟 测试</textarea>\n                <span class=\"hint\" id=\"contentHint\">支持多行文本与 emoji</span>\n              </div>\n              <div class=\"send-bar\">\n                <button class=\"btn primary\" id=\"btnSend\" type=\"button\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-send\"></use></svg>发送</button>\n                <span class=\"hint\" id=\"sendInfo\"></span>\n              </div>\n            </div>\n          </div>\n\n          <div class=\"card\">\n            <div class=\"card-head\">\n              <div class=\"card-title\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-activity\"></use></svg>响应</div>\n              <button class=\"btn sm ghost\" id=\"btnCopyResp\" type=\"button\" hidden><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-copy\"></use></svg>复制</button>\n            </div>\n            <div id=\"respBox\">\n              <div class=\"resp-empty\">\n                <svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-send\"></use></svg>\n                <span>选择目标并点击发送<br>这里会显示状态码、耗时与响应体</span>\n              </div>\n            </div>\n          </div>\n        </div>\n      </section>\n      <!-- ============ 消息记录 ============ -->\n      <section id=\"tab-msgs\" class=\"panel\" aria-label=\"消息记录\" hidden>\n        <div class=\"card\">\n          <div class=\"card-head\">\n            <div class=\"card-title\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-inbox\"></use></svg>消息记录<span class=\"pill neutral\" id=\"msgsCount\">—</span></div>\n            <div class=\"toolbar\">\n              <div class=\"search-box\" style=\"width:min(240px,100%)\">\n                <svg aria-hidden=\"true\"><use href=\"#i-search\"></use></svg>\n                <input id=\"msgSearch\" class=\"input\" placeholder=\"搜索标题 / 路由 / ID\" aria-label=\"搜索消息\" autocomplete=\"off\">\n              </div>\n              <button class=\"btn sm\" id=\"btnMsgs\" type=\"button\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-refresh\"></use></svg>刷新</button>\n            </div>\n          </div>\n          <p class=\"card-sub\" style=\"margin:-6px 0 14px\">每次微信推送自动存档，保留 30 天、最多 3000 条（超出自动删最旧），每页显示 50 条，对应全文页 <span class=\"mono\">/m/&lt;id&gt;</span>。</p>\n          <div id=\"msgsList\" class=\"msg-list\"></div>\n          <div id=\"msgsMore\" style=\"margin-top:12px\"></div>\n        </div>\n      </section>\n\n\n      <!-- ============ 入口管理 ============ -->\n      <section id=\"tab-routes\" class=\"panel\" aria-label=\"入口管理\" hidden>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">全部入口</div><div class=\"card-sub\">地址自动带密钥尾巴，POST 同时推送到勾选的渠道（可多选）；删除后彻底消失、不可恢复，旧链接失效</div></div>\n          <div id=\"routesList\"><div class=\"skel\"></div></div>\n          <div id=\"routeEditBox\" class=\"chan-drawer\" hidden style=\"margin-top:16px\">\n            <h4>修改入口</h4>\n            <p class=\"card-sub\" style=\"margin:0 0 12px\">改名后地址跟着变，旧地址立即失效，记得更新调用方。</p>\n            <div class=\"form-grid\">\n              <div class=\"field\"><label for=\"reName\">入口名</label><input id=\"reName\" class=\"input\" autocomplete=\"off\"></div>\n              <div class=\"field\"><label for=\"reTitle\">标题前缀</label><input id=\"reTitle\" class=\"input\" autocomplete=\"off\"></div>\n              <div class=\"field full\"><label>投递渠道<span class=\"chan-count\" id=\"reChansCount\"></span><span class=\"chan-hint\">点开选择，可多选，同时发到所有选中渠道</span></label><div id=\"reChans\"></div>\n                <div class=\"card-sub\" style=\"margin-top:6px\">标签上的 × 可直接移除；微信渠道在抽屉里选模板（模板在「渠道对接」微信渠道里增删改）；调用时也可加 ?template=名字 临时换、?via=auto|custom|template 选投递方式。</div></div>\n            </div>\n            <div style=\"display:flex;gap:10px;margin-top:14px;flex-wrap:wrap\">\n              <button class=\"btn primary\" id=\"reSave\" type=\"button\">保存修改</button>\n              <button class=\"btn\" id=\"reCancel\" type=\"button\">取消</button>\n            </div>\n          </div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">添加入口</div></div>\n          <div class=\"form-grid\">\n            <div class=\"field\"><label for=\"mgName\">入口名</label><input id=\"mgName\" class=\"input\" placeholder=\"小写字母/数字，如 myhook\" autocomplete=\"off\"></div>\n            <div class=\"field\"><label for=\"mgTitle\">标题前缀</label><input id=\"mgTitle\" class=\"input\" placeholder=\"如 我的通知\" autocomplete=\"off\"></div>\n            <div class=\"field full\"><label>投递渠道<span class=\"chan-count\" id=\"mgChansCount\"></span><span class=\"chan-hint\">点开选择，可多选，同时发到所有选中渠道</span></label><div id=\"mgChans\"></div>\n              <div class=\"card-sub\" style=\"margin-top:6px\">标签上的 × 可直接移除；微信渠道在抽屉里选模板（模板在「渠道对接」微信渠道里增删改）；调用时也可加 ?template=名字 临时换、?via=auto|custom|template 选投递方式。</div></div>\n          </div>\n          <div style=\"margin-top:16px\"><button class=\"btn primary\" id=\"mgAdd\" type=\"button\">添加入口</button></div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">入口密钥</div><div class=\"card-sub\">入口地址最后那段，如 /qq_notify_2/<b>密钥</b>；改后所有入口立即换新，旧链接失效；修改/恢复默认需输入登录密码</div></div>\n          <div class=\"form-grid\">\n            <div class=\"field\"><label>当前密钥</label>\n              <div style=\"display:flex;gap:8px\"><input id=\"secCurrent\" class=\"input mono\" readonly value=\"加载中…\">\n              <button class=\"btn\" id=\"secShow\" type=\"button\">显示</button>\n              <button class=\"btn\" id=\"secCopy\" type=\"button\">复制</button></div>\n              <div class=\"card-sub\" id=\"secSource\" style=\"margin-top:6px\"></div>\n            </div>\n            <div class=\"field\"><label for=\"secNew\">新密钥（字母/数字/-/_，6-64位）</label>\n              <input id=\"secNew\" class=\"input mono\" placeholder=\"如 my-secret-2026\" autocomplete=\"off\">\n            </div>\n            <div class=\"field\"><label for=\"secPwd\">登录密码（修改/恢复默认时必填）</label>\n              <input id=\"secPwd\" class=\"input\" type=\"password\" placeholder=\"面板登录密码\" autocomplete=\"current-password\">\n            </div>\n          </div>\n          <div style=\"display:flex;gap:10px;margin-top:16px;flex-wrap:wrap\">\n            <button class=\"btn primary\" id=\"secSave\" type=\"button\">修改密钥</button>\n            <button class=\"btn\" id=\"secReset\" type=\"button\">恢复默认（迁移前密钥）</button>\n          </div>\n        </div>\n      </section>\n\n      <!-- ============ 渠道对接 ============ -->\n      <section id=\"tab-channels\" class=\"panel\" aria-label=\"渠道对接\" hidden>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">添加渠道</div><div class=\"card-sub\">选类型后填对应配置，字段随类型变；可留空，之后在下面列表里点「修改」再填。</div></div>\n          <div class=\"form-grid\">\n            <div class=\"field\"><label for=\"chanAddType\">类型</label><select id=\"chanAddType\" class=\"input\"></select></div>\n            <div class=\"field\"><label for=\"chanAddName\">名字</label><input id=\"chanAddName\" class=\"input\" placeholder=\"如 QQ机器人3\" autocomplete=\"off\"></div>\n          </div>\n          <div class=\"field qq-target-type-row\" id=\"chanAddTargetTypeWrap\" hidden style=\"margin-top:12px\"><label for=\"chanAddTargetType\">目标类型</label><select id=\"chanAddTargetType\" class=\"input\" aria-label=\"QQ机器人目标类型\"><option value=\"user\">用户（私聊）</option><option value=\"group\">群聊</option></select></div>\n          <div id=\"chanAddFields\" style=\"margin-top:12px\"></div>\n          <div id=\"chanAddTemplates\"></div>\n          <div id=\"chanAddClaw\"></div>\n          <div id=\"chanAddGuide\"></div>\n          <div style=\"margin-top:16px\"><button class=\"btn primary\" id=\"chanAddSave\" type=\"button\">添加渠道</button></div>\n          <div id=\"chanAddResult\"></div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">全部渠道</div><div class=\"card-sub\">配置全存 KV（旧 Cloudflare 绑定变量已自动迁入，可删旧变量、保留 KV 绑定）；留空不改；填 __clear__ 清除该字段。密钥只显示尾4位。点每行「修改」展开编辑；删除后绑它的入口投递会报错，入口本身还在。</div></div>\n          <div id=\"channelsList\"><div class=\"skel\"></div></div>\n          <div id=\"chanEditBox\" class=\"chan-drawer\" hidden style=\"margin-top:16px\">\n            <div class=\"chan-edit-title-row\"><h4 id=\"chanEditTitle\">修改渠道</h4></div>\n            <div class=\"field qq-target-type-row\" id=\"chanEditTargetTypeWrap\" hidden style=\"margin-bottom:12px\"><label for=\"chanEditTargetType\">目标类型</label><select id=\"chanEditTargetType\" class=\"input\" aria-label=\"QQ机器人目标类型\"><option value=\"user\">用户（私聊）</option><option value=\"group\">群聊</option></select></div>\n            <div class=\"field\" style=\"margin-bottom:12px\"><label for=\"chanName\">渠道名字</label><input id=\"chanName\" class=\"input\" autocomplete=\"off\"></div>\n            <div id=\"chanCallback\"></div>\n            <div id=\"chanEditGuide\"></div>\n            <div id=\"chanEditFields\"></div>\n            <div id=\"chanEditTemplates\"></div>\n            <div id=\"chanEditClaw\"></div>\n            <div style=\"display:flex;gap:10px;margin-top:14px;flex-wrap:wrap\">\n              <button class=\"btn primary\" id=\"chanSave\" type=\"button\">保存修改</button>\n              <button class=\"btn\" id=\"chanEditCancel\" type=\"button\">取消</button>\n            </div>\n          </div>\n        </div>\n      </section>\n      <!-- ============ 操作日志 ============ -->\n      <section id=\"tab-oplog\" class=\"panel\" aria-label=\"操作日志\" hidden>\n        <div class=\"card\">\n          <div class=\"card-head\">\n            <div class=\"card-title\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-clock\"></use></svg>操作日志<span class=\"pill neutral\" id=\"oplogCount\">—</span></div>\n            <div class=\"toolbar\"><button class=\"btn sm\" id=\"btnOplog\" type=\"button\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-refresh\"></use></svg>刷新</button></div>\n          </div>\n          <p class=\"card-sub\" style=\"margin:-6px 0 14px\">面板全部操作记录：入口/渠道增删改、入口密钥、改密码、登录/退出、测试发送、消息删除。最新在前，最多保留 200 条，不记密钥明文和密码。</p>\n          <div id=\"oplogList\" class=\"msg-list\"></div>\n        </div>\n      </section>\n      <!-- ============ 备份恢复 ============ -->\n      <section id=\"tab-backup\" class=\"panel\" aria-label=\"备份恢复\" hidden>\n        <div class=\"card\" style=\"border:1.5px solid var(--bad);background:var(--bad-soft)\">\n          <div class=\"card-title\" style=\"color:var(--bad)\"><svg class=\"ic\" aria-hidden=\"true\"><use href=\"#i-alert\"></use></svg>备份文件含密钥明文，妥善保管</div>\n          <p class=\"card-sub\" style=\"margin:8px 0 0\">导出的备份里有全部渠道密钥（QQ AppSecret、微信 Secret、ClawBot token 等）和入口密钥，都是明文。谁拿到这个文件，谁就能冒充你的渠道发消息、调用你的入口。不要发给别人、不要传到公开网盘，建议存自己电脑或加密盘里。备份不含面板登录密码，恢复后登录密码不变。</p>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">导出备份</div><div class=\"card-sub\">入口、渠道配置（含微信测试号）、入口密钥、操作日志打包成一个 JSON 文件下载</div></div>\n          <div class=\"form-grid\">\n            <div class=\"field\"><label for=\"bkExportPwd\">登录密码</label><input id=\"bkExportPwd\" class=\"input\" type=\"password\" autocomplete=\"current-password\" placeholder=\"输入面板登录密码\"></div>\n            <div class=\"field\"><label>消息记录</label><label style=\"display:flex;align-items:center;gap:8px;font-weight:400;letter-spacing:0;text-transform:none\"><input id=\"bkIncludeMsgs\" type=\"checkbox\" style=\"width:18px;height:18px\">包含消息记录（微信全文存档）</label></div>\n          </div>\n          <div style=\"margin-top:16px\"><button class=\"btn primary\" id=\"btnBackupExport\" type=\"button\">下载备份 JSON</button></div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-head\"><div class=\"card-title\">导入恢复</div><div class=\"card-sub\">选备份 JSON 覆盖当前配置：入口、渠道、模板、入口密钥全部以备份为准；备份带消息记录时消息也一并替换，没带则保留现有消息</div></div>\n          <div class=\"form-grid\">\n            <div class=\"field\"><label for=\"bkFile\">备份文件</label><input id=\"bkFile\" class=\"input\" type=\"file\" accept=\".json,application/json\"></div>\n            <div class=\"field\"><label for=\"bkImportPwd\">登录密码</label><input id=\"bkImportPwd\" class=\"input\" type=\"password\" autocomplete=\"current-password\" placeholder=\"输入面板登录密码\"></div>\n          </div>\n          <p class=\"card-sub\" id=\"bkImportInfo\" style=\"margin:12px 0 0\"></p>\n          <div style=\"margin-top:16px\"><button class=\"btn danger-solid\" id=\"btnBackupImport\" type=\"button\">导入并覆盖当前配置</button></div>\n        </div>\n      </section>\n    </main>\n  </div>\n</div>\n\n\n\n<!-- ============ 入口渠道多选抽屉（添加/修改入口共用） ============ -->\n<div class=\"chan-mask\" id=\"chanMask\"></div>\n<div class=\"chan-drawer-panel\" id=\"chanDrawer\" role=\"dialog\" aria-modal=\"true\" aria-label=\"选择投递渠道\">\n  <div class=\"chan-grab\"></div>\n  <div class=\"chan-d-head\"><span class=\"chan-d-title\">投递渠道</span><span class=\"chan-count\" id=\"chanDrawerCount\"></span>\n    <button type=\"button\" class=\"chan-d-close\" id=\"chanDrawerClose\" aria-label=\"关闭\">✕</button></div>\n  <div class=\"chan-d-tip\">勾选多个渠道，消息会同时发到所有选中渠道；至少选一个。</div>\n  <div class=\"chan-d-body\" id=\"chanDrawerBody\"></div>\n  <div class=\"chan-d-foot\">\n    <button type=\"button\" class=\"chan-btn-cancel\" id=\"chanDrawerCancel\">取消</button>\n    <button type=\"button\" class=\"chan-btn-ok\" id=\"chanDrawerOk\">确定</button>\n  </div>\n</div>\n\n<!-- ============ 确认弹窗 ============ -->\n<div class=\"modal\" id=\"modal\" role=\"alertdialog\" aria-modal=\"true\" aria-labelledby=\"modalTitle\" aria-describedby=\"modalDesc\">\n  <div class=\"modal-card\">\n    <div class=\"modal-icon\" id=\"modalIcon\"><svg class=\"ic\" aria-hidden=\"true\"><use id=\"modalIconUse\" href=\"#i-trash\"></use></svg></div>\n    <h3 id=\"modalTitle\">确认操作</h3>\n    <p id=\"modalDesc\"></p>\n    <div class=\"modal-actions\">\n      <button class=\"btn\" id=\"modalCancel\" type=\"button\">取消</button>\n      <button class=\"btn danger-solid\" id=\"modalOk\" type=\"button\">删除</button>\n    </div>\n  </div>\n</div>\n\n<div class=\"toast\" id=\"toast\" role=\"status\" aria-live=\"polite\"></div>\n\n<script>\n(function(){\n\"use strict\";\nvar SEC = \"__SEC__\";\nvar API = \"/admin_api/\";\nvar PAGES = {\n  overview: [\"概览\", \"系统运行状态与全部入口\"],\n  send: [\"测试发送\", \"向任意端点发送一条真实测试消息\"],\n  msgs: [\"消息记录\", \"微信推送存档，保留 30 天、最多 3000 条\"],\n  routes: [\"入口管理\", \"添加或删除推送入口\"],\n  oplog: [\"操作日志\", \"面板全部操作记录，最新在前\"],\n  backup: [\"备份恢复\", \"导出/导入全部配置，备份含密钥明文，妥善保管\"],\n  channels: [\"渠道对接\", \"QQ、微信、PushPlus、企业微信、钉钉、飞书、Telegram、Bark、Server酱、通用 Webhook，面板填写优先于绑定\"]\n};\nvar STATE = { status: null, routes: null, eps: [], msgs: [], msgsComplete: true, msgsCursor: null, msgsShown: 50, msgQuery: \"\", via: \"auto\", lastResp: \"\", confirmCb: null, tab: \"overview\" };\nvar root = document.documentElement;\nfunction $(id){ return document.getElementById(id); }\nfunction esc(s){ return String(s == null ? \"\" : s).replace(/[&<>\"']/g, function(c){ return {\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\",'\"':\"&quot;\",\"'\":\"&#39;\"}[c]; }); }\nfunction icon(name){ return '<svg class=\"ic\" aria-hidden=\"true\"><use href=\"#' + name + '\"></use></svg>'; }\nfunction fmt(ts){ if(!ts) return \"—\"; try{ return new Date(Number(ts) + 8 * 3600000).toISOString().replace(\"T\", \" \").slice(0, 19); }catch(e){ return \"—\"; } }\nfunction pretty(s){ if(s == null) return \"\"; if(typeof s !== \"string\"){ try{ return JSON.stringify(s, null, 2); }catch(e){ return String(s); } } try{ return JSON.stringify(JSON.parse(s), null, 2); }catch(e){ return s; } }\nfunction apiFetch(path, opts){ return fetch(API + path, opts).then(function(r){ return r.json(); }); }\nfunction empty(ic, title, desc){ return '<div class=\"empty\">' + icon(ic) + '<b>' + esc(title) + '</b>' + (desc ? '<span>' + esc(desc) + '</span>' : '') + '</div>'; }\nfunction skeleton(n){ var h = \"\"; for(var i = 0; i < n; i++) h += '<div class=\"skel\"></div>'; return h; }\n\n/* ============ Toast / Copy ============ */\nvar toastTimer = null;\nfunction toast(msg, type){\n  var t = $(\"toast\");\n  t.className = \"toast show \" + (type || \"ok\");\n  t.innerHTML = icon(type === \"bad\" ? \"i-alert\" : \"i-check\") + \"<span>\" + esc(msg) + \"</span>\";\n  clearTimeout(toastTimer);\n  toastTimer = setTimeout(function(){ t.className = \"toast\"; }, 1800);\n}\nfunction copyText(text, okMsg){\n  if(!text) return;\n  var done = function(){ toast(okMsg || \"已复制\", \"ok\"); };\n  if(navigator.clipboard && window.isSecureContext){ navigator.clipboard.writeText(text).then(done, function(){ fallbackCopy(text, done); }); }\n  else fallbackCopy(text, done);\n}\nfunction fallbackCopy(text, done){\n  var ta = document.createElement(\"textarea\");\n  ta.value = text; ta.style.position = \"fixed\"; ta.style.top = \"-1000px\"; ta.style.opacity = \"0\";\n  document.body.appendChild(ta); ta.select();\n  try{ document.execCommand(\"copy\"); done(); }catch(e){ toast(\"复制失败，请手动选择\", \"bad\"); }\n  document.body.removeChild(ta);\n}\n\n/* ============ Theme ============ */\nfunction applyTheme(t){ root.setAttribute(\"data-theme\", \"light\"); }\n\n/* ============ Tabs ============ */\nfunction switchTab(tab, noHash){\n  if(!PAGES[tab]) tab = \"overview\";\n  STATE.tab = tab;\n  document.querySelectorAll(\".nav-item\").forEach(function(b){\n    if(b.getAttribute(\"data-tab\") === tab) b.setAttribute(\"aria-current\", \"page\"); else b.removeAttribute(\"aria-current\");\n  });\n  [\"overview\", \"send\", \"msgs\", \"routes\", \"channels\", \"oplog\", \"backup\"].forEach(function(t){ $(\"tab-\" + t).hidden = (t !== tab); });\n  $(\"pageTitle\").textContent = PAGES[tab][0];\n  $(\"pageSub\").textContent = PAGES[tab][1];\n  if(!noHash){ try{ history.replaceState(null, \"\", \"#\" + tab); }catch(e){} }\n  window.scrollTo(0, 0);\n  if(tab === \"overview\") loadStatus();\n  else if(tab === \"send\") loadSendTargets();\n  else if(tab === \"msgs\") loadMsgs();\n  else if(tab === \"routes\") loadRoutes();\n  else if(tab === \"channels\") loadChannels();\n  else if(tab === \"oplog\") loadOpLog();\n}\n\n/* ============ Overview ============ */\nfunction loadStatus(){\n  /* 概览「全部入口」与统计卡入口个数读 routes 统一列表（内置+自定义），\n     不再用 status 写死的入口表；添加/改名/删除/改密钥后随之同步。 */\n  return Promise.all([\n    apiFetch(\"status\"),\n    apiFetch(\"routes\").catch(function(){ return null; })\n  ]).then(function(res){\n    var d = res[0], rd = res[1];\n    if(!d.ok){ renderStatusError(d.error || \"加载失败\"); return; }\n    STATE.status = d;\n    if(rd && rd.ok) STATE.routes = rd.routes || [];\n    renderHero(d);\n    renderStats(d);\n    renderEps(epsFromRoutes(STATE.routes || []));\n    buildTargetsFromRoutes(STATE.routes || []);\n    $(\"navMsgCount\").hidden = !(d.msg_count > 0);\n    $(\"navMsgCount\").textContent = d.msg_count;\n  }).catch(function(e){ renderStatusError(e.message || String(e)); });\n}\nfunction renderStatusError(msg){\n  $(\"heroPulse\").className = \"pulse warn\";\n  $(\"heroTitle\").textContent = \"状态读取失败\";\n  $(\"heroSub\").textContent = msg;\n  $(\"sideDot\").className = \"dot bad\";\n  $(\"sideText\").textContent = \"连接异常\";\n  $(\"stats\").innerHTML = empty(\"i-alert\", \"无法读取状态\", msg);\n}\nfunction renderHero(d){\n  var e = d.env || {};\n  var checks = [[\"入口密钥\", !!e.path_secret_set], [\"消息存档\", !!e.kv]];\n  var miss = checks.filter(function(c){ return !c[1]; }).map(function(c){ return c[0]; });\n  var allOk = miss.length === 0;\n  $(\"heroPulse\").className = \"pulse\" + (allOk ? \"\" : \" warn\");\n  $(\"heroTitle\").textContent = allOk ? \"运行正常\" : (miss.length + \" 项配置待处理\");\n  $(\"heroSub\").textContent = allOk ? \"入口与消息存档均可用\" : (\"未配置：\" + miss.join(\"、\"));\n  $(\"heroHost\").textContent = location.host;\n  $(\"heroTime\").textContent = d.now || \"—\";\n  $(\"sideDot\").className = \"dot\" + (allOk ? \"\" : \" warn\");\n  $(\"sideText\").textContent = allOk ? \"运行正常\" : (miss.length + \" 项待配置\");\n}\nfunction renderStats(d){\n  var e = d.env || {};\n  var epCount = (STATE.routes || []).length;\n  var tiles = [\n    { label: \"全部入口\", ic: \"i-link\", ok: epCount > 0, value: String(epCount), foot: \"个 · 见下方全部入口\" },\n    { label: \"消息存档\", ic: \"i-inbox\", ok: !!e.kv, value: String(d.msg_count || 0), foot: \"条 · 保留 30 天\" },\n    { label: \"入口密钥\", ic: \"i-link\", ok: !!e.path_secret_set, value: e.path_secret_set ? \"已设置\" : \"未设置\", foot: \"入口管理底部可修改\" },\n    { label: \"服务器时间\", ic: \"i-clock\", ok: true, value: d.now ? String(d.now).slice(11) : \"—\", foot: d.now ? String(d.now).slice(0, 10) : \"\" }\n  ];\n  $(\"stats\").innerHTML = tiles.map(function(t){\n    return '<div class=\"stat\"><div class=\"stat-top\"><span class=\"stat-label\">' + esc(t.label) + '</span><span class=\"stat-icon\">' + icon(t.ic) + '</span></div>' +\n      '<div class=\"stat-value\">' + esc(t.value) + '</div>' +\n      '<div class=\"stat-foot\"><span class=\"pill ' + (t.ok ? \"ok\" : \"bad\") + '\">' + (t.ok ? \"正常\" : \"未就绪\") + '</span><span>' + esc(t.foot) + '</span></div></div>';\n  }).join(\"\");\n}\n/* 统一入口列表 -> 概览「全部入口」行；地址用当前密钥现拼，改密钥本地立即生效 */\nfunction epsFromRoutes(list){\n  return (Array.isArray(list) ? list : []).map(function(r){\n    var title = String(r.title || \"\").replace(/^【|】$/g, \"\");\n    var note = [r.channel_label || \"\", title].filter(Boolean).join(\" · \");\n    if((r.channel_types || [r.channel_type]).indexOf(\"wx\") >= 0) note += \"（?via=auto|custom|template）\";\n    return { method: \"POST\", url: location.origin + \"/\" + r.name + \"/\" + SEC, note: note };\n  });\n}\nfunction syncOverviewEps(list){\n  STATE.routes = Array.isArray(list) ? list : [];\n  renderEps(epsFromRoutes(STATE.routes));\n  if(STATE.status) renderStats(STATE.status);\n}\nfunction renderEps(list){ STATE.eps = list || []; drawEps(); }\nfunction drawEps(){\n  var q = ($(\"epSearch\").value || \"\").trim().toLowerCase();\n  var list = (STATE.eps || []).filter(function(ep){ return !q || (ep.url + \" \" + ep.note + \" \" + ep.method).toLowerCase().indexOf(q) >= 0; });\n  if(!list.length){ $(\"eps\").innerHTML = empty(\"i-search\", \"没有匹配的入口\", \"换个关键词试试\"); return; }\n  $(\"eps\").innerHTML = list.map(function(ep){\n    var m = String(ep.method || \"\").toUpperCase();\n    return '<div class=\"ep\"><span class=\"ep-method ' + esc(m) + '\">' + esc(m) + '</span><span class=\"ep-url\">' + esc(ep.url) + '</span>' + (ep.note ? '<span class=\"ep-note\">' + esc(ep.note) + '</span>' : '') +\n      '<button class=\"icon-btn\" type=\"button\" data-copy=\"' + esc(ep.url) + '\" data-copy-toast=\"已复制地址\" title=\"复制地址\" aria-label=\"复制地址\">' + icon(\"i-copy\") + '</button></div>';\n  }).join(\"\");\n}\n/* ============ 测试发送 ============ */\n/* 目标列表动态读「入口管理」的全部入口（内置+自定义），不再写死；\n   添加/改名/删除/改密钥后由 loadRoutes、切到本页、点刷新时重新同步。 */\nvar TARGETS = [];\nfunction buildTargetsFromRoutes(list){\n  list = Array.isArray(list) ? list : [];\n  var targets = list.map(function(r){\n    var title = String(r.title || \"\").replace(/^【|】$/g, \"\");\n    return {\n      g: r.channel_label || \"入口\",\n      id: \"route:\" + r.id,\n      label: \"/\" + r.name + (title ? \" · \" + title : \"\"),\n      kind: r.id === \"nas_notify\" ? \"fnos\" : ((r.channel_types || [r.channel_type]).indexOf(\"wx\") >= 0 ? \"wx\" : \"json\"),\n      path: \"/\" + r.name + \"/\" + SEC\n    };\n  });\n  /* 自检 · 回调（系统目标；微信自检跟随对应入口的当前名字，入口删了就不出现） */\n  [\"wx_tpl_1\", \"wx_tpl_2\"].forEach(function(id){\n    var r = list.filter(function(x){ return x.id === id; })[0];\n    if(r) targets.push({ g: \"自检 · 回调\", id: \"wx_check_\" + id,\n      label: \"微信自检 GET · /\" + r.name, kind: \"get\", path: \"/\" + r.name + \"/\" + SEC });\n  });\n  targets.push({ g: \"自检 · 回调\", id: \"qq_cb\", label: \"QQ机器人1 专属回调验签 · /qq/callback/qq1 (op=13)\", kind: \"cb\", path: \"/qq/callback/qq1\" });\n  targets.push({ g: \"自检 · 回调\", id: \"qq2_cb\", label: \"QQ机器人2 专属回调验签 · /qq/callback/qq2 (op=13)\", kind: \"cb\", path: \"/qq/callback/qq2\" });\n  /* 按渠道分组聚合（同组连续），组序按首次出现 */\n  var groups = [], byGroup = {};\n  targets.forEach(function(t){\n    if(!byGroup[t.g]){ byGroup[t.g] = []; groups.push(t.g); }\n    byGroup[t.g].push(t);\n  });\n  TARGETS = [];\n  var opts = \"\";\n  groups.forEach(function(g){\n    opts += '<optgroup label=\"' + esc(g) + '\">';\n    byGroup[g].forEach(function(t){\n      TARGETS.push(t);\n      opts += '<option value=\"' + esc(t.id) + '\">' + esc(t.label) + '</option>';\n    });\n    opts += \"</optgroup>\";\n  });\n  var sel = $(\"sTarget\"), cur = sel.value;\n  sel.innerHTML = opts;\n  if(cur && TARGETS.some(function(t){ return t.id === cur; })) sel.value = cur;\n  updateTargetUI();\n}\nfunction loadSendTargets(){\n  return apiFetch(\"routes\").then(function(d){\n    if(!d.ok){ toast(d.error || \"入口列表加载失败\", \"bad\"); return; }\n    STATE.routes = d.routes || [];\n    buildTargetsFromRoutes(STATE.routes);\n    syncOverviewEps(STATE.routes);\n  }).catch(function(e){ toast(e.message || \"入口列表加载失败\", \"bad\"); });\n}\nfunction getTarget(){\n  var v = $(\"sTarget\").value;\n  for(var i = 0; i < TARGETS.length; i++) if(TARGETS[i].id === v) return TARGETS[i];\n  return null;\n}\nfunction updateTargetUI(){\n  var t = getTarget(); if(!t) return;\n  $(\"viaField\").hidden = (t.kind !== \"wx\");\n  var noBody = (t.kind === \"get\" || t.kind === \"cb\");\n  $(\"titleField\").classList.toggle(\"dim\", noBody);\n  $(\"contentField\").classList.toggle(\"dim\", noBody);\n  $(\"sTitle\").disabled = noBody;\n  $(\"sContent\").disabled = noBody;\n  var hints = {\n    json: \"发送 JSON：{ title, content }\",\n    fnos: \"发送NAS格式：{ eventId, providerType, level: warning, title, body }\",\n    wx: \"微信卡片只显示 20 字摘要，全文走 /m/<id> 详情页\",\n    get: \"GET 自检请求，不需要标题与内容\",\n    cb: \"发送 op=13 验签请求（plain_token=testtoken123）\"\n  };\n  $(\"contentHint\").textContent = hints[t.kind] || \"\";\n}\nfunction resetSendBtn(){\n  var b = $(\"btnSend\");\n  b.disabled = false;\n  b.innerHTML = icon(\"i-send\") + \"发送\";\n}\nfunction doSend(){\n  var tgt = getTarget(); if(!tgt) return;\n  var title = $(\"sTitle\").value.trim(), content = $(\"sContent\").value;\n  var url = tgt.path, opts = { method: \"GET\" };\n  if(tgt.kind === \"json\"){ opts = { method: \"POST\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify({ title: title, content: content }) }; }\n  else if(tgt.kind === \"fnos\"){ opts = { method: \"POST\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify({ eventId: \"test-\" + Date.now(), providerType: \"test\", level: \"warning\", title: title, body: content }) }; }\n  else if(tgt.kind === \"wx\"){ url += \"?via=\" + encodeURIComponent(STATE.via); opts = { method: \"POST\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify({ title: title, content: content }) }; }\n  else if(tgt.kind === \"cb\"){ opts = { method: \"POST\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify({ op: 13, d: { plain_token: \"testtoken123\", event_ts: \"1700000000\" } }) }; }\n  var btn = $(\"btnSend\");\n  btn.disabled = true;\n  btn.innerHTML = '<span class=\"spinner\"></span>发送中…';\n  $(\"sendInfo\").textContent = \"请求中…\";\n  $(\"btnCopyResp\").hidden = true;\n  $(\"respBox\").innerHTML = '<div class=\"resp-empty\"><span class=\"spinner\"></span><span>等待响应…</span></div>';\n  var t0 = performance.now();\n  fetch(url, opts).then(function(r){\n    return r.text().then(function(txt){ return { status: r.status, txt: txt }; });\n  }).then(function(res){\n    logTestSend(tgt, res.status);\n    showResp(res.txt, res.status, Math.round(performance.now() - t0), url, tgt);\n  }).catch(function(e){\n    logTestSend(tgt, 0);\n    showResp(\"请求失败: \" + (e && e.message ? e.message : e), 0, Math.round(performance.now() - t0), url, tgt);\n  });\n}\nfunction logTestSend(tgt, status){\n  apiFetch(\"op-log\", { method: \"POST\", headers: { \"Content-Type\": \"application/json\" },\n    body: JSON.stringify({ action: \"测试发送\", detail: (tgt.label || tgt.id || \"\") + \" · \" + (status ? (\"HTTP \" + status) : \"网络错误\") }) }).catch(function(){});\n}\nfunction showResp(txt, status, ms, url, tgt){\n  resetSendBtn();\n  var parsed = null;\n  try{ parsed = JSON.parse(txt); }catch(e){}\n  var ok = status >= 200 && status < 300 && (!parsed || parsed.errcode === undefined || parsed.errcode === 0);\n  var h = '<div class=\"resp-meta\"><span class=\"pill ' + (ok ? \"ok\" : \"bad\") + '\">' + icon(ok ? \"i-check\" : \"i-alert\") + (status ? (\"HTTP \" + status) : \"网络错误\") + '</span>' +\n    '<span class=\"pill neutral\">' + icon(\"i-clock\") + ms + ' ms</span>';\n  if(parsed && parsed.errcode !== undefined) h += '<span class=\"pill ' + (parsed.errcode === 0 ? \"ok\" : \"warn\") + '\">errcode ' + esc(parsed.errcode) + '</span>';\n  if(parsed && parsed.via) h += '<span class=\"pill info\">via ' + esc(parsed.via) + '</span>';\n  if(parsed && parsed.errmsg) h += '<span class=\"pill warn\">' + esc(parsed.errmsg) + '</span>';\n  if(parsed && parsed.hint) h += '<span class=\"pill warn\">' + esc(parsed.hint) + '</span>';\n  h += '</div>';\n  h += '<div class=\"push-url\" style=\"margin-bottom:10px\">' + icon(\"i-link\") + '<span class=\"mono\" style=\"font-size:11.5px;color:var(--muted);overflow-wrap:anywhere\">' + esc(url) + '</span></div>';\n  h += '<pre class=\"code\">' + esc(parsed ? JSON.stringify(parsed, null, 2) : (txt || \"（空响应）\")) + '</pre>';\n  h += '<div id=\"respExtra\" style=\"margin-top:10px\"></div>';\n  $(\"respBox\").innerHTML = h;\n  STATE.lastResp = parsed ? JSON.stringify(parsed, null, 2) : (txt || \"\");\n  $(\"btnCopyResp\").hidden = false;\n  $(\"sendInfo\").textContent = ok ? \"发送成功\" : \"请求完成，详见右侧响应\";\n  if(tgt.kind === \"wx\" && ok){\n    loadStatus().then(function(){\n      var w = STATE.status && STATE.status.last_wxtpl;\n      var ex = $(\"respExtra\");\n      if(ex && w && w.url){\n        ex.innerHTML = '<a class=\"btn sm\" target=\"_blank\" rel=\"noopener\" href=\"' + esc(w.url) + '\">' + icon(\"i-external\") + '打开全文页</a> <button class=\"btn sm ghost\" type=\"button\" data-copy=\"' + esc(w.url) + '\" data-copy-toast=\"已复制链接\">' + icon(\"i-copy\") + '复制链接</button>';\n      }\n    });\n  } else {\n    loadStatus();\n  }\n}\n\n/* ============ 消息记录 ============ */\nfunction loadMsgs(cursor){\n  var q = \"kv?prefix=\" + encodeURIComponent(\"msg:\") + (cursor ? \"&cursor=\" + encodeURIComponent(cursor) : \"\");\n  if(!cursor){ STATE.msgsShown = 50; STATE.msgSelected = {}; $(\"msgsList\").innerHTML = skeleton(3); $(\"msgsMore\").innerHTML = \"\"; }\n  return apiFetch(q).then(function(d){\n    if(!d.ok){ $(\"msgsList\").innerHTML = empty(\"i-alert\", \"加载失败\", d.error || \"未知错误\"); return; }\n    var keys = d.keys || [];\n    STATE.msgs = cursor ? STATE.msgs.concat(keys) : keys;\n    STATE.msgsComplete = d.list_complete !== false;\n    STATE.msgsCursor = d.cursor || null;\n    if(cursor) STATE.msgsShown = (STATE.msgsShown || 50) + 50;\n    drawMsgs();\n  }).catch(function(e){ $(\"msgsList\").innerHTML = empty(\"i-alert\", \"加载失败\", e.message || String(e)); });\n}\nfunction drawMsgs(){\n  var list = STATE.msgs.slice().sort(function(a, b){\n    return ((b.metadata && b.metadata.t) || 0) - ((a.metadata && a.metadata.t) || 0);\n  });\n  var q = (STATE.msgQuery || \"\").trim().toLowerCase();\n  if(q) list = list.filter(function(k){\n    var m = k.metadata || {};\n    return ((m.title || \"\") + \" \" + (m.route || \"\") + \" \" + k.name).toLowerCase().indexOf(q) >= 0;\n  });\n  $(\"msgsCount\").textContent = STATE.msgs.length + (STATE.msgsComplete ? \"\" : \"+\") + \" 条\";\n  if(!list.length){\n    $(\"msgsList\").innerHTML = empty(\"i-inbox\", q ? \"没有匹配的消息\" : \"暂无消息记录\", q ? \"换个关键词试试\" : \"在「测试发送」里发一条微信推送，这里就会出现存档\");\n    $(\"msgsMore\").innerHTML = \"\";\n    return;\n  }\n  $(\"msgsList\").innerHTML = list.slice(0, STATE.msgsShown || 50).map(function(k){\n    var m = k.metadata || {}, id = k.name.replace(/^msg:/, \"\");\n    return '<div class=\"msg\"><div class=\"msg-main\"><div class=\"msg-title\">' + esc(m.title || \"（无标题）\") + '</div>' +\n      '<div class=\"msg-meta\">' + (m.route ? '<span class=\"badge-route\">' + esc(m.route) + '</span>' : '') +\n      '<span>' + esc(m.t ? fmt(m.t) : \"时间未知\") + '</span><span class=\"mono\">' + esc(id) + '</span></div></div>' +\n      '<div class=\"msg-actions\"><a class=\"btn sm\" target=\"_blank\" rel=\"noopener\" href=\"/m/' + esc(id) + '\">' + icon(\"i-external\") + '打开</a>' +\n      '<button class=\"icon-btn\" type=\"button\" data-copy=\"' + esc(location.origin + \"/m/\" + id) + '\" data-copy-toast=\"已复制链接\" title=\"复制链接\" aria-label=\"复制链接\">' + icon(\"i-link\") + '</button>' +\n      '<button class=\"icon-btn danger\" type=\"button\" data-del=\"' + esc(k.name) + '\" title=\"删除\" aria-label=\"删除\">' + icon(\"i-trash\") + '</button></div></div>';\n  }).join(\"\");\n  var shown = Math.min(STATE.msgsShown || 50, list.length);\n  if(shown < list.length){\n    $(\"msgsMore\").innerHTML = '<button class=\"btn sm\" type=\"button\" id=\"btnMoreMsgs\">显示更多（已显示 ' + shown + ' / ' + list.length + ' 条）</button>';\n    $(\"btnMoreMsgs\").onclick = function(){ STATE.msgsShown = (STATE.msgsShown || 50) + 50; drawMsgs(); };\n  } else if(!STATE.msgsComplete){\n    $(\"msgsMore\").innerHTML = '<button class=\"btn sm\" type=\"button\" id=\"btnMoreMsgs\">加载更多（已加载 ' + STATE.msgs.length + ' 条）</button>';\n    $(\"btnMoreMsgs\").onclick = function(){ loadMsgs(STATE.msgsCursor); };\n  } else {\n    $(\"msgsMore\").innerHTML = list.length > 50 ? '<span class=\"card-sub\">共 ' + list.length + ' 条，已全部显示</span>' : \"\";\n  }\n}\n\n/* ============ 备份恢复 ============ */\nvar BK_IMPORT_DATA = null;\nfunction bkSummaryText(d){\n  var s = (d && d.summary) || {};\n  var parts = [];\n  if(s.channels != null) parts.push(\"渠道 \" + s.channels + \" 个\");\n  if(s.routes != null) parts.push(\"自定义入口 \" + s.routes + \" 个\");\n  if(d && d.include_messages) parts.push(\"消息记录 \" + (s.messages || 0) + \" 条\");\n  else parts.push(\"不含消息记录\");\n  return parts.join(\" · \");\n}\nfunction bkExport(){\n  var pwd = $(\"bkExportPwd\").value;\n  if(!pwd){ toast(\"导出备份需要输入登录密码\", \"bad\"); $(\"bkExportPwd\").focus(); return; }\n  fetch(API + \"backup/export\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n    body: JSON.stringify({password: pwd, include_messages: $(\"bkIncludeMsgs\").checked})})\n    .then(function(r){\n      var ct = r.headers.get(\"content-type\") || \"\";\n      if(ct.indexOf(\"application/json\") >= 0 && !r.headers.get(\"content-disposition\")){\n        return r.json().then(function(d){ throw new Error((d && d.error) || \"导出失败\"); });\n      }\n      var name = \"webhook-backup.json\";\n      var cd = r.headers.get(\"content-disposition\") || \"\";\n      var m = cd.match(/filename=\"?([^\";]+)\"?/); if(m) name = m[1];\n      return r.blob().then(function(b){ return {blob:b, name:name}; });\n    })\n    .then(function(x){\n      var a = document.createElement(\"a\");\n      a.href = URL.createObjectURL(x.blob); a.download = x.name;\n      document.body.appendChild(a); a.click(); a.remove();\n      setTimeout(function(){ URL.revokeObjectURL(a.href); }, 4000);\n      $(\"bkExportPwd\").value = \"\";\n      toast(\"备份已下载，含密钥明文，妥善保管\", \"ok\");\n    })\n    .catch(function(e){ toast(e.message || \"导出失败\", \"bad\"); });\n}\nfunction bkPickFile(){\n  BK_IMPORT_DATA = null;\n  var f = $(\"bkFile\").files && $(\"bkFile\").files[0];\n  if(!f){ $(\"bkImportInfo\").textContent = \"\"; return; }\n  f.text().then(function(t){\n    var d;\n    try{ d = JSON.parse(t); }catch(e){ $(\"bkImportInfo\").textContent = \"这个文件不是有效的 JSON，选错文件了？\"; return; }\n    if(!d || d.format !== \"webhook-panel-backup\" || !d.kv){\n      $(\"bkImportInfo\").textContent = \"这不是本面板导出的备份文件（缺少 format 标记），不能导入。\"; return;\n    }\n    BK_IMPORT_DATA = d;\n    $(\"bkImportInfo\").textContent = \"备份时间：\" + (d.exported_at || \"未知\") + \" · \" + bkSummaryText(d) + \"。导入会覆盖当前全部配置，入口密钥也以备份为准（旧链接可能失效）。\";\n  }).catch(function(){ $(\"bkImportInfo\").textContent = \"读取文件失败，请重试\"; });\n}\nfunction bkImport(){\n  if(!BK_IMPORT_DATA){ toast(\"先选一个备份 JSON 文件\", \"bad\"); $(\"bkFile\").focus(); return; }\n  var pwd = $(\"bkImportPwd\").value;\n  if(!pwd){ toast(\"导入恢复需要输入登录密码\", \"bad\"); $(\"bkImportPwd\").focus(); return; }\n  confirmDialog(\"导入并覆盖当前配置？\",\n    \"备份时间：\" + (BK_IMPORT_DATA.exported_at || \"未知\") + \"，\" + bkSummaryText(BK_IMPORT_DATA) +\n    \"。当前入口、渠道、模板、入口密钥会被备份完全覆盖\" +\n    (BK_IMPORT_DATA.include_messages ? \"，消息记录也一并替换\" : \"，现有消息记录保留\") +\n    \"。覆盖后不可撤销，建议先导出一份当前备份。\",\n    \"确认导入\", function(){\n      apiFetch(\"backup/import\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n        body: JSON.stringify({password: pwd, backup: BK_IMPORT_DATA})})\n        .then(function(d){\n          $(\"bkImportPwd\").value = \"\";\n          if(d.ok){\n            toast(\"已恢复：\" + bkSummaryText(d), \"ok\");\n            BK_IMPORT_DATA = null; $(\"bkFile\").value = \"\"; $(\"bkImportInfo\").textContent = \"\";\n            loadStatus(); loadRoutes(); loadChannels();\n          } else toast(d.error || \"导入失败\", \"bad\");\n        })\n        .catch(function(){ toast(\"导入请求失败，请重试\", \"bad\"); });\n    }, {icon:\"i-alert\", variant:\"warn\"});\n}\nfunction loadOpLog(){\n  return apiFetch(\"op-log\").then(function(d){\n    if(!d.ok){ $(\"oplogList\").innerHTML = empty(\"i-alert\", \"加载失败\", d.error || \"\"); return; }\n    var list = d.logs || [];\n    $(\"oplogCount\").textContent = list.length + \" 条\";\n    if(!list.length){ $(\"oplogList\").innerHTML = empty(\"i-clock\", \"暂无操作记录\", \"在面板里做增删改等操作，这里就会出现记录\"); return; }\n    $(\"oplogList\").innerHTML = list.map(function(l){\n      return '<div class=\"msg\"><div class=\"msg-main\"><div class=\"msg-title\">' + esc(l.action || \"\") + '</div>' +\n        '<div class=\"msg-meta\"><span>' + esc(l.t ? fmt(l.t) : \"时间未知\") + '</span>' +\n        (l.detail ? '<span>' + esc(l.detail) + '</span>' : '') + '</div></div></div>';\n    }).join(\"\");\n  }).catch(function(e){ $(\"oplogList\").innerHTML = empty(\"i-alert\", \"加载失败\", e.message || String(e)); });\n}\nfunction confirmDialog(title, desc, okLabel, onOk, opts){\n  opts = opts || {};\n  $(\"modalTitle\").textContent = title;\n  $(\"modalDesc\").textContent = desc;\n  $(\"modalOk\").textContent = okLabel;\n  $(\"modalOk\").className = opts.okClass || \"btn danger-solid\";\n  $(\"modalIcon\").className = \"modal-icon\" + (opts.variant === \"warn\" ? \" warn\" : \"\");\n  $(\"modalIconUse\").setAttribute(\"href\", \"#\" + (opts.icon || \"i-trash\"));\n  STATE.confirmCb = onOk;\n  $(\"modal\").classList.add(\"open\");\n  $(\"modalCancel\").focus();\n}\nfunction closeModal(){\n  $(\"modal\").classList.remove(\"open\");\n  STATE.confirmCb = null;\n}\nfunction deleteKey(key){\n  return apiFetch(\"kv/item?key=\" + encodeURIComponent(key), { method: \"DELETE\" }).then(function(d){\n    if(d.ok){\n      toast(\"已删除 \" + key, \"ok\");\n      if(STATE.tab === \"msgs\") loadMsgs();\n      loadStatus();\n    } else {\n      toast(\"删除失败：\" + (d.error || \"未知错误\"), \"bad\");\n    }\n  }).catch(function(e){ toast(\"删除失败：\" + (e.message || e), \"bad\"); });\n}\nfunction askDelete(key){\n  confirmDialog(\"删除这条记录？\", \"将永久删除 \" + key + \"，此操作不可撤销。\", \"删除\", function(){ deleteKey(key); });\n}\n\n/* ============ Global events ============ */\ndocument.addEventListener(\"click\", function(ev){\n  var el = ev.target && ev.target.closest ? ev.target : null;\n  if(!el) return;\n  var c = el.closest(\"[data-copy]\");\n  if(c){ copyText(c.getAttribute(\"data-copy\"), c.getAttribute(\"data-copy-toast\") || \"已复制\"); return; }\n  var del = el.closest(\"#tab-msgs [data-del]\");\n  if(del){ askDelete(del.getAttribute(\"data-del\")); return; }\n});\ndocument.addEventListener(\"keydown\", function(ev){\n  if(ev.key === \"Escape\"){\n    if($(\"modal\").classList.contains(\"open\")) closeModal();\n  }\n});\n\nfunction init(){\n  applyTheme(\"light\");\n  \n  document.querySelectorAll(\".nav-item\").forEach(function(b){\n    b.onclick = function(){ switchTab(b.getAttribute(\"data-tab\")); };\n  });\n  $(\"btnRefresh\").onclick = function(){\n    var p;\n    if(STATE.tab === \"send\") p = loadSendTargets();\n    else if(STATE.tab === \"msgs\") p = loadMsgs();\n    else if(STATE.tab === \"routes\") p = loadRoutes();\n    else if(STATE.tab === \"channels\") p = loadChannels();\n    else if(STATE.tab === \"oplog\") p = loadOpLog();\n    else p = loadStatus();\n    Promise.resolve(p).then(function(){ toast(\"已刷新\", \"ok\"); });\n  };\n\n  $(\"secShow\").onclick = function(){\n    SEC_SHOWN = !SEC_SHOWN;\n    $(\"secCurrent\").value = SEC_SHOWN ? SEC_VALUE : (\"••••\" + String(SEC_VALUE).slice(-4));\n    $(\"secShow\").textContent = SEC_SHOWN ? \"隐藏\" : \"显示\";\n  };\n  $(\"secCopy\").onclick = function(){ copyText(SEC_VALUE, \"已复制入口密钥\"); };\n  $(\"secSave\").onclick = function(){\n    var v = $(\"secNew\").value.trim();\n    var pwd = $(\"secPwd\").value;\n    if(!/^[A-Za-z0-9_-]{6,64}$/.test(v)){ toast(\"密钥只能字母/数字/-/_，6-64位\", \"bad\"); return; }\n    if(v === SEC_VALUE){ toast(\"和当前密钥一样，没改\", \"bad\"); return; }\n    if(!pwd){ toast(\"修改入口密钥需要输入登录密码\", \"bad\"); $(\"secPwd\").focus(); return; }\n    confirmDialog(\"改入口密钥？\", \"所有入口链接立即换成新密钥，旧链接全部失效，要同步更新调用方。\", \"修改密钥\", function(){\n      apiFetch(\"path-secret\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"}, body:JSON.stringify({secret:v, password:pwd})})\n        .then(function(d){ $(\"secPwd\").value = \"\"; if(d.ok){ $(\"secNew\").value = \"\"; toast(\"入口密钥已修改，旧链接已失效\", \"ok\"); applyNewSecret(d.secret); }\n          else toast(d.error || \"修改失败\", \"bad\"); });\n    }, {icon:\"i-shield\", variant:\"warn\", okClass:\"btn primary\"});\n  };\n  $(\"secReset\").onclick = function(){\n    var pwd = $(\"secPwd\").value;\n    if(!pwd){ toast(\"恢复默认密钥需要输入登录密码\", \"bad\"); $(\"secPwd\").focus(); return; }\n    confirmDialog(\"恢复默认密钥？\", \"入口链接换回迁移前的默认密钥，当前链接失效。\", \"恢复默认\", function(){\n      apiFetch(\"path-secret/reset\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"}, body:JSON.stringify({password:pwd})})\n        .then(function(d){ $(\"secPwd\").value = \"\"; if(d.ok){ toast(\"已恢复默认密钥\", \"ok\"); applyNewSecret(d.secret); }\n          else toast(d.error || \"恢复失败\", \"bad\"); });\n    }, {icon:\"i-shield\", variant:\"warn\", okClass:\"btn primary\"});\n  };\n  $(\"mgAdd\").onclick = function(){\n    var chans = collectRouteChans(\"mgChans\");\n    if(!chans.length){ toast(\"至少勾选一个投递渠道\", \"bad\"); return; }\n    apiFetch(\"routes\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n      body:JSON.stringify({name:$(\"mgName\").value, title:$(\"mgTitle\").value, channels:chans})})\n      .then(function(d){ if(d.ok){ toast(\"入口已添加\", \"ok\"); $(\"mgName\").value=\"\"; $(\"mgTitle\").value=\"\"; loadRoutes(); } else toast(d.error || \"添加失败\", \"bad\"); });\n  };\n  $(\"reCancel\").onclick = function(){ $(\"routeEditBox\").hidden = true; };\n  $(\"reSave\").onclick = function(){\n    if(!STATE.editRouteId) return;\n    var chans = collectRouteChans(\"reChans\");\n    if(!chans.length){ toast(\"至少勾选一个投递渠道\", \"bad\"); return; }\n    apiFetch(\"routes/update\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n      body:JSON.stringify({id:STATE.editRouteId, name:$(\"reName\").value, title:$(\"reTitle\").value, channels:chans})})\n      .then(function(d){ if(d.ok){ toast(\"入口已修改，新地址：\" + d.route.url, \"ok\"); $(\"routeEditBox\").hidden = true; loadRoutes(); } else toast(d.error || \"修改失败\", \"bad\"); });\n  };\n  $(\"chanEditCancel\").onclick = function(){ $(\"chanEditBox\").hidden = true; CHAN_EDIT_ID = null; };\n  $(\"chanSave\").onclick = function(){\n    var id = CHAN_EDIT_ID;\n    if(!id){ toast(\"先在列表里点一个渠道的「修改」\", \"bad\"); return; }\n    var values = {};\n    Object.keys(CHAN_VALUES).forEach(function(k){\n      var p = k.split(\":\");\n      if(p[0] === id && String(CHAN_VALUES[k]).trim()) values[p[1]] = String(CHAN_VALUES[k]).trim();\n    });\n    var editCh0 = CHAN_LIST.filter(function(c){ return c.id === id; })[0];\n    document.querySelectorAll(\"#chanEditFields [data-key]\").forEach(function(i){\n      if(!i.value.trim()) return;\n      var f0 = editCh0 && (editCh0.fields || []).filter(function(f){ return f.key === i.getAttribute(\"data-key\"); })[0];\n      if(f0 && f0.options && i.value === (f0.value || f0.default)) return; /* 下拉没改不算修改 */\n      values[i.getAttribute(\"data-key\")] = i.value.trim();\n    });\n    if(editCh0 && editCh0.type === \"qq\"){\n      var ttSel = $(\"chanEditTargetType\");\n      if(ttSel && ttSel.value && ttSel.value !== (ttSel.getAttribute(\"data-prev\") || \"user\"))\n        values.target_type = ttSel.value;\n    }\n    var nameEl = $(\"chanName\");\n    var editCh = editCh0;\n    var payload = {id:id, name:nameEl ? nameEl.value : \"\", values:values};\n    if(editCh && editCh.type === \"wx\") payload.templates = collectWxTemplates(\"chanEditTemplates\");\n    apiFetch(\"channels\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n      body:JSON.stringify(payload)})\n      .then(function(d){\n        if(d.ok){ toast(\"已保存，改了 \" + d.changed + \" 项，立即生效\", \"ok\"); CHAN_VALUES = {};\n          $(\"chanEditBox\").hidden = true; CHAN_EDIT_ID = null; CHAN_EDIT_TEMPLATES = null; CHAN_EDIT_TPL_DIRTY = false;\n          loadChannels(); loadRoutes(); }\n        else toast(d.error || \"保存失败\", \"bad\");\n      });\n  };\n  $(\"chanAddType\").onchange = renderChanAddFields;\n  $(\"chanAddSave\").onclick = function(){\n    var values = {};\n    document.querySelectorAll(\"#chanAddFields [data-addkey]\").forEach(function(i){ if(i.value.trim()) values[i.getAttribute(\"data-addkey\")] = i.value.trim(); });\n    if($(\"chanAddType\").value === \"qq\") values.target_type = $(\"chanAddTargetType\").value;\n    var addPayload = {type:$(\"chanAddType\").value, name:$(\"chanAddName\").value, values:values};\n    if(addPayload.type === \"wx\") addPayload.templates = collectWxTemplates(\"chanAddTemplates\");\n    apiFetch(\"channels/add\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n      body:JSON.stringify(addPayload)})\n      .then(function(d){\n        if(d.ok){ toast(\"渠道已添加\", \"ok\"); $(\"chanAddName\").value = \"\"; CHAN_ADD_VALUES = {}; CHAN_ADD_TEMPLATES = null;\n          var cb = d.channel && d.channel.callback_url;\n          var resEl = $(\"chanAddResult\");\n          if(resEl){\n            resEl.innerHTML = cb ?\n              '<div class=\"cb-box\" style=\"margin-top:14px\"><b>已生成专属回调地址</b>' +\n              '<div class=\"route-url\">' + esc(cb) + '</div>' +\n              '<div style=\"display:flex;gap:8px;margin-top:8px;flex-wrap:wrap\"><button class=\"btn sm\" data-chan-cb=\"' + esc(cb) + '\" type=\"button\">复制回调地址</button></div>' +\n              '<p class=\"card-sub\" style=\"margin:8px 0 0\">每个 QQ 渠道的回调地址都不一样，复制旧机器人的没用。现在去 QQ 开放平台这个机器人的设置里，把「回调地址 / 事件订阅地址」填成上面这个新地址，保存时平台发 op=13 验签请求，本面板用这个渠道的 AppSecret 自动应答，通过即对接完成。</p></div>' : \"\";\n            bindChanCbCopy(\"#chanAddResult\");\n            if(cb) resEl.scrollIntoView({behavior:\"smooth\", block:\"center\"});\n          }\n          loadChannels(); loadRoutes(); }\n        else toast(d.error || \"添加失败\", \"bad\");\n      });\n  };\n  initChanDrawer();\n  buildTargetsFromRoutes([]);\n  loadSendTargets();\n  $(\"sTarget\").onchange = updateTargetUI;\n  updateTargetUI();\n  $(\"viaSeg\").addEventListener(\"click\", function(ev){\n    var b = ev.target.closest(\"button[data-via]\");\n    if(!b) return;\n    STATE.via = b.getAttribute(\"data-via\");\n    $(\"viaSeg\").querySelectorAll(\"button\").forEach(function(x){ x.setAttribute(\"aria-pressed\", x === b ? \"true\" : \"false\"); });\n  });\n  $(\"btnSend\").onclick = doSend;\n  $(\"btnCopyResp\").onclick = function(){ copyText(STATE.lastResp, \"已复制响应\"); };\n  $(\"epSearch\").addEventListener(\"input\", drawEps);\n  $(\"btnMsgs\").onclick = function(){ loadMsgs(); };\n  $(\"msgSearch\").addEventListener(\"input\", function(){ STATE.msgQuery = $(\"msgSearch\").value; STATE.msgsShown = 50; drawMsgs(); });\n  $(\"btnOplog\").onclick = function(){ loadOpLog(); };\n  $(\"btnBackupExport\").onclick = bkExport;\n  $(\"bkFile\").onchange = bkPickFile;\n  $(\"btnBackupImport\").onclick = bkImport;\n  $(\"modalCancel\").onclick = closeModal;\n  $(\"modalOk\").onclick = function(){\n    var cb = STATE.confirmCb;\n    closeModal();\n    if(cb) cb();\n  };\n  $(\"modal\").addEventListener(\"click\", function(ev){ if(ev.target === $(\"modal\")) closeModal(); });\n  var h = (location.hash || \"\").replace(\"#\", \"\");\n  switchTab(PAGES[h] ? h : \"overview\", true);\n}\n\n/* ============ 入口管理 / 渠道对接 ============ */\nvar SEC_SHOWN = false, SEC_VALUE = \"\";\nfunction applyNewSecret(next){\n  SEC = next; SEC_VALUE = next;\n  /* 先用新密钥本地重建测试发送与概览入口地址，再拉最新入口列表同步 */\n  buildTargetsFromRoutes(STATE.routes || []);\n  renderEps(epsFromRoutes(STATE.routes || []));\n  loadRoutes(); loadStatus();\n}\nfunction loadPathSecret(){\n  return apiFetch(\"path-secret\").then(function(d){\n    if(!d.ok) return;\n    SEC_VALUE = d.secret || SEC;\n    $(\"secCurrent\").value = SEC_SHOWN ? SEC_VALUE : (d.masked || \"••••\");\n    $(\"secSource\").textContent = d.source === \"panel\" ? \"来源：KV（面板修改/变量迁移）\" : \"来源：默认密钥（还没改过，去入口管理底部改）\";\n  }).catch(function(){});\n}\nfunction loadRoutes(){\n  loadPathSecret();\n  return apiFetch(\"routes\").then(function(d){\n    if(!d.ok){ toast(d.error || \"加载失败\", \"bad\"); return; }\n    var list = d.routes || [];\n    $(\"routesList\").innerHTML = list.length ? list.map(function(r){\n      var pills = (r.channels && r.channels.length ? r.channels : [{channel_label:r.channel_label, template_label:r.template_label}]).map(function(c){\n        return ' <span class=\"pill\">' + esc(c.channel_label) + '</span>' +\n          (c.template_label ? ' <span class=\"pill\">模板·' + esc(c.template_label) + '</span>' : '');\n      }).join(\"\");\n      return '<div class=\"route-row\"><div class=\"route-main\"><div class=\"route-name\">' + esc(r.title || r.name) + pills +\n        '</div><div class=\"route-url\">' + esc(r.url) + '</div></div>' +\n        '<button class=\"btn sm\" data-copy=\"' + esc(r.url) + '\" type=\"button\">复制</button>' +\n        '<button class=\"btn sm\" data-edit=\"' + esc(r.id) + '\" type=\"button\">修改</button>' +\n        '<button class=\"btn sm danger\" data-del=\"' + esc(r.id) + '\" data-del-name=\"' + esc(r.name) + '\" type=\"button\">删除</button></div>';\n    }).join(\"\") : empty(\"i-link\", \"还没有入口\", \"在下面添加一个吧\");\n    STATE.channelMeta = d.channel_meta || {};\n    STATE.routeChannels = d.channels || {};\n    /* 渠道增删改后 loadRoutes 同步到这里：添加/修改入口的渠道勾选一并刷新（保留当前勾选），不用重开编辑框 */\n    renderRouteChanChecks(\"mgChans\", collectRouteChans(\"mgChans\"));\n    renderRouteChanChecks(\"reChans\", collectRouteChans(\"reChans\"));\n    document.querySelectorAll(\"#tab-routes [data-copy]\").forEach(function(b){ b.onclick = function(){ copyText(b.getAttribute(\"data-copy\"), \"已复制入口地址\"); }; });\n    document.querySelectorAll(\"#tab-routes [data-del]\").forEach(function(b){ b.onclick = function(){\n      var delId = b.getAttribute(\"data-del\"), delName = b.getAttribute(\"data-del-name\");\n      confirmDialog(\"彻底删除入口「\" + delName + \"」？\", \"删除后不可恢复，旧链接立即失效（返回 404）。\", \"彻底删除\", function(){\n        apiFetch(\"routes/delete\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"}, body:JSON.stringify({id:delId, name:delName})})\n          .then(function(d2){ if(d2.ok){ toast(\"已删除\", \"ok\"); loadRoutes(); } else toast(d2.error || \"删除失败\", \"bad\"); });\n      });\n    }; });\n    STATE.routes = list; STATE.routeChannels = d.channels || {};\n    buildTargetsFromRoutes(list);\n    syncOverviewEps(list);\n    document.querySelectorAll(\"#tab-routes [data-edit]\").forEach(function(b){ b.onclick = function(){\n      var r = (STATE.routes || []).filter(function(x){ return x.id === b.getAttribute(\"data-edit\"); })[0];\n      if(!r) return;\n      STATE.editRouteId = r.id;\n      $(\"reName\").value = r.name;\n      $(\"reTitle\").value = (r.title || \"\").replace(/^【|】$/g, \"\");\n      renderRouteChanChecks(\"reChans\", (r.channels && r.channels.length ? r.channels : [{channel:r.channel, template:r.template || \"\"}]));\n      $(\"routeEditBox\").hidden = false;\n      $(\"routeEditBox\").scrollIntoView({behavior:\"smooth\", block:\"nearest\"});\n    }; });\n  }).catch(function(e){ toast(e.message || \"加载失败\", \"bad\"); });\n}\nvar CHAN_LIST = [], CHAN_TYPES = {}, CHAN_VALUES = {}, CHAN_ADD_VALUES = {}, CHAN_EDIT_ID = null;\n\n/* ===== 渠道对接完整流程（添加/编辑处展示） ===== */\nvar CHAN_GUIDES = {\n  qq: [\"打开 QQ 开放平台（q.qq.com）登录，创建机器人应用，拿到 AppID 和 AppSecret，填到下面对应字段。\",\n       \"点「添加渠道」后会立即生成这个机器人专属的回调地址（每个 QQ 渠道都不一样，复制旧机器人的没用）；把新生成的地址填到开放平台机器人设置里的「回调地址 / 事件订阅地址」（添加成功后当场展示，列表和修改里也可复制）；保存时平台会发 op=13 验签请求，本面板已内置 Ed25519 验签（用该渠道的 AppSecret 签名），不用自己处理，填对地址即可通过。\",\n       \"目标类型在「QQ机器人」那一行后面那一行选（用户（私聊）/群聊），添加时在类型行下方、修改时在标题行下方；目标 openid：私聊填用户 openid、群聊填群 openid。openid 可从回调事件里看（先给机器人发条消息，回调会带上发送者/群的 openid），或在开放平台相关页面查看。\",\n       \"填完保存，去「入口管理」添加入口勾选这个渠道（可多选，同时发到所有勾选渠道），或「测试发送」选对应入口发一条验证。\"],\n  wx: [\"打开微信公众平台接口测试号（mp.weixin.qq.com/debug/cgi-bin/sandbox），扫码登录，拿到测试号 AppID 和 Secret，填到下面。\",\n       \"用微信扫测试号二维码关注，关注后在测试号页面拿到自己的 openid，填「微信接收 openid」。\",\n       \"在测试号页面新建模板消息模板，模板内容须含 {{keyword1.DATA}}（摘要）和 {{keyword2.DATA}}（时间），可带 {{first.DATA}}/{{remark.DATA}}；字段对不上会报 errcode 47003，在下面「微信测试号模板列表」里添加：名字随便起（如 示例模板1、示例模板2、订单通知），模板ID 填测试号页面给的那串；可添加多个、改名、删除。初始渠道自带「通用模板」（第一条）和「示例模板1」「示例模板2」（来自旧绑定）（模板ID留空待填，内容格式 {{first.DATA}} 内容：{{keyword1.DATA}} 时间：{{keyword2.DATA}} {{remark.DATA}}）三条，不用可删。\",\n       \"去「入口管理」添加/修改入口时勾选这个微信渠道（可与其它渠道多选），在它那一行选要用哪个模板；旧入口 wx_tpl_1 / wx_tpl_2 分别对应初始两条，改名/改ID 自动跟随，删掉对应条目后旧入口就没有模板了。\",\n       \"保存后用入口或测试发送验证：默认先发客服消息（明文，须48小时内给测试号发过消息，超时 errcode 45015 自动退模板卡片），模板卡片点开是全文页；测试发送响应里看 errcode/errmsg/hint 定位（43004未关注、40003 openid不对、40037模板ID不对、40125 Secret不对）；调用时加 ?via=auto|custom|template 选投递方式、?template=名字 临时换模板。\"],\n  pushplus: [\"打开 pushplus.plus 登录（微信扫码），在个人中心拿到 token，填到下面。\",\n       \"渠道 channel 不填默认 qq；想走微信/邮件等填对应值（wechat/mail/cp/sms/webhook 等，以 PushPlus 官网为准），并先在官网绑定好对应接收方式。\",\n       \"保存后添加入口选这个渠道，或测试发送验证。\"],\n  wecom: [\"企业微信里建一个群，群设置 → 群机器人 → 添加机器人，复制 Webhook 地址。\",\n       \"把完整地址（或 key= 后面那串）填到下面，保存。\",\n       \"添加入口选这个渠道或测试发送，群里收到 markdown 消息即对接成功。\"],\n  dingtalk: [\"钉钉群 → 群设置 → 智能群助手 → 添加机器人 → 自定义机器人，复制 Webhook 地址。\",\n       \"安全设置选「加签」的话把 SEC 开头的 Secret 一并记下；选关键词/IP 的按钉钉要求设置。\",\n       \"把完整地址（或 access_token 那串）和加签 Secret（选了加签才填）填到下面，保存后测试发送验证。\"],\n  feishu: [\"飞书群 → 设置 → 群机器人 → 添加机器人 → 自定义机器人，复制 Webhook 地址。\",\n       \"如果开了「签名校验」，把签名 Secret 一并记下。\",\n       \"把完整地址（或最后那串 token）和签名 Secret（开了才填）填到下面，保存后测试发送验证。\"],\n  telegram: [\"在 Telegram 里找 @BotFather，发送 /newbot 按提示建机器人，拿到 Bot Token，填到下面。\",\n       \"先给机器人发一条消息（或把机器人拉进群），再拿到 Chat ID：私聊可用 @userinfobot 查自己的 ID，群组 ID 一般是负数。\",\n       \"填 Token + Chat ID 保存，测试发送验证。\"],\n  bark: [\"iPhone 装 Bark App，打开就能看到本机 Device Key，填到下面。\",\n       \"服务器地址不填用官方 api.day.app；自建 Bark Server 的填自己服务器地址。\",\n       \"保存后测试发送，手机收到 Bark 推送即成功。\"],\n  serverchan: [\"打开 sct.ftqq.com（Server酱）登录，绑定微信推送通道，拿到 SendKey，填到下面。\",\n       \"保存后测试发送，微信收到 Server酱 消息即成功。\"],\n  clawbot: [\"微信需 8.0.70 以上（安卓 8.69 以上）：微信「我 → 设置 → 插件」里启用 ClawBot，启用后微信里会多一个「微信ClawBot」联系人。功能灰度中，没这个插件入口说明还没灰度到，暂时用不了。\",\n       \"上面名字起好（如 微信ClawBot），点「获取扫码绑定二维码」，用微信扫面板显示的二维码并在手机上确认绑定；bot_token 会自动存好，不用手填（下面字段是手动兜底）。\",\n       \"绑定后先在微信里打开「微信ClawBot」联系人，随便发一条消息激活；再到下面列表这个渠道点「修改」，点「获取 context_token」（可能要等几十秒），拿到才算激活完成。\",\n       \"激活后去「入口管理」添加/修改入口勾选这个渠道（可与 QQ、PushPlus 等多选并行），或测试发送验证，通知会发到你微信的 ClawBot 私聊。\",\n       \"注意：只能发给绑定者本人私聊，不能发好友、不能进群。context_token 不是永久的：约 24 小时窗口、每个 token 只有约 10 条发送额度（连发太快也会被限），用完第二条就发不出去（ret=-2）。面板发送前会自动拉最新入站消息刷新 token，失败会自动重试、去掉 token 再试；还发不出时，在微信里给「微信ClawBot」随便回一条消息换新 token，再发即可，不用重新扫码。腾讯可限速或终止该功能，别把它当唯一通知渠道。\"],\n  smtp: [\"QQ 邮箱：登录 mail.qq.com → 设置 → 账号 → POP3/IMAP/SMTP 服务 → 开启 IMAP/SMTP 服务，按提示验证（短信或手机 QQ 扫码）生成 16 位授权码（只显示一次，复制保存）。SMTP 服务器填 smtp.qq.com，端口 465，账号填 QQ 邮箱，密码填授权码（不是 QQ 密码），发件邮箱填同一个 QQ 邮箱。\",\n       \"域名邮箱：用服务商给的 SMTP 服务器和端口（常见 465 隐式 TLS 或 587 STARTTLS，如腾讯企业邮 smtp.exmail.qq.com、阿里云邮 smtp.qiye.aliyun.com、Gmail smtp.gmail.com 需应用专用密码），账号一般是完整邮箱地址，密码填邮箱密码或服务商给的客户端授权码，发件邮箱填这个邮箱本身（多数服务商不许伪造其他发件地址）。\",\n       \"把 SMTP 服务器、端口、账号、授权码/密码、发件邮箱、收件邮箱填到下面（收件邮箱多个用英文逗号隔开，可发给任意邮箱，不用域名），保存。\",\n       \"保存后添加入口选这个渠道，或测试发送验证：收件邮箱收到邮件即对接成功。报错看 SMTP 回复码：535 多半账号/授权码不对或异地 IP 风控（去邮箱网页版确认 SMTP 已开启、授权码没过期），504 多半服务器/端口填错或认证方式不被接受（面板已自动换 LOGIN/PLAIN 重试），550 多半发件邮箱和账号不一致或被拒收，连接超时多半服务器/端口填错（465 和 587 别混）。授权码只存面板，别外泄；泄露去邮箱设置关闭 SMTP 服务即失效。\"],\n  webhook: [\"准备一个能接收 POST 的地址（自己的服务/其他平台的 Webhook 接收端），填到下面。\",\n       \"本面板会 POST JSON，内容含 title/content/text/time/source；对方要鉴权的话填 Bearer Token，会带 Authorization: Bearer 头。\",\n       \"保存后测试发送，看对方是否收到 JSON。\"]\n};\nfunction chanGuideHtml(type, extra){\n  var steps = CHAN_GUIDES[type];\n  if(!steps) return \"\";\n  return '<div class=\"chan-guide\"><b>对接流程</b><ol>' +\n    steps.map(function(s){ return \"<li>\" + esc(s) + \"</li>\"; }).join(\"\") +\n    (extra ? \"<li>\" + extra + \"</li>\" : \"\") + \"</ol></div>\";\n}\nfunction qqCallbackUrl(ch){\n  if(!ch || ch.type !== \"qq\") return \"\";\n  if(ch.callback_url) return ch.callback_url;\n  return location.origin + \"/qq/callback/\" + encodeURIComponent(ch.id);\n}\nfunction qqLegacyCallbackUrl(ch){\n  if(!ch || ch.type !== \"qq\") return \"\";\n  if(ch.legacy_callback_url) return ch.legacy_callback_url;\n  if(ch.id === \"qq1\") return location.origin + \"/qq/callback\";\n  if(ch.id === \"qq2\") return location.origin + \"/qq2/callback\";\n  return \"\";\n}\nfunction bindChanCbCopy(scope){\n  document.querySelectorAll(scope + \" [data-chan-cb]\").forEach(function(b){\n    b.onclick = function(){ copyText(b.getAttribute(\"data-chan-cb\"), \"已复制回调地址\"); };\n  });\n}\nvar CHAN_ADD_TEMPLATES = null, CHAN_EDIT_TEMPLATES = null, CHAN_EDIT_TPL_DIRTY = false;\n/* 微信测试号模板列表编辑器：名字+模板ID，可增删改；scope 是容器 id */\nfunction wxTplEditorHtml(list){\n  var rows = (list && list.length ? list : []).map(function(t){\n    return '<div class=\"tpl-row\" data-tpl-row data-tpl-entry=\"' + esc(t.id || \"\") + '\">' +\n      '<input class=\"input\" data-tpl-name placeholder=\"模板名字，如 订单通知\" autocomplete=\"off\" value=\"' + esc(t.name || \"\") + '\">' +\n      '<input class=\"input tpl-id mono\" data-tpl-templateid placeholder=\"模板ID（测试号页面给的那串）\" autocomplete=\"off\" value=\"' + esc(t.template_id || \"\") + '\">' +\n      '<button class=\"btn sm danger\" data-tpl-del type=\"button\">删除</button></div>';\n  }).join(\"\");\n  return '<div class=\"tpl-box\"><b>微信测试号模板列表</b>' +\n    '<p class=\"card-sub\" style=\"margin:6px 0 0\">每个模板起个名字、填模板ID，可添加多个；入口选微信渠道时再选要用哪个。删掉模板后，绑它的入口要重新选。<br>「通用模板」模板ID留空待填：在测试号页面新建模板，内容格式建议 {{first.DATA}} 内容：{{keyword1.DATA}} 时间：{{keyword2.DATA}} {{remark.DATA}}，把生成的模板ID填进来。</p>' +\n    (rows || '<p class=\"card-sub\" style=\"margin:8px 0 0\">还没有模板，点下面添加。</p>') +\n    '<div style=\"margin-top:10px\"><button class=\"btn sm\" data-tpl-add type=\"button\">+ 添加模板</button></div></div>';\n}\nfunction collectWxTemplates(scope){\n  var out = [];\n  document.querySelectorAll(\"#\" + scope + \" [data-tpl-row]\").forEach(function(row){\n    var name = row.querySelector(\"[data-tpl-name]\").value.trim();\n    var tid = row.querySelector(\"[data-tpl-templateid]\").value.trim();\n    if(!name && !tid) return;\n    out.push({id: row.getAttribute(\"data-tpl-entry\") || \"\", name: name, template_id: tid});\n  });\n  return out;\n}\nfunction bindWxTplEditor(scope, onChange){\n  var box = $(scope); if(!box) return;\n  box.querySelectorAll(\"[data-tpl-name],[data-tpl-templateid]\").forEach(function(i){\n    i.addEventListener(\"input\", onChange);\n  });\n  box.querySelectorAll(\"[data-tpl-del]\").forEach(function(b){ b.onclick = function(){\n    var row = b.closest(\"[data-tpl-row]\"); if(row) row.remove(); onChange();\n  }; });\n  box.querySelectorAll(\"[data-tpl-add]\").forEach(function(b){ b.onclick = function(){\n    var list = collectWxTemplates(scope);\n    list.push({id:\"\", name:\"\", template_id:\"\"});\n    box.innerHTML = wxTplEditorHtml(list);\n    bindWxTplEditor(scope, onChange); onChange();\n    var inputs = box.querySelectorAll(\"[data-tpl-name]\");\n    if(inputs.length) inputs[inputs.length - 1].focus();\n  }; });\n}\n/* 入口投递渠道多选 · 抽屉式：表单只显示已选标签，点开抽屉勾选（添加/修改入口共用一个抽屉）；\n   抽屉里改的是草稿，取消不生效、确定才回填；微信渠道在抽屉里按渠道选模板 */\nvar ROUTE_CHAN_SEL = {};   /* boxId -> [{channel, template}] 表单已生效的选择 */\nvar ROUTE_DRAWER = null;   /* {boxId, draft:{channelId: template}} 抽屉草稿 */\nvar CHAN_TYPE_LABELS = {qq:\"QQ机器人\", pushplus:\"PushPlus\", wx:\"微信测试号\", wecom:\"企业微信机器人\",\n  dingtalk:\"钉钉机器人\", feishu:\"飞书机器人\", telegram:\"Telegram Bot\", bark:\"Bark\",\n  serverchan:\"Server酱\", webhook:\"通用 Webhook\", clawbot:\"微信ClawBot\"};\nfunction routeChanTplName(id, tplId){\n  var tpls = ((STATE.channelMeta || {})[id] || {}).templates || [];\n  var t = tpls.filter(function(x){ return x.id === tplId; })[0];\n  return t ? t.name : \"\";\n}\nfunction renderRouteChanChecks(boxId, selected){\n  var box = $(boxId); if(!box) return;\n  var names = STATE.routeChannels || {};\n  var ids = Object.keys(names);\n  var sel = (selected || []).filter(function(c){ return c && names[c.channel]; })\n    .map(function(c){ return {channel: c.channel, template: c.template || \"\"}; });\n  ROUTE_CHAN_SEL[boxId] = sel;\n  var cnt = $(boxId + \"Count\");\n  if(cnt) cnt.textContent = sel.length ? (\"已选 \" + sel.length) : \"\";\n  if(!ids.length){ box.innerHTML = '<div class=\"card-sub\">还没有渠道，先去「渠道对接」添加</div>'; return; }\n  var tags = sel.map(function(c){\n    var meta = (STATE.channelMeta || {})[c.channel] || {};\n    var tplName = meta.type === \"wx\" ? (routeChanTplName(c.channel, c.template) || \"默认模板\") : \"\";\n    return '<span class=\"chan-tag\">' + esc(names[c.channel]) +\n      (tplName ? '<span class=\"chan-tag-tpl\">' + esc(tplName) + '</span>' : \"\") +\n      '<span class=\"chan-tag-x\" data-chan-remove=\"' + esc(c.channel) + '\" title=\"移除\">✕</span></span>';\n  }).join(\"\");\n  box.innerHTML = '<button type=\"button\" class=\"chan-trigger\" data-chan-open=\"' + esc(boxId) + '\" aria-haspopup=\"dialog\">' +\n    '<span class=\"chan-tags\">' + (tags || '<span class=\"chan-empty\">还没选渠道，点这里选择</span>') + '</span>' +\n    '<span class=\"chan-chev\">选择 ›</span></button>';\n  box.querySelector(\"[data-chan-open]\").onclick = function(){ openChanDrawer(boxId); };\n  box.querySelectorAll(\"[data-chan-remove]\").forEach(function(x){\n    x.onclick = function(e){\n      e.stopPropagation();\n      renderRouteChanChecks(boxId, (ROUTE_CHAN_SEL[boxId] || []).filter(function(c){\n        return c.channel !== x.getAttribute(\"data-chan-remove\");\n      }));\n    };\n  });\n}\nfunction collectRouteChans(boxId){\n  return (ROUTE_CHAN_SEL[boxId] || []).map(function(c){ return {channel: c.channel, template: c.template || \"\"}; });\n}\nfunction renderChanDrawer(){\n  var body = $(\"chanDrawerBody\"); if(!body || !ROUTE_DRAWER) return;\n  var names = STATE.routeChannels || {}, meta = STATE.channelMeta || {};\n  var draft = ROUTE_DRAWER.draft;\n  body.innerHTML = Object.keys(names).map(function(id){\n    var m = meta[id] || {};\n    var on = Object.prototype.hasOwnProperty.call(draft, id);\n    var h = '<div class=\"chan-d-row' + (on ? \" on\" : \"\") + '\" data-chan-row=\"' + esc(id) +\n      '\" role=\"checkbox\" aria-checked=\"' + on + '\" tabindex=\"0\">' +\n      '<span class=\"chan-seal\">' + esc(String(names[id]).charAt(0)) + '</span>' +\n      '<span class=\"chan-d-main\"><span class=\"chan-d-name\">' + esc(names[id]) + '</span>' +\n      '<div class=\"chan-d-type\">' + esc(CHAN_TYPE_LABELS[m.type] || m.type || \"\") + '</div></span>' +\n      '<span class=\"chan-d-check\">✓</span></div>';\n    if(m.type === \"wx\"){\n      var tpls = m.templates || [];\n      h += '<div class=\"chan-wx-sub' + (on ? \" show\" : \"\") + '\"><select data-chan-tpl=\"' + esc(id) + '\" aria-label=\"微信测试号模板\">' +\n        '<option value=\"\">模板：默认（列表第一条）</option>' + tpls.map(function(t){\n          return '<option value=\"' + esc(t.id) + '\"' + (draft[id] === t.id ? \" selected\" : \"\") + '>模板·' + esc(t.name) + (t.has_id ? \"\" : \"（未填模板ID）\") + '</option>';\n        }).join(\"\") + '</select></div>';\n    }\n    return h;\n  }).join(\"\");\n  body.querySelectorAll(\"[data-chan-row]\").forEach(function(row){\n    var id = row.getAttribute(\"data-chan-row\");\n    function toggle(){\n      if(Object.prototype.hasOwnProperty.call(draft, id)) delete draft[id];\n      else draft[id] = \"\";\n      renderChanDrawer();\n    }\n    row.onclick = toggle;\n    row.onkeydown = function(e){ if(e.key === \" \" || e.key === \"Enter\"){ e.preventDefault(); toggle(); } };\n  });\n  body.querySelectorAll(\"[data-chan-tpl]\").forEach(function(sel){\n    sel.onchange = function(){ draft[sel.getAttribute(\"data-chan-tpl\")] = sel.value; };\n    sel.onclick = function(e){ e.stopPropagation(); };\n  });\n  var n = Object.keys(draft).length;\n  $(\"chanDrawerCount\").textContent = n ? (\"已选 \" + n) : \"\";\n  var ok = $(\"chanDrawerOk\");\n  ok.disabled = !n;\n  ok.textContent = n ? (\"确定（已选 \" + n + \"）\") : \"至少选一个\";\n}\nfunction openChanDrawer(boxId){\n  var draft = {};\n  (ROUTE_CHAN_SEL[boxId] || []).forEach(function(c){ draft[c.channel] = c.template || \"\"; });\n  ROUTE_DRAWER = {boxId: boxId, draft: draft};\n  renderChanDrawer();\n  $(\"chanMask\").classList.add(\"show\");\n  $(\"chanDrawer\").classList.add(\"show\");\n  document.body.style.overflow = \"hidden\";\n}\nfunction closeChanDrawer(){\n  ROUTE_DRAWER = null;\n  var mask = $(\"chanMask\"), drawer = $(\"chanDrawer\");\n  if(mask) mask.classList.remove(\"show\");\n  if(drawer) drawer.classList.remove(\"show\");\n  document.body.style.overflow = \"\";\n}\nfunction initChanDrawer(){\n  if(!$(\"chanDrawer\")) return;\n  $(\"chanDrawerCancel\").onclick = closeChanDrawer;\n  $(\"chanDrawerClose\").onclick = closeChanDrawer;\n  $(\"chanMask\").onclick = closeChanDrawer;\n  document.addEventListener(\"keydown\", function(e){ if(e.key === \"Escape\" && ROUTE_DRAWER) closeChanDrawer(); });\n  $(\"chanDrawerOk\").onclick = function(){\n    if(!ROUTE_DRAWER) return;\n    var boxId = ROUTE_DRAWER.boxId, draft = ROUTE_DRAWER.draft;\n    var names = STATE.routeChannels || {};\n    var sel = Object.keys(names).filter(function(id){\n      return Object.prototype.hasOwnProperty.call(draft, id);\n    }).map(function(id){ return {channel: id, template: draft[id] || \"\"}; });\n    closeChanDrawer();\n    renderRouteChanChecks(boxId, sel);\n  };\n}\n\n/* QQ 目标类型：独立一行，排在「QQ机器人」那一行后面那一行；添加在类型行下方，修改在标题行下方，保存修改时一并提交 */\nfunction syncChanEditTargetType(ch){\n  var wrap = $(\"chanEditTargetTypeWrap\"), sel = $(\"chanEditTargetType\");\n  if(!wrap || !sel) return;\n  var isQq = !!(ch && ch.type === \"qq\");\n  wrap.hidden = !isQq;\n  if(!isQq) return;\n  var f = (ch.fields || []).filter(function(x){ return x.key === \"target_type\"; })[0] || {};\n  var cur = CHAN_VALUES[ch.id + \":target_type\"] || f.value || f.default || \"user\";\n  if(cur !== \"user\" && cur !== \"group\") cur = \"user\";\n  sel.value = cur;\n  sel.setAttribute(\"data-prev\", f.value || f.default || \"user\");\n  sel.onchange = function(){ CHAN_VALUES[ch.id + \":target_type\"] = sel.value; };\n}\n\n/* ===== 微信 ClawBot 扫码绑定（二维码本地生成，不走第三方）===== */\n/* QR 编码：字节模式、纠错等级 M、版本 1-10，够装 iLink 登录链接 */\nfunction clawQrSvg(text){\n  var bytes = [];\n  var utf8 = unescape(encodeURIComponent(text));\n  for(var i = 0; i < utf8.length; i++) bytes.push(utf8.charCodeAt(i));\n  var ECC = [10,16,26,18,24,16,18,22,22,26], BLK = [1,1,1,2,2,4,4,4,5,5];\n  var ALIGN = [[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];\n  function rawModules(ver){\n    var r = (16 * ver + 128) * ver + 64;\n    if(ver >= 2){ var n = Math.floor(ver / 7) + 2; r -= (25 * n - 10) * n - 55; if(ver >= 7) r -= 36; }\n    return r;\n  }\n  var ver = 0, dataCw = 0;\n  for(var v = 1; v <= 10; v++){\n    var dc = Math.floor(rawModules(v) / 8) - ECC[v - 1] * BLK[v - 1];\n    if(4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= dc * 8){ ver = v; dataCw = dc; break; }\n  }\n  if(!ver) return \"\";\n  var bits = [];\n  function put(val, len){ for(var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); }\n  put(4, 4); put(bytes.length, ver < 10 ? 8 : 16);\n  bytes.forEach(function(b){ put(b, 8); });\n  put(0, Math.min(4, dataCw * 8 - bits.length));\n  while(bits.length % 8) bits.push(0);\n  for(var pad = 0xEC; bits.length < dataCw * 8; pad ^= 0xEC ^ 0x11) put(pad, 8);\n  var data = [];\n  for(var i = 0; i < bits.length; i += 8){\n    var byte = 0; for(var j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];\n    data.push(byte);\n  }\n  /* Reed-Solomon */\n  var EXP = [], LOG = [];\n  for(var i = 0, x = 1; i < 255; i++){ EXP[i] = x; LOG[x] = i; x <<= 1; if(x & 0x100) x ^= 0x11D; }\n  function gfMul(a, b){ return (a && b) ? EXP[(LOG[a] + LOG[b]) % 255] : 0; }\n  function rsDivisor(deg){\n    var res = []; for(var i = 0; i < deg; i++) res.push(0);\n    res[deg - 1] = 1;\n    var root = 1;\n    for(var i = 0; i < deg; i++){\n      for(var j = 0; j < res.length; j++){\n        res[j] = gfMul(res[j], root);\n        if(j + 1 < res.length) res[j] ^= res[j + 1];\n      }\n      root = gfMul(root, 2);\n    }\n    return res;\n  }\n  function rsRemainder(dat, div){\n    var res = div.map(function(){ return 0; });\n    dat.forEach(function(b){\n      var factor = b ^ res.shift(); res.push(0);\n      div.forEach(function(coef, i){ res[i] ^= gfMul(coef, factor); });\n    });\n    return res;\n  }\n  var eccLen = ECC[ver - 1], numBlk = BLK[ver - 1];\n  var rawCw = Math.floor(rawModules(ver) / 8);\n  var numShort = numBlk - (rawCw % numBlk);\n  var shortLen = Math.floor(rawCw / numBlk);\n  var blocks = [], k = 0, div = rsDivisor(eccLen);\n  for(var i = 0; i < numBlk; i++){\n    var datLen = shortLen - eccLen + (i >= numShort ? 1 : 0);\n    var dat = data.slice(k, k + datLen); k += datLen;\n    blocks.push({ dat: dat, ecc: rsRemainder(dat, div) });\n  }\n  var allCw = [];\n  var maxDat = Math.max.apply(null, blocks.map(function(b){ return b.dat.length; }));\n  for(var i = 0; i < maxDat; i++) blocks.forEach(function(b){ if(i < b.dat.length) allCw.push(b.dat[i]); });\n  for(var i = 0; i < eccLen; i++) blocks.forEach(function(b){ allCw.push(b.ecc[i]); });\n  var size = ver * 4 + 17;\n  var grid = [], func = [];\n  for(var y = 0; y < size; y++){ grid.push(new Array(size).fill(false)); func.push(new Array(size).fill(false)); }\n  function setF(x, y, dark){ if(x >= 0 && x < size && y >= 0 && y < size){ grid[y][x] = !!dark; func[y][x] = true; } }\n  for(var i = 0; i < size; i++){ setF(6, i, i % 2 === 0); setF(i, 6, i % 2 === 0); }\n  function finder(cx, cy){\n    for(var dy = -4; dy <= 4; dy++) for(var dx = -4; dx <= 4; dx++){\n      var dist = Math.max(Math.abs(dx), Math.abs(dy));\n      setF(cx + dx, cy + dy, dist !== 2 && dist !== 4);\n    }\n  }\n  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);\n  var pos = ALIGN[ver - 1];\n  pos.forEach(function(cy, iy){ pos.forEach(function(cx, ix){\n    if((ix === 0 && iy === 0) || (ix === 0 && iy === pos.length - 1) || (ix === pos.length - 1 && iy === 0)) return;\n    for(var dy = -2; dy <= 2; dy++) for(var dx = -2; dx <= 2; dx++)\n      setF(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);\n  }); });\n  function drawFormat(mask, g){\n    var dataBits = mask; /* 纠错 M 格式位 00 */\n    var rem = dataBits;\n    for(var i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);\n    var bitsF = ((dataBits << 10) | rem) ^ 0x5412;\n    function bit(i){ return ((bitsF >>> i) & 1) !== 0; }\n    function set(x, y, dark){ g[y][x] = dark; func[y][x] = true; }\n    for(var i = 0; i <= 5; i++) set(8, i, bit(i));\n    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));\n    for(var i = 9; i < 15; i++) set(14 - i, 8, bit(i));\n    for(var i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));\n    for(var i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));\n    set(8, size - 8, true);\n  }\n  drawFormat(0, grid);\n  if(ver >= 7){\n    var rem = ver;\n    for(var i = 0; i < 12; i++) rem = (rem << 1) ^ (((rem >>> 11) & 1) * 0x1F25);\n    var vbits = (ver << 12) | rem;\n    for(var i = 0; i < 18; i++){\n      var dark = ((vbits >>> i) & 1) !== 0;\n      setF(size - 11 + (i % 3), Math.floor(i / 3), dark);\n      setF(Math.floor(i / 3), size - 11 + (i % 3), dark);\n    }\n  }\n  var dataBits = [];\n  allCw.forEach(function(b){ for(var i = 7; i >= 0; i--) dataBits.push((b >>> i) & 1); });\n  var idx = 0;\n  for(var right = size - 1; right >= 1; right -= 2){\n    if(right === 6) right = 5;\n    for(var vert = 0; vert < size; vert++){\n      for(var j = 0; j < 2; j++){\n        var x = right - j;\n        var upward = ((right + 1) & 2) === 0;\n        var y = upward ? size - 1 - vert : vert;\n        if(!func[y][x]){ grid[y][x] = idx < dataBits.length ? !!dataBits[idx] : false; idx++; }\n      }\n    }\n  }\n  function maskBit(mask, x, y){\n    switch(mask){\n      case 0: return (x + y) % 2 === 0;\n      case 1: return y % 2 === 0;\n      case 2: return x % 3 === 0;\n      case 3: return (x + y) % 3 === 0;\n      case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;\n      case 5: return (x * y) % 2 + (x * y) % 3 === 0;\n      case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;\n      default: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;\n    }\n  }\n  function penalty(g){\n    var score = 0;\n    function runs(line){\n      var s = 0, run = 1;\n      for(var i = 1; i <= line.length; i++){\n        if(i < line.length && line[i] === line[i - 1]) run++;\n        else { if(run >= 5) s += 3 + (run - 5); run = 1; }\n      }\n      return s;\n    }\n    for(var y = 0; y < size; y++){\n      score += runs(g[y]);\n      score += runs(g.map(function(row){ return row[y]; }));\n      for(var x = 0; x < size - 1; x++)\n        if(y < size - 1 && g[y][x] === g[y][x + 1] && g[y][x] === g[y + 1][x] && g[y][x] === g[y + 1][x + 1]) score += 3;\n    }\n    var dark = 0;\n    g.forEach(function(row){ row.forEach(function(c){ if(c) dark++; }); });\n    score += Math.abs(dark * 20 - size * size * 10) / (size * size) * 10;\n    return score;\n  }\n  var best = null, bestScore = Infinity;\n  for(var mask = 0; mask < 8; mask++){\n    var g = grid.map(function(row){ return row.slice(); });\n    for(var y = 0; y < size; y++) for(var x = 0; x < size; x++)\n      if(!func[y][x] && maskBit(mask, x, y)) g[y][x] = !g[y][x];\n    drawFormat(mask, g);\n    var s = penalty(g);\n    if(s < bestScore){ bestScore = s; best = g; }\n  }\n  var path = \"\";\n  for(var y = 0; y < size; y++) for(var x = 0; x < size; x++)\n    if(best[y][x]) path += \"M\" + x + \" \" + y + \"h1v1h-1z\";\n  return '<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"-4 -4 ' + (size + 8) + \" \" + (size + 8) +\n    '\" role=\"img\" aria-label=\"微信ClawBot 绑定二维码\"><rect x=\"-4\" y=\"-4\" width=\"' + (size + 8) +\n    '\" height=\"' + (size + 8) + '\" fill=\"#fff\"/><path d=\"' + path + '\" fill=\"#000\"/></svg>';\n}\nvar CLAW_POLL = null;\nfunction stopClawPoll(){ if(CLAW_POLL){ clearInterval(CLAW_POLL); CLAW_POLL = null; } }\nfunction clawScanBoxHtml(btnLabel){\n  return '<div class=\"claw-box\"><b>扫码绑定（推荐）</b>' +\n    '<p class=\"card-sub\" style=\"margin:6px 0 0\">先在微信「我 → 设置 → 插件」启用 ClawBot，再点下面按钮，用微信扫二维码确认绑定，token 自动存好。</p>' +\n    '<div style=\"margin-top:10px\"><button class=\"btn primary\" data-claw-scan type=\"button\">' + esc(btnLabel) + '</button></div>' +\n    '<div data-claw-qr></div><p class=\"claw-status\" data-claw-status></p></div>';\n}\nfunction bindClawScan(box, getParams, onDone){\n  if(!box) return;\n  var btn = box.querySelector(\"[data-claw-scan]\");\n  var qrEl = box.querySelector(\"[data-claw-qr]\");\n  var stEl = box.querySelector(\"[data-claw-status]\");\n  if(!btn) return;\n  btn.onclick = function(){\n    stopClawPoll();\n    btn.disabled = true;\n    stEl.textContent = \"正在获取二维码…\";\n    apiFetch(\"clawbot/qrcode\").then(function(d){\n      if(!d.ok){ btn.disabled = false; stEl.textContent = d.error || \"获取二维码失败\"; return; }\n      var content = String(d.qrcode_img_content || \"\");\n      var html = \"\";\n      if(/^https?:\\/\\//i.test(content)) html = clawQrSvg(content);\n      else if(content.indexOf(\"data:image\") === 0) html = '<img alt=\"微信ClawBot 绑定二维码\" src=\"' + esc(content) + '\">';\n      else if(content.length > 100) html = '<img alt=\"微信ClawBot 绑定二维码\" src=\"data:image/png;base64,' + esc(content) + '\">';\n      qrEl.innerHTML = html ? '<div class=\"claw-qr\">' + html + \"</div>\" : \"\";\n      stEl.textContent = \"用微信扫上面的二维码，并在手机上确认绑定…\";\n      var tries = 0;\n      CLAW_POLL = setInterval(function(){\n        tries++;\n        if(tries > 90){ stopClawPoll(); btn.disabled = false; stEl.textContent = \"二维码可能已过期，重新获取一个再扫。\"; return; }\n        var p = getParams() || {};\n        var qs = \"clawbot/qrcode-status?qrcode=\" + encodeURIComponent(d.qrcode) +\n          \"&name=\" + encodeURIComponent(p.name || \"\") +\n          (p.channel_id ? \"&channel_id=\" + encodeURIComponent(p.channel_id) : \"\");\n        apiFetch(qs).then(function(s){\n          if(!s.ok){ stopClawPoll(); btn.disabled = false; stEl.textContent = s.error || \"绑定失败\"; return; }\n          if(s.status === \"confirmed\"){\n            stopClawPoll(); btn.disabled = false; qrEl.innerHTML = \"\";\n            stEl.textContent = s.activated ? \"绑定成功，已激活。\" :\n              \"绑定成功。还差激活：先在微信里给「微信ClawBot」发一条消息，再到下面列表这个渠道点「修改」，点「获取 context_token」。\";\n            onDone(s);\n          } else if(s.status === \"scaned\"){\n            stEl.textContent = \"已扫码，在手机上确认绑定…\";\n          } else if(s.status === \"expired\"){\n            stopClawPoll(); btn.disabled = false; qrEl.innerHTML = \"\";\n            stEl.textContent = \"二维码已过期，重新获取一个再扫。\";\n          } else if(s.status === \"need_verifycode\" || s.status === \"verify_code_blocked\"){\n            stopClawPoll(); btn.disabled = false;\n            stEl.textContent = \"微信要求验证码校验，暂时无法在这里完成，稍后再试。\";\n          }\n        }).catch(function(){});\n      }, 2000);\n    }).catch(function(e){ btn.disabled = false; stEl.textContent = e.message || \"获取二维码失败\"; });\n  };\n}\nfunction renderChanAddFields(){\n  var type = $(\"chanAddType\").value;\n  var t = CHAN_TYPES[type];\n  var addTtWrap = $(\"chanAddTargetTypeWrap\"), addTt = $(\"chanAddTargetType\");\n  if(addTtWrap) addTtWrap.hidden = (type !== \"qq\");\n  if(addTt){\n    addTt.value = CHAN_ADD_VALUES[\"qq:target_type\"] || \"user\";\n    addTt.onchange = function(){ CHAN_ADD_VALUES[\"qq:target_type\"] = addTt.value; };\n  }\n  if(!t){ $(\"chanAddFields\").innerHTML = \"\"; return; }\n  /* QQ 目标类型是类型行后面那一行的独立下拉，表单字段里不再重复 */\n  var addFields = t.fields.filter(function(f){ return !(type === \"qq\" && f.key === \"target_type\"); });\n  $(\"chanAddFields\").innerHTML = '<div class=\"form-grid\">' + addFields.map(function(f){\n    if(f.options){\n      var curOpt = CHAN_ADD_VALUES[type + \":\" + f.key] || f.default || (f.options[0] || {}).value || \"\";\n      return '<div class=\"field\"><label>' + esc(f.label) + '</label><select class=\"input\" data-addkey=\"' + f.key + '\">' +\n        f.options.map(function(o){ return '<option value=\"' + esc(o.value) + '\"' + (o.value === curOpt ? \" selected\" : \"\") + '>' + esc(o.label) + '</option>'; }).join(\"\") +\n        '</select></div>';\n    }\n    return '<div class=\"field\"><label>' + esc(f.label) + '</label><input class=\"input\" data-addkey=\"' + f.key +\n      '\" type=\"' + (f.secret ? \"password\" : \"text\") + '\" autocomplete=\"off\" placeholder=\"' + esc(f.placeholder || \"可留空，之后再填\") +\n      '\" value=\"' + esc(CHAN_ADD_VALUES[type + \":\" + f.key] || \"\") + '\"></div>';\n  }).join(\"\") + '</div>';\n  document.querySelectorAll(\"#chanAddFields [data-addkey]\").forEach(function(i){\n    i.addEventListener(\"input\", function(){ CHAN_ADD_VALUES[type + \":\" + i.getAttribute(\"data-addkey\")] = i.value; });\n    i.addEventListener(\"change\", function(){ CHAN_ADD_VALUES[type + \":\" + i.getAttribute(\"data-addkey\")] = i.value; });\n  });\n  var clawAdd = $(\"chanAddClaw\");\n  if(type === \"clawbot\"){\n    if(clawAdd && !clawAdd.querySelector(\"[data-claw-scan]\")){\n      clawAdd.innerHTML = clawScanBoxHtml(\"获取扫码绑定二维码\");\n      bindClawScan(clawAdd, function(){ return {name: $(\"chanAddName\").value}; }, function(s){\n        toast(\"微信ClawBot 已绑定\", \"ok\");\n        $(\"chanAddName\").value = \"\"; CHAN_ADD_VALUES = {};\n        loadChannels(); loadRoutes();\n      });\n    }\n  } else if(clawAdd && clawAdd.innerHTML){\n    stopClawPoll(); clawAdd.innerHTML = \"\";\n  }\n  if(type === \"wx\"){\n    if(!CHAN_ADD_TEMPLATES) CHAN_ADD_TEMPLATES = [{id:\"general\", name:\"通用模板\", template_id:\"\"}];\n    $(\"chanAddTemplates\").innerHTML = wxTplEditorHtml(CHAN_ADD_TEMPLATES);\n    bindWxTplEditor(\"chanAddTemplates\", function(){ CHAN_ADD_TEMPLATES = collectWxTemplates(\"chanAddTemplates\"); });\n  } else {\n    $(\"chanAddTemplates\").innerHTML = \"\";\n  }\n  $(\"chanAddGuide\").innerHTML = chanGuideHtml(type,\n    type === \"qq\" ? \"回调地址在添加成功后生成：去下面列表这个渠道那行、或点「修改」，就能看到并复制专属回调地址，再填回 QQ 开放平台。\" : \"\");\n}\n/* 列表行配置摘要：非密钥显示值（过长截断），密钥只显示后端给的尾4位掩码，带来源标注 */\nfunction chanSummary(ch){\n  var parts = (ch.fields || []).map(function(f){\n    var v = f.secret ? (f.masked || \"\") : String(f.value || \"\");\n    if(f.options){\n      var opt = f.options.filter(function(o){ return o.value === (v || f.default); })[0];\n      v = opt ? opt.label : v;\n    }\n    if(!v) return f.label + \" 未配置\";\n    if(v.length > 36) v = v.slice(0, 36) + \"…\";\n    var src = f.source === \"kv\" ? \"面板\" : (f.source === \"env\" ? \"绑定\" : \"\");\n    return f.label + \" \" + v + (src ? \"（\" + src + \"）\" : \"\");\n  });\n  if(ch.type === \"wx\"){\n    var tpls = ch.templates || [];\n    parts.push(tpls.length ? \"模板 \" + tpls.map(function(t){ return t.name; }).join(\"、\") : \"模板 未添加\");\n  }\n  return parts.join(\" · \");\n}\n/* 统一渠道列表（跟入口管理一样）：每行名字+类型标签+配置摘要，行内修改/删除；QQ 回调地址不在列表展示，只在添加成功时和点修改编辑时展示 */\nfunction renderChannels(){\n  $(\"channelsList\").innerHTML = CHAN_LIST.length ? CHAN_LIST.map(function(ch){\n    return '<div class=\"route-row\"><div class=\"route-main\"><div class=\"route-name\">' + esc(ch.name) +\n      ' <span class=\"pill\">' + esc(ch.type_label) + '</span></div>' +\n      '<div class=\"route-url\">' + esc(chanSummary(ch)) + '</div></div>' +\n      '<button class=\"btn sm\" data-chan-edit=\"' + esc(ch.id) + '\" type=\"button\">修改</button>' +\n      '<button class=\"btn sm danger\" data-chan-del=\"' + esc(ch.id) + '\" type=\"button\">删除</button></div>';\n  }).join(\"\") : empty(\"i-link\", \"还没有渠道\", \"在下面添加一个吧\");\n  document.querySelectorAll(\"#tab-channels [data-chan-edit]\").forEach(function(b){ b.onclick = function(){\n    openChanEdit(b.getAttribute(\"data-chan-edit\"));\n  }; });\n  document.querySelectorAll(\"#tab-channels [data-chan-del]\").forEach(function(b){ b.onclick = function(){\n    var id = b.getAttribute(\"data-chan-del\");\n    var ch = CHAN_LIST.filter(function(c){ return c.id === id; })[0];\n    if(!ch) return;\n    confirmDialog(\"删除渠道「\" + ch.name + \"」？\", \"绑它的入口投递会报错，入口本身还在。此操作不可恢复。\", \"删除渠道\", function(){\n      apiFetch(\"channels/delete\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"}, body:JSON.stringify({id:id})})\n        .then(function(d){\n          if(d.ok){ toast(\"渠道已删除\", \"ok\"); CHAN_VALUES = {};\n            if(CHAN_EDIT_ID === id){ $(\"chanEditBox\").hidden = true; CHAN_EDIT_ID = null; }\n            loadChannels(); loadRoutes(); }\n          else toast(d.error || \"删除失败\", \"bad\");\n        });\n    });\n  }; });\n}\n/* 点「修改」展开编辑表单（名字+配置字段，掩码/来源标注与旧版一致）；keepName=刷新时不覆盖正在打的名字 */\nfunction openChanEdit(id, keepName){\n  var ch = CHAN_LIST.filter(function(c){ return c.id === id; })[0];\n  if(!ch){ $(\"chanEditBox\").hidden = true; CHAN_EDIT_ID = null; return; }\n  CHAN_EDIT_ID = id;\n  $(\"chanEditTitle\").innerHTML = \"修改渠道 \" + esc(ch.name) + ' <span class=\"src-tag\">' + esc(ch.type_label) + \"</span>\";\n  syncChanEditTargetType(ch);\n  if(!keepName) $(\"chanName\").value = ch.name;\n  var cbUrl = qqCallbackUrl(ch);\n  var cbLegacy = qqLegacyCallbackUrl(ch);\n  $(\"chanCallback\").innerHTML = cbUrl ?\n    '<div class=\"cb-box\"><b>QQ 回调验签</b><div class=\"route-url\">专属回调地址（QQ 开放平台机器人设置里填这个）：' + esc(cbUrl) + '</div>' +\n    (cbLegacy ? '<div class=\"route-url\">旧回调地址（兼容保留，开放平台已填的不用改）：' + esc(cbLegacy) + '</div>' : \"\") +\n    '<div style=\"display:flex;gap:8px;margin-top:8px;flex-wrap:wrap\"><button class=\"btn sm\" data-chan-cb=\"' + esc(cbUrl) + '\" type=\"button\">复制回调地址</button></div>' +\n    '<p class=\"card-sub\" style=\"margin:8px 0 0\">验签已内置：开放平台保存回调地址时会发 op=13 校验请求，本面板用这个渠道当前的 AppSecret 做 Ed25519 签名自动应答，不用填任何验签密钥；改了 AppSecret 后验签自动用新值。事件推送收到即确认。</p></div>' : \"\";\n  bindChanCbCopy(\"#chanCallback\");\n  $(\"chanEditGuide\").innerHTML = chanGuideHtml(ch.type,\n    ch.type === \"qq\" && cbUrl ? \"这个渠道的回调地址是 <code>\" + esc(cbUrl) + \"</code>，填到 QQ 开放平台即可。\" : \"\");\n  /* QQ 目标类型是标题行后面那一行的独立下拉，编辑表单字段里不再重复 */\n  var editFields = ch.fields.filter(function(f){ return !(ch.type === \"qq\" && f.key === \"target_type\"); });\n  $(\"chanEditFields\").innerHTML = '<div class=\"form-grid\">' + editFields.map(function(f){\n    var src = f.source === \"kv\" ? '<span class=\"src-tag kv\">面板</span>' : '<span class=\"src-tag\">绑定</span>';\n    if(f.options){\n      var curOpt = CHAN_VALUES[id + \":\" + f.key] || f.value || f.default || (f.options[0] || {}).value || \"\";\n      return '<div class=\"field\"><label>' + esc(f.label) + ' ' + src + '</label><select class=\"input\" data-key=\"' + f.key + '\">' +\n        f.options.map(function(o){ return '<option value=\"' + esc(o.value) + '\"' + (o.value === curOpt ? \" selected\" : \"\") + '>' + esc(o.label) + '</option>'; }).join(\"\") +\n        '</select></div>';\n    }\n    var ph = f.secret ? (f.masked ? (\"当前 \" + f.masked + \"，留空不改\") : (f.placeholder || \"未配置\")) : (f.value ? (\"当前 \" + f.value) : (f.placeholder || \"未配置\"));\n    return '<div class=\"field\"><label>' + esc(f.label) + ' ' + src + '</label><input class=\"input\" data-key=\"' + f.key +\n      '\" type=\"' + (f.secret ? \"password\" : \"text\") + '\" placeholder=\"' + esc(ph) + '\" autocomplete=\"off\" value=\"' + esc(CHAN_VALUES[id + \":\" + f.key] || \"\") + '\"></div>';\n  }).join(\"\") + \"</div>\";\n  document.querySelectorAll(\"#chanEditFields [data-key]\").forEach(function(i){\n    i.addEventListener(\"input\", function(){ CHAN_VALUES[id + \":\" + i.getAttribute(\"data-key\")] = i.value; });\n    i.addEventListener(\"change\", function(){ CHAN_VALUES[id + \":\" + i.getAttribute(\"data-key\")] = i.value; });\n  });\n  var clawEdit = $(\"chanEditClaw\");\n  if(ch.type === \"clawbot\"){\n    var tokF = (ch.fields || []).filter(function(f){ return f.key === \"bot_token\"; })[0] || {};\n    var ctxF = (ch.fields || []).filter(function(f){ return f.key === \"context_token\"; })[0] || {};\n    if(clawEdit && clawEdit.getAttribute(\"data-claw-for\") !== id){\n      clawEdit.setAttribute(\"data-claw-for\", id);\n      clawEdit.innerHTML =\n        '<div class=\"claw-box\"><b>微信ClawBot 绑定状态</b>' +\n        '<p class=\"card-sub\" style=\"margin:6px 0 0\">' +\n        (tokF.masked ? \"已扫码绑定\" : \"还没绑定\") + \" · \" +\n        (ctxF.masked ? \"context_token 已激活，可以发通知了（约24小时/约10条额度，用完回 ClawBot 一条消息刷新）\" :\n          \"还没激活：先在微信里给「微信ClawBot」发一条消息，再点下面「获取 context_token」\") + \"</p>\" +\n        '<div style=\"display:flex;gap:8px;margin-top:10px;flex-wrap:wrap\">' +\n        '<button class=\"btn\" data-claw-activate type=\"button\">获取 context_token</button></div>' +\n        '<p class=\"claw-status\" data-claw-act-status style=\"text-align:left\"></p></div>' +\n        clawScanBoxHtml(\"重新扫码绑定\");\n      bindClawScan(clawEdit, function(){ return {channel_id: id}; }, function(s){\n        toast(\"微信ClawBot 已重新绑定\", \"ok\");\n        clawEdit.removeAttribute(\"data-claw-for\");\n        loadChannels(); loadRoutes();\n      });\n      var actBtn = clawEdit.querySelector(\"[data-claw-activate]\");\n      var actSt = clawEdit.querySelector(\"[data-claw-act-status]\");\n      if(actBtn) actBtn.onclick = function(){\n        actBtn.disabled = true;\n        actSt.textContent = \"正在等你发给 ClawBot 的消息，最多约 35 秒…\";\n        apiFetch(\"clawbot/activate\", {method:\"POST\", headers:{\"Content-Type\":\"application/json\"},\n          body:JSON.stringify({id:id})}).then(function(d){\n          actBtn.disabled = false;\n          if(d.ok){ toast(\"已激活，可以发通知了\", \"ok\"); actSt.textContent = \"激活成功。\";\n            clawEdit.removeAttribute(\"data-claw-for\"); loadChannels(); loadRoutes(); }\n          else actSt.textContent = d.error || \"获取失败\";\n        }).catch(function(e){ actBtn.disabled = false; actSt.textContent = e.message || \"获取失败\"; });\n      };\n    }\n  } else if(clawEdit && clawEdit.innerHTML){\n    stopClawPoll(); clawEdit.innerHTML = \"\"; clawEdit.removeAttribute(\"data-claw-for\");\n  }\n  if(ch.type === \"wx\"){\n    if(!(keepName && CHAN_EDIT_TPL_DIRTY && CHAN_EDIT_TEMPLATES)){\n      CHAN_EDIT_TEMPLATES = (ch.templates || []).map(function(t){ return {id:t.id, name:t.name, template_id:t.template_id}; });\n      CHAN_EDIT_TPL_DIRTY = false;\n    }\n    $(\"chanEditTemplates\").innerHTML = wxTplEditorHtml(CHAN_EDIT_TEMPLATES);\n    bindWxTplEditor(\"chanEditTemplates\", function(){\n      CHAN_EDIT_TEMPLATES = collectWxTemplates(\"chanEditTemplates\"); CHAN_EDIT_TPL_DIRTY = true;\n    });\n  } else {\n    $(\"chanEditTemplates\").innerHTML = \"\";\n    CHAN_EDIT_TEMPLATES = null; CHAN_EDIT_TPL_DIRTY = false;\n  }\n  $(\"chanEditBox\").hidden = false;\n  if(!keepName) $(\"chanEditBox\").scrollIntoView({behavior:\"smooth\", block:\"nearest\"});\n}\nfunction loadChannels(){\n  return apiFetch(\"channels\").then(function(d){\n    if(!d.ok){ toast(d.error || \"加载失败\", \"bad\"); return; }\n    CHAN_LIST = d.channels || [];\n    CHAN_TYPES = d.types || {};\n    var typeSel = $(\"chanAddType\"), curType = typeSel.value;\n    typeSel.innerHTML = Object.keys(CHAN_TYPES).map(function(k){ return '<option value=\"' + k + '\">' + esc(CHAN_TYPES[k].label) + '</option>'; }).join(\"\");\n    typeSel.value = (curType && CHAN_TYPES[curType]) ? curType : (Object.keys(CHAN_TYPES)[0] || \"\");\n    renderChanAddFields();\n    renderChannels();\n    /* 编辑框开着时刷新：渠道还在就更新字段占位（已打的值保留），被删了就收起 */\n    if(CHAN_EDIT_ID && !$(\"chanEditBox\").hidden) openChanEdit(CHAN_EDIT_ID, true);\n  }).catch(function(e){ toast(e.message || \"加载失败\", \"bad\"); });\n}\nif(document.readyState === \"loading\") document.addEventListener(\"DOMContentLoaded\", init); else init();\n})();\n</script>\n</body>\n</html>\n";
  const html = tpl.replace(/__SEC__/g, () => String(sec));
  return html.replace("</title>", "</title>\n" + FAVICON_LINKS).replace("</body>", ADMIN_PWD_WIDGET + "</body>");
}

// ===== 管理面板登录密码 =====
// 密码哈希存 KV 的 admin_pwd_hash（JSON：{salt, hash, created}，hash = SHA-256(salt + ":" + 密码)），不存明文。
// 首次打开面板且 KV 里没密码时先设置密码；之后登录发签名 cookie（签名由密码哈希派生，改密码后旧 cookie 自动失效）。
const ADMIN_PWD_KEY = "admin_pwd_hash";
const ADMIN_COOKIE = "admin_session";
const ADMIN_SESSION_MS = 7 * 24 * 3600 * 1000;

async function sha256Hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(s)));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(n) {
  const bytes = new Uint8Array(n || 16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  const x = String(a || ""), y = String(b || "");
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

async function getAdminPwdRecord(env) {
  if (!env.KV) return null;
  try {
    const v = await env.KV.get(ADMIN_PWD_KEY);
    if (!v) return null;
    const o = JSON.parse(v);
    return o && o.salt && o.hash ? o : null;
  } catch {
    return null;
  }
}

async function saveAdminPassword(env, password) {
  const salt = randomHex(16);
  const hash = await sha256Hex(salt + ":" + password);
  const record = { salt, hash, created: Date.now() };
  await env.KV.put(ADMIN_PWD_KEY, JSON.stringify(record));
  return record;
}

async function checkAdminPassword(record, password) {
  if (!record || !password) return false;
  return timingSafeEqual(await sha256Hex(record.salt + ":" + password), record.hash);
}

async function makeAdminSessionValue(record) {
  const exp = Date.now() + ADMIN_SESSION_MS;
  const sig = await sha256Hex(record.hash + "." + exp + ".admin-session");
  return exp + "." + sig;
}

async function hasValidAdminSession(request, record) {
  if (!record) return false;
  const cookie = request.headers.get("cookie") || "";
  let value = "";
  for (const part of cookie.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === ADMIN_COOKIE) value = part.slice(i + 1).trim();
  }
  const dot = value.indexOf(".");
  if (dot < 1) return false;
  const exp = Number(value.slice(0, dot));
  if (!exp || Date.now() > exp) return false;
  const sig = await sha256Hex(record.hash + "." + exp + ".admin-session");
  return timingSafeEqual(value.slice(dot + 1), sig);
}

function adminCookieHeader(url, value, maxAge) {
  let h = ADMIN_COOKIE + "=" + value + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + maxAge;
  if (url.protocol === "https:") h += "; Secure";
  return h;
}

function renderAuthPage(mode, error) {
  const setup = mode === "setup";
  const title = setup ? "设置管理密码" : "登录管理面板";
  const sub = setup
    ? "第一次打开，先给面板设一个密码。以后打开要输密码才能进。"
    : "输入管理密码后进入控制台，7 天内不用重复输。";
  const err = error ? '<div class="err">' + escapeHtml(error) + "</div>" : "";
  const confirm = setup
    ? '<label>再输一次<input type="password" name="password2" autocomplete="new-password" required minlength="6" placeholder="两次要一致"></label>'
    : "";
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>${title} · webhook 控制台</title>
${FAVICON_LINKS}
<script>document.documentElement.setAttribute('data-theme','light');</script>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px 16px;background:radial-gradient(800px 420px at 85% -10%,rgba(34,211,238,.18),transparent 60%),linear-gradient(rgba(56,189,248,.05) 1px,transparent 1px),linear-gradient(90deg,rgba(56,189,248,.05) 1px,transparent 1px),#050a14;background-size:auto,36px 36px,36px 36px,auto;color:#e6f4ff;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
  
  .card{width:100%;max-width:380px;background:rgba(13,25,45,.78);backdrop-filter:blur(16px);border:1px solid rgba(56,189,248,.32);border-radius:20px;padding:30px 26px 26px;box-shadow:0 24px 60px -24px rgba(0,0,0,.9),0 0 40px -18px rgba(34,211,238,.6)}
  
  .mark{width:46px;height:46px;border-radius:14px;background:linear-gradient(135deg,#0891b2,#2563eb);color:#e0faff;box-shadow:0 0 20px rgba(34,211,238,.55);display:grid;place-items:center;font-size:20px;font-weight:800;margin-bottom:16px}
  h1{margin:0 0 8px;font-size:22px;letter-spacing:-.01em}
  p{margin:0 0 20px;font-size:13.5px;line-height:1.6;opacity:.72}
  label{display:block;font-size:13px;font-weight:600;margin-bottom:14px}
  input{display:block;width:100%;margin-top:7px;padding:12px 14px;font-size:16px;border:1px solid rgba(56,189,248,.25);border-radius:12px;background:rgba(6,16,32,.85);color:inherit;outline:none}
  input:focus{border-color:#22d3ee;box-shadow:0 0 0 3px rgba(34,211,238,.18),0 0 14px rgba(34,211,238,.3)}
  button{width:100%;padding:13px;border:0;border-radius:12px;background:linear-gradient(120deg,#0891b2,#2563eb);color:#e0faff;font-size:15px;box-shadow:0 0 18px rgba(34,211,238,.45);font-weight:700;cursor:pointer}
  button:active{transform:scale(.99)}
  .err{background:rgba(251,113,133,.14);color:#fda4af;border:1px solid rgba(251,113,133,.35);border-radius:10px;padding:10px 12px;font-size:13px;margin-bottom:16px}
  [data-theme="light"] body{background:radial-gradient(800px 420px at 85% -10%,rgba(34,211,238,.3),transparent 60%),linear-gradient(rgba(2,132,199,.07) 1px,transparent 1px),linear-gradient(90deg,rgba(2,132,199,.07) 1px,transparent 1px),#eaf4fc;background-size:auto,36px 36px,36px 36px,auto;color:#0b2239}
  [data-theme="light"] .card{background:rgba(255,255,255,.82);border-color:rgba(2,132,199,.3);box-shadow:0 24px 60px -28px rgba(2,80,140,.55),0 0 40px -20px rgba(14,165,233,.55)}
  [data-theme="light"] input{background:rgba(255,255,255,.92);border-color:rgba(2,132,199,.28)}
  [data-theme="light"] input:focus{border-color:#0284c7;box-shadow:0 0 0 3px rgba(14,165,233,.2),0 0 14px rgba(14,165,233,.28)}
  [data-theme="light"] .err{background:rgba(220,38,38,.09);color:#b91c1c;border-color:rgba(220,38,38,.3)}
</style>
<style>/* v11 亮色 */:root{color-scheme:light}body{background:radial-gradient(800px 420px at 85% -10%,rgba(56,189,248,.35),transparent 60%),linear-gradient(rgba(7,89,133,.07) 1px,transparent 1px),linear-gradient(90deg,rgba(7,89,133,.07) 1px,transparent 1px),#e8f2fb!important;background-size:auto,36px 36px,36px 36px,auto!important;color:#0a1f33!important}.card{background:#fff!important;border:1.5px solid rgba(7,89,133,.32)!important;box-shadow:0 24px 60px -28px rgba(8,47,73,.55)!important}.mark{background:linear-gradient(135deg,#075985,#1d4ed8)!important;color:#fff!important}p{opacity:1!important;color:#3d607c!important}label{color:#1e425f!important}input{background:#fff!important;border:1.5px solid rgba(7,89,133,.45)!important;color:#0a1f33!important}input::placeholder{color:#527691!important}input:focus{border-color:#075985!important;box-shadow:0 0 0 3px rgba(2,132,199,.3)!important}button{background:linear-gradient(120deg,#075985,#1d4ed8)!important;color:#fff!important;font-weight:800!important;box-shadow:0 8px 20px -8px rgba(7,89,133,.75)!important}.err{background:#fee2e2!important;color:#991b1c!important;color:#991b1b!important;border:1.5px solid rgba(185,28,28,.45)!important}</style>
<style id="ink-gold-theme">
/* v25 墨绿米白 · 鎏金新中式 */
:root{color-scheme:light}
body{background:radial-gradient(900px 480px at 85% -10%,rgba(185,138,47,.16),transparent 60%),radial-gradient(700px 420px at -10% 30%,rgba(47,125,95,.12),transparent 60%),#f6f1e7!important;color:#1c2b24!important;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans SC",sans-serif!important}
.card{background:#fffdf8!important;border:1px solid #e2d9c6!important;border-top:3px solid #b98a2f!important;border-radius:18px!important;box-shadow:0 1px 2px rgba(20,35,29,.05),0 18px 44px -16px rgba(20,35,29,.3)!important;backdrop-filter:none!important}
.mark{background:linear-gradient(150deg,#2a463a,#14231d)!important;color:#d9b45c!important;border-radius:11px!important;box-shadow:inset 0 0 0 1px rgba(217,180,92,.55),0 8px 18px -8px rgba(20,35,29,.55)!important;font-family:"Songti SC","STSong","Noto Serif SC","SimSun",serif!important}
h1{font-family:"Songti SC","STSong","Noto Serif SC","SimSun",serif!important;letter-spacing:.08em!important;color:#14231d!important}
p{opacity:1!important;color:#5f6f63!important}
label{color:#43544a!important;font-size:12px!important;letter-spacing:.14em!important;font-weight:600!important}
input{background:#fffefb!important;border:1px solid #d4c8ad!important;border-radius:12px!important;color:#1c2b24!important}
input::placeholder{color:#a8b3a2!important}
input:focus{border-color:#b98a2f!important;box-shadow:0 0 0 4px rgba(185,138,47,.15)!important;outline:none!important}
button{background:linear-gradient(160deg,#2a463a,#14231d)!important;color:#f5edd8!important;font-weight:700!important;border:1px solid #14231d!important;border-radius:12px!important;box-shadow:0 10px 22px -10px rgba(20,35,29,.55)!important}
button:hover{background:linear-gradient(160deg,#35634f,#1d332a)!important}
.err{background:#f7e3de!important;color:#a83a28!important;border:1px solid rgba(179,64,46,.4)!important;border-radius:12px!important;font-weight:600!important}
</style>
</head>
<body>
<form class="card" method="post" action="">
  <div class="mark">W</div>
  <h1>${title}</h1>
  <p>${sub}</p>
  ${err}
  <label>${setup ? "设置密码（至少 6 位）" : "密码"}<input type="password" name="password" autocomplete="${setup ? "new-password" : "current-password"}" required ${setup ? 'minlength="6"' : ""} autofocus placeholder="输入密码"></label>
  ${confirm}
  <button type="submit">${setup ? "保存并进入面板" : "登录"}</button>
</form>
</body>
</html>`;
}

// 改密码弹窗（按钮在面板顶栏：adminPwdOpen / adminLogout）
const ADMIN_PWD_WIDGET = `<style>
#adminPwdModal{position:fixed;inset:0;z-index:70;display:none;place-items:center;padding:18px;background:rgba(2,6,16,.7);backdrop-filter:blur(3px)}
#adminPwdModal .box{width:100%;max-width:360px;background:rgba(9,19,38,.95);color:#e6f4ff;border:1px solid rgba(56,189,248,.35);border-radius:18px;padding:24px 22px;box-shadow:0 0 36px -14px rgba(34,211,238,.55)}
#adminPwdModal h3{margin:0 0 16px;font-size:17px}
#adminPwdModal label{display:block;font-size:13px;font-weight:600;margin-bottom:12px}
#adminPwdModal input{display:block;width:100%;margin-top:6px;padding:11px 12px;font-size:16px;border:1px solid rgba(56,189,248,.25);border-radius:11px;background:rgba(6,16,32,.85);color:inherit}
#adminPwdModal .row{display:flex;gap:10px;margin-top:6px}
#adminPwdModal .row button{flex:1;padding:12px;border-radius:11px;border:0;font-weight:700;cursor:pointer}
#adminPwdModal .ok{background:linear-gradient(120deg,#0891b2,#2563eb);color:#e0faff;box-shadow:0 0 16px rgba(34,211,238,.45)}
#adminPwdModal .cancel{background:rgba(15,32,58,.9);color:#b9d6f2;border:1px solid rgba(56,189,248,.25)}
#adminPwdMsg{font-size:13px;color:#fda4af;min-height:18px;margin-bottom:8px}
html[data-theme="light"] #adminPwdModal{background:rgba(15,45,75,.36)}
html[data-theme="light"] #adminPwdModal .box{background:rgba(255,255,255,.96);color:#0b2239;border-color:rgba(2,132,199,.35);box-shadow:0 0 36px -16px rgba(14,165,233,.55)}
html[data-theme="light"] #adminPwdModal input{background:rgba(255,255,255,.92);border-color:rgba(2,132,199,.28)}
html[data-theme="light"] #adminPwdModal .cancel{background:rgba(232,244,253,.9);color:#24506e;border-color:rgba(2,132,199,.28)}
html[data-theme="light"] #adminPwdMsg{color:#b91c1c}

/* v11 亮色 */
#adminPwdModal{background:rgba(8,47,73,.45)!important}
#adminPwdModal .box{background:#fff!important;color:#0a1f33!important;border:1.5px solid rgba(7,89,133,.35)!important;box-shadow:0 24px 60px -24px rgba(8,47,73,.55)!important}
#adminPwdModal label{color:#1e425f!important}
#adminPwdModal input{background:#fff!important;border:1.5px solid rgba(7,89,133,.45)!important;color:#0a1f33!important}
#adminPwdModal .ok{background:linear-gradient(120deg,#075985,#1d4ed8)!important;color:#fff!important;font-weight:800!important}
#adminPwdModal .cancel{background:#fff!important;color:#0a2f4d!important;border:1.5px solid rgba(7,89,133,.55)!important;font-weight:700!important}
#adminPwdMsg{color:#b91c1c!important;font-weight:600}

/* v25 墨绿米白 · 鎏金新中式 */
#adminPwdModal{background:rgba(20,35,29,.48)!important}
#adminPwdModal .box{background:#fffdf8!important;color:#1c2b24!important;border:1px solid #e2d9c6!important;border-top:3px solid #b98a2f!important;border-radius:18px!important;box-shadow:0 24px 50px -20px rgba(20,35,29,.45)!important;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans SC",sans-serif!important}
#adminPwdModal h3{font-family:"Songti SC","STSong","Noto Serif SC","SimSun",serif!important;letter-spacing:.06em!important;color:#14231d!important}
#adminPwdModal label{color:#43544a!important;font-size:12px!important;letter-spacing:.14em!important;font-weight:600!important}
#adminPwdModal input{background:#fffefb!important;border:1px solid #d4c8ad!important;border-radius:12px!important;color:#1c2b24!important}
#adminPwdModal input:focus{border-color:#b98a2f!important;box-shadow:0 0 0 4px rgba(185,138,47,.15)!important;outline:none!important}
#adminPwdModal .ok{background:linear-gradient(160deg,#2a463a,#14231d)!important;color:#f5edd8!important;font-weight:700!important;border:1px solid #14231d!important;border-radius:12px!important;box-shadow:0 10px 22px -10px rgba(20,35,29,.55)!important}
#adminPwdModal .cancel{background:#fffdf8!important;color:#14231d!important;border:1px solid #d4c8ad!important;font-weight:600!important;border-radius:12px!important}
#adminPwdMsg{color:#a83a28!important;font-weight:600!important}
</style>
<div id="adminPwdModal"><div class="box">
<h3>修改管理密码</h3>
<div id="adminPwdMsg"></div>
<label>旧密码<input type="password" id="adminOldPwd" autocomplete="current-password"></label>
<label>新密码（至少 6 位）<input type="password" id="adminNewPwd" autocomplete="new-password"></label>
<label>再输一次新密码<input type="password" id="adminNewPwd2" autocomplete="new-password"></label>
<div class="row"><button type="button" class="cancel" id="adminPwdCancel">取消</button><button type="button" class="ok" id="adminPwdSave">保存</button></div>
</div></div>
<script>
(function(){
  var api = "/admin_api/";
  var modal = document.getElementById("adminPwdModal");
  var msg = document.getElementById("adminPwdMsg");
  document.getElementById("adminPwdOpen").onclick = function(){ msg.textContent=""; modal.style.display="grid"; };
  document.getElementById("adminPwdCancel").onclick = function(){ modal.style.display="none"; };
  document.getElementById("adminLogout").onclick = function(){
    fetch(api + "logout", {method:"POST"}).then(function(){ location.reload(); });
  };
  document.getElementById("adminPwdSave").onclick = function(){
    var oldPwd = document.getElementById("adminOldPwd").value;
    var newPwd = document.getElementById("adminNewPwd").value;
    var newPwd2 = document.getElementById("adminNewPwd2").value;
    if (newPwd.length < 6) { msg.textContent = "新密码至少 6 位"; return; }
    if (newPwd !== newPwd2) { msg.textContent = "两次新密码不一致"; return; }
    fetch(api + "password", {method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({old_password: oldPwd, new_password: newPwd})})
      .then(function(r){ return r.json(); })
      .then(function(d){
        if (d && d.ok) { modal.style.display="none"; var t=document.getElementById("toast"); if(t){ t.className="toast show ok"; t.textContent="密码已修改"; setTimeout(function(){ t.className="toast"; },1800); } }
        else msg.textContent = (d && d.error) || "修改失败";
      })
      .catch(function(){ msg.textContent = "请求失败，请重试"; });
  };
})();
</script>`;


// ===== 渠道配置 / 自定义入口（KV 优先，env 兜底）=====
// channel_config: {字段key: 值}，面板修改后覆盖 env 绑定；删掉某字段即回退 env。
// routes_config: [{id,name,title,channels:[{channel,template}],channel,template,created}]，一个入口可多选渠道同时投递；
// channel/template 为旧单渠道字段（=第一个渠道/第一个微信测试号），旧数据只有 channel 时自动兼容成单渠道数组。
const CHANNEL_CONFIG_KEY = "channel_config";
const ROUTES_CONFIG_KEY = "routes_config";
const DISABLED_ROUTES_KEY = "disabled_routes"; // 旧版停用名单，兼容读取
const DELETED_ROUTES_KEY = "deleted_routes";
const ROUTE_OVERRIDES_KEY = "route_overrides"; // 内置入口修改覆盖 {原名:{name,title,channels:[{channel,template}],channel,template}}
const DISABLEABLE_BUILTIN = ["qq_notify_1","qq_notify_2","notify_3","notify_4","notify_5","notify_6","nas_notify","wx_tpl_1","wx_tpl_2"];
// 原内置入口的展示信息（统一列表用，不再区分内置/自定义）
const BUILTIN_ROUTE_META = {
  qq_notify_1: { title: "【示例通知1】", channel_label: "QQ机器人1" },
  qq_notify_2: { title: "【通用通知】", channel_label: "QQ机器人2" },
  notify_3: { title: "【通知3】", channel_label: "QQ机器人2" },
  notify_4: { title: "【通知4】", channel_label: "QQ机器人2" },
  notify_5: { title: "【通知5】", channel_label: "QQ机器人2" },
  notify_6: { title: "【示例通知2】", channel_label: "QQ机器人2" },
  nas_notify: { title: "【NAS】", channel_label: "QQ机器人2" },
  wx_tpl_1: { title: "【示例通知1】", channel_label: "微信测试号" },
  wx_tpl_2: { title: "【示例通知2】", channel_label: "微信测试号" },
};
// 已删除名单 = deleted_routes ∪ 旧 disabled_routes（兼容 v5 停用记录）
async function readDeletedRoutes(env) {
  const a = await readKvJson(env, DELETED_ROUTES_KEY, []);
  const b = await readKvJson(env, DISABLED_ROUTES_KEY, []);
  const set = new Set();
  for (const list of [a, b]) if (Array.isArray(list)) for (const n of list) if (DISABLEABLE_BUILTIN.includes(n)) set.add(n);
  return set;
}
async function readRouteOverrides(env) {
  const o = await readKvJson(env, ROUTE_OVERRIDES_KEY, {});
  return (o && typeof o === "object" && !Array.isArray(o)) ? o : {};
}
// 入口渠道选择归一化：channels 数组 [{channel,template}]（也接受字符串数组/[{id,template}]）；
// 没有数组时退回旧单渠道字段 channel+template，旧数据自动兼容。去重保序。
function normalizeRouteChannels(rawChannels, legacyChannel, legacyTemplate) {
  const out = [], seen = new Set();
  const push = (channel, template) => {
    const id = String(channel || "").trim();
    if (!id || seen.has(id)) return;
    seen.add(id);
    out.push({ channel: id, template: String(template || "") });
  };
  if (Array.isArray(rawChannels)) {
    for (const c of rawChannels) {
      if (typeof c === "string") push(c, "");
      else if (c && typeof c === "object") push(c.channel || c.id, c.template);
    }
  }
  if (!out.length && legacyChannel) push(legacyChannel, legacyTemplate);
  return out;
}
function routeChannelsOf(route) {
  return normalizeRouteChannels(route && route.channels, route && route.channel, route && route.template);
}
// 内置入口生效信息（改名/标题/渠道覆盖后）
function effectiveBuiltinRoute(name, overrides) {
  const o = (overrides && overrides[name]) || {};
  const defaultTemplate = name === "wx_tpl_1" ? "tpl_1" : name === "wx_tpl_2" ? "tpl_2" : "";
  const channels = normalizeRouteChannels(o.channels, o.channel || BUILTIN_ROUTE_CHANNEL[name],
    o.template != null ? o.template : defaultTemplate);
  // 微信测试号选择：按渠道存 template；没改过的 tpl_1/tpl_2 入口默认绑初始两条（id tpl_1/tpl_2），行为不变
  const wxSel = channels.find(c => c.channel === "wx") || channels[0] || { template: "" };
  return {
    id: name,
    name: o.name || name,
    title: o.title != null ? o.title : BUILTIN_ROUTE_META[name].title,
    channels,
    channel: channels.length ? channels[0].channel : BUILTIN_ROUTE_CHANNEL[name],
    template: wxSel.template || "",
    template_explicit: o.template != null || (Array.isArray(o.channels) && o.channels.some(c => c && typeof c === "object" && c.template)),
    overridden: !!(o.name || o.title != null || o.channel || o.template != null || (Array.isArray(o.channels) && o.channels.length)),
  };
}
async function writeDeletedRoutes(env, set) {
  const list = [...set];
  await env.KV.put(DELETED_ROUTES_KEY, JSON.stringify(list));
  await env.KV.put(DISABLED_ROUTES_KEY, JSON.stringify(list)); // 同步旧 key，回滚旧版也一致
}
const CHANNEL_FIELDS = [
  { key: "qq1_app_id", env: "QQ_APP_ID", label: "QQ机器人1 AppID", group: "QQ 机器人1（QQ机器人1）" },
  { key: "qq1_app_secret", env: "QQ_APP_SECRET", label: "QQ机器人1 AppSecret", group: "QQ 机器人1（QQ机器人1）", secret: true },
  { key: "qq1_target_type", env: "TARGET_TYPE", label: "QQ1 目标类型 user/group", group: "QQ 机器人1（QQ机器人1）" },
  { key: "qq1_target_id", env: "TARGET_ID", label: "QQ1 目标 openid", group: "QQ 机器人1（QQ机器人1）" },
  { key: "qq2_app_id", env: "QQ2_APP_ID", label: "QQ机器人2 AppID", group: "QQ 机器人2（QQ机器人2）" },
  { key: "qq2_app_secret", env: "QQ2_APP_SECRET", label: "QQ机器人2 AppSecret", group: "QQ 机器人2（QQ机器人2）", secret: true },
  { key: "qq2_target_type", env: "QQ2_TARGET_TYPE", label: "QQ2 目标类型 user/group", group: "QQ 机器人2（QQ机器人2）" },
  { key: "qq2_target_id", env: "QQ2_TARGET_ID", label: "QQ2 目标 openid", group: "QQ 机器人2（QQ机器人2）" },
  { key: "pushplus_token", env: "PUSHPLUS_TOKEN", label: "PushPlus token", group: "PushPlus", secret: true },
  { key: "pushplus_channel", env: "PUSHPLUS_CHANNEL", label: "PushPlus 渠道 qq/wechat/clawbot/cp/mail/sms/webhook", group: "PushPlus" },
  { key: "wx_appid", env: "WX_TPL_APPID", label: "微信测试号 AppID", group: "微信测试号" },
  { key: "wx_secret", env: "WX_TPL_SECRET", label: "微信测试号 Secret", group: "微信测试号", secret: true },
  { key: "wx_openid", env: "WX_TPL_OPENID", label: "微信接收 openid", group: "微信测试号" },
  { key: "wx_tpl_1", env: "WX_TPL_ID_1", label: "微信测试号ID·示例模板1", group: "微信测试号" },
  { key: "wx_tpl_2", env: "WX_TPL_ID_2", label: "微信测试号ID·示例模板2", group: "微信测试号" },
];
async function readKvJson(env, key, fallback) {
  if (!env.KV) return fallback;
  try { const v = await env.KV.get(key); if (v) return JSON.parse(v); } catch {}
  return fallback;
}
// 面板操作日志：所有面板操作都记（入口/渠道增删改、密钥、改密码、登录/退出、测试发送、消息删除）
async function appendOpLog(env, action, detail) {
  try { if (await appendOpLogD1(env, action, detail)) return; } catch {}
  if (!env.KV) return;
  try {
    const list = await readKvJson(env, OP_LOG_KEY, []);
    const logs = Array.isArray(list) ? list : [];
    logs.unshift({ t: Date.now(), action: String(action || "").slice(0, 40), detail: String(detail || "").slice(0, 300) });
    await env.KV.put(OP_LOG_KEY, JSON.stringify(logs.slice(0, 200)));
  } catch {}
}
// 返回生效 env：只读 KV（旧入口直读 env 的代码靠这里拿到 KV 里的值）。
// Cloudflare 绑定变量已由 migrateEnvToKv 迁入 KV，这里先清掉绑定值再填 KV，
// 删掉旧变量后行为不变；渠道自身 config 优先于旧 channel_config（与 resolveChannel 一致）。
async function effectiveEnv(env) {
  const out = Object.assign({}, env);
  for (const f of CHANNEL_FIELDS) delete out[f.env];
  delete out.PATH_SECRET;
  delete out.WX_TPL_ID;
  const cfg = await readKvJson(env, CHANNEL_CONFIG_KEY, null);
  if (cfg && typeof cfg === "object") {
    for (const f of CHANNEL_FIELDS) {
      const v = cfg[f.key];
      if (typeof v === "string" && v) out[f.env] = v;
    }
  }
  const envNameByLegacyKey = {};
  for (const f of CHANNEL_FIELDS) envNameByLegacyKey[f.key] = f.env;
  for (const ch of await loadChannelList(env)) {
    if (!ch.builtin) continue;
    for (const [field, legacyKey] of Object.entries(ch.legacy || {})) {
      const v = ch.config && ch.config[field];
      if (typeof v === "string" && v && envNameByLegacyKey[legacyKey]) out[envNameByLegacyKey[legacyKey]] = v;
    }
    if (ch.type === "wx" && ch.config && Array.isArray(ch.config.templates)) {
      const tpls = sanitizeWxTemplates(ch.config.templates) || [];
      const d = tpls.find(t => t.id === "tpl_1");
      const c = tpls.find(t => t.id === "tpl_2");
      if (d && d.template_id) out.WX_TPL_ID_1 = d.template_id;
      if (c && c.template_id) out.WX_TPL_ID_2 = c.template_id;
      const first = tpls.find(t => t.template_id);
      if (first) out.WX_TPL_ID = first.template_id;
    }
  }
  if (!out.WX_TPL_ID && out.WX_TPL_ID_1) out.WX_TPL_ID = out.WX_TPL_ID_1;
  return out;
}
async function sendPushPlus(env, title, content) {
  const token = env.PUSHPLUS_TOKEN;
  if (!token) throw new Error("PushPlus 未配置：PUSHPLUS_TOKEN");
  const res = await fetch("https://www.pushplus.plus/send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, title: title || "通知", content: content || title || "", channel: env.PUSHPLUS_CHANNEL || "qq" }),
  });
  return res;
}
const BUILTIN_ROUTE_NAMES = ["qq_notify_1","qq_notify_2","notify_3","notify_4","notify_5","notify_6","nas_notify","wx_tpl_1","wx_tpl_2","admin","admin_api","m","qq","qq2"];
const CUSTOM_CHANNELS = { qq1: "QQ机器人1", qq2: "QQ机器人2", wx: "微信测试号", pushplus: "PushPlus" };
// ===== 渠道列表（可增删）=====
// channels_config: [{id,type,name,config:{字段:值},created,builtin?}]
// KV 里没有时用初始四渠道（config 为空，值走 channel_config 覆盖 / env 绑定），行为与旧版一致。
const CHANNELS_CONFIG_KEY = "channels_config";
const PATH_SECRET_KEY = "path_secret_override";
const ENV_MIGRATION_KEY = "env_migration_v1"; // 绑定变量迁移记录（只记字段名/状态，path_secret_default 供「恢复默认」）
const OP_LOG_KEY = "op_log"; // 面板操作日志（数组，最新在前，上限200，不记密钥明文/密码）
// 入口密钥只读 KV path_secret_override（面板可改；旧绑定 PATH_SECRET 首次请求时迁入）
const PATH_SECRET_RE = /^[A-Za-z0-9_-]{6,64}$/;
async function readPathSecretOverride(env) {
  if (!env.KV) return null;
  try {
    const v = await env.KV.get(PATH_SECRET_KEY);
    // 迁移进来的旧密钥格式可能不符合新规则，只要能当路径段用就认，保证旧链接不断
    if (v && /^[^\s/]{1,128}$/.test(String(v).trim())) return String(v).trim();
  } catch {}
  return null;
}
async function effectivePathSecret(env) {
  return (await readPathSecretOverride(env)) || "qq";
}
const CHANNEL_TYPES = {
  qq: { label: "QQ机器人", required: ["app_id", "app_secret", "target_id"], fields: [
    // 目标类型独立一行，排在「QQ机器人」那一行后面那一行（添加在类型行下方、修改在标题行下方），不挤同一行、不放最后；sendQq 只支持 user/group 两种
    { key: "target_type", label: "目标类型", default: "user", options: [
      { value: "user", label: "用户（私聊）" },
      { value: "group", label: "群聊" },
    ]},
    { key: "app_id", label: "AppID", placeholder: "QQ 开放平台机器人的 AppID" },
    { key: "app_secret", label: "AppSecret", secret: true, placeholder: "QQ 开放平台机器人的 AppSecret" },
    { key: "target_id", label: "目标 openid", placeholder: "接收消息的用户或群 openid" },
  ]},
  pushplus: { label: "PushPlus", required: ["token"], fields: [
    { key: "token", label: "PushPlus token", secret: true, placeholder: "pushplus.plus 个人中心里的 token" },
    { key: "channel", label: "渠道 qq/wechat/clawbot/cp/mail/sms/webhook", placeholder: "不填默认 qq" },
  ]},
  wx: { label: "微信测试号", required: ["appid", "secret", "openid"], fields: [
    { key: "appid", label: "微信测试号 AppID", placeholder: "微信公众平台测试号 AppID" },
    { key: "secret", label: "微信测试号 Secret", secret: true, placeholder: "微信公众平台测试号 Secret" },
    { key: "openid", label: "微信接收 openid", placeholder: "关注测试号后拿到的 openid" },
    // 模板ID 不再写死字段：改成可增删改的模板列表（config.templates，见 wxTemplatesFor）
  ]},
  clawbot: { label: "微信ClawBot", required: ["bot_token", "to_user_id", "context_token"], fields: [
    { key: "bot_token", label: "Bot Token", secret: true, placeholder: "扫码绑定自动填；也可手动填 iLink bot_token" },
    { key: "base_url", label: "接口地址（可选）", placeholder: "扫码绑定自动填；不填用 https://ilinkai.weixin.qq.com" },
    { key: "to_user_id", label: "接收用户 ID", placeholder: "扫码绑定自动填，如 xxx@im.wechat" },
    { key: "context_token", label: "context_token", secret: true, placeholder: "先给 ClawBot 发条消息，再点「获取 context_token」自动填" },
  ]},
  wecom: { label: "企业微信机器人", required: ["webhook_key"], fields: [
    { key: "webhook_key", label: "群机器人 Webhook Key", secret: true, placeholder: "企业微信群机器人 Webhook 地址里 key= 后面那串，也可直接粘完整地址" },
  ]},
  dingtalk: { label: "钉钉机器人", required: ["access_token"], fields: [
    { key: "access_token", label: "机器人 access_token", secret: true, placeholder: "钉钉群机器人 Webhook 地址里 access_token= 后面那串，也可粘完整地址" },
    { key: "secret", label: "加签 Secret（可选）", secret: true, placeholder: "机器人安全设置选了「加签」才填，SEC 开头那串" },
  ]},
  feishu: { label: "飞书机器人", required: ["webhook"], fields: [
    { key: "webhook", label: "机器人 Webhook 地址", secret: true, placeholder: "飞书群自定义机器人 Webhook 完整地址，也可只填最后那串 token" },
    { key: "secret", label: "签名校验 Secret（可选）", secret: true, placeholder: "机器人开了「签名校验」才填" },
  ]},
  telegram: { label: "Telegram Bot", required: ["bot_token", "chat_id"], fields: [
    { key: "bot_token", label: "Bot Token", secret: true, placeholder: "找 @BotFather 创建机器人拿到的 token" },
    { key: "chat_id", label: "Chat ID", placeholder: "接收消息的聊天/群组 ID，群组一般是负数" },
  ]},
  bark: { label: "Bark（iOS推送）", required: ["device_key"], fields: [
    { key: "device_key", label: "Device Key", secret: true, placeholder: "Bark App 里显示的设备 key" },
    { key: "server", label: "服务器地址（可选）", placeholder: "不填用官方 api.day.app，自建 Bark Server 填自己的地址" },
  ]},
  serverchan: { label: "Server酱", required: ["sendkey"], fields: [
    { key: "sendkey", label: "SendKey", secret: true, placeholder: "sct.ftqq.com 登录后拿到的 SendKey" },
  ]},
  smtp: { label: "邮件(SMTP)", required: ["smtp_host", "smtp_port", "username", "password", "sender_email", "to_email"], fields: [
    { key: "smtp_host", label: "SMTP 服务器", placeholder: "如 smtp.qq.com；域名邮箱填服务商给的 SMTP 服务器" },
    { key: "smtp_port", label: "端口（465/587）", default: "465", options: [
      { value: "465", label: "465（隐式 TLS）" },
      { value: "587", label: "587（STARTTLS）" },
    ]},
    { key: "username", label: "账号", placeholder: "一般是完整邮箱地址，如 xxx@qq.com" },
    { key: "password", label: "授权码/密码", secret: true, placeholder: "QQ 邮箱填 16 位授权码（不是 QQ 密码）；域名邮箱填密码或客户端授权码" },
    { key: "sender_email", label: "发件邮箱", placeholder: "一般填账号这个邮箱本身，多数服务商不许伪造其他发件地址" },
    { key: "sender_name", label: "发件人名字（可选）", placeholder: "不填默认用通知标题来源名 webhook" },
    { key: "to_email", label: "收件邮箱", placeholder: "接收通知的邮箱，可发任意邮箱，多个用英文逗号隔开" },
  ]},
  webhook: { label: "通用 Webhook", required: ["url"], fields: [
    { key: "url", label: "接收地址 URL", secret: true, placeholder: "POST JSON 到这个地址，内容含 title/content/text/time" },
    { key: "bearer_token", label: "Bearer Token（可选）", secret: true, placeholder: "对方需要 Authorization: Bearer 时填" },
  ]},
};
const BUILTIN_CHANNELS = [
  { id: "qq1", type: "qq", name: "QQ机器人1（QQ机器人1）", builtin: true,
    legacy: { app_id: "qq1_app_id", app_secret: "qq1_app_secret", target_type: "qq1_target_type", target_id: "qq1_target_id" },
    env: { app_id: "QQ_APP_ID", app_secret: "QQ_APP_SECRET", target_type: "TARGET_TYPE", target_id: "TARGET_ID" } },
  { id: "qq2", type: "qq", name: "QQ机器人2（QQ机器人2）", builtin: true,
    legacy: { app_id: "qq2_app_id", app_secret: "qq2_app_secret", target_type: "qq2_target_type", target_id: "qq2_target_id" },
    env: { app_id: "QQ2_APP_ID", app_secret: "QQ2_APP_SECRET", target_type: "QQ2_TARGET_TYPE", target_id: "QQ2_TARGET_ID" } },
  { id: "pushplus", type: "pushplus", name: "PushPlus", builtin: true,
    legacy: { token: "pushplus_token", channel: "pushplus_channel" },
    env: { token: "PUSHPLUS_TOKEN", channel: "PUSHPLUS_CHANNEL" } },
  { id: "wx", type: "wx", name: "微信测试号", builtin: true,
    legacy: { appid: "wx_appid", secret: "wx_secret", openid: "wx_openid", tpl_1: "wx_tpl_1", tpl_2: "wx_tpl_2" },
    env: { appid: "WX_TPL_APPID", secret: "WX_TPL_SECRET", openid: "WX_TPL_OPENID", tpl_1: "WX_TPL_ID_1", tpl_2: "WX_TPL_ID_2" } },
];
// 内置入口绑定的渠道（渠道被删后这些入口投递报错；系统路由不在此列）
const BUILTIN_ROUTE_CHANNEL = {
  qq_notify_1: "qq1", qq_notify_2: "qq2", notify_3: "qq2", notify_4: "qq2", notify_5: "qq2",
  notify_6: "qq2", nas_notify: "qq2", wx_tpl_1: "wx", wx_tpl_2: "wx",
};
// QQ 回调地址统一格式：每个 QQ 渠道添加时按渠道 id 生成专属地址 /qq/callback/<渠道id>，互不相同
// qq1/qq2 的旧地址保留兼容（开放平台已填的不能断），面板同时展示专属地址
function qqCallbackPath(id) {
  return "/qq/callback/" + encodeURIComponent(id);
}
function qqLegacyCallbackPath(id) {
  if (id === "qq1") return "/qq/callback";
  if (id === "qq2") return "/qq2/callback";
  return null;
}
async function loadChannelList(env) {
  const raw = await readKvJson(env, CHANNELS_CONFIG_KEY, null);
  if (Array.isArray(raw)) {
    return raw.filter(c => c && c.id && (CHANNEL_TYPES[c.type] || c.type === "brevo" || c.type === "resend")).map(c => {
      const base = BUILTIN_CHANNELS.find(b => b.id === c.id);
      const type = (c.type === "brevo" || c.type === "resend") ? "smtp" : c.type; // 邮件渠道 Brevo/Resend→SMTP 迁移，发件/收件字段保留，服务器/账号/授权码需重新填
      return { id: c.id, type, name: (c.id === "wx" && c.name === "微信模板") ? "微信测试号" : ((c.name === "邮件(Brevo)" || c.name === "邮件(Resend)") ? "邮件(SMTP)" : (c.name || c.id)), builtin: !!base,
        legacy: base ? base.legacy : null, env: base ? base.env : null,
        config: (c.config && typeof c.config === "object") ? c.config : {}, created: c.created || null };
    });
  }
  return BUILTIN_CHANNELS.map(b => ({ ...b, config: {} }));
}
async function saveChannelList(env, list) {
  const out = list.map(c => ({ id: c.id, type: c.type, name: c.name, config: c.config || {}, created: c.created || null }));
  await env.KV.put(CHANNELS_CONFIG_KEY, JSON.stringify(out));
}
// 解析渠道生效配置：只读 KV——渠道自身 config > 旧 channel_config（初始渠道）。
// 绑定变量已迁入 KV，不再回退 env，删掉 Cloudflare 旧变量后行为不变。
async function resolveChannel(env, ch) {
  const legacyCfg = ch.builtin ? (await readKvJson(env, CHANNEL_CONFIG_KEY, {}) || {}) : {};
  const cfg = {}, sources = {};
  for (const f of CHANNEL_TYPES[ch.type].fields) {
    const own = ch.config && typeof ch.config[f.key] === "string" && ch.config[f.key] ? ch.config[f.key] : "";
    const leg = ch.builtin && typeof legacyCfg[ch.legacy[f.key]] === "string" && legacyCfg[ch.legacy[f.key]] ? legacyCfg[ch.legacy[f.key]] : "";
    cfg[f.key] = own || leg || "";
    sources[f.key] = own || leg ? "kv" : "none";
  }
  if (ch.type === "wx") {
    cfg.templates = wxTemplatesFor(env, ch, legacyCfg);
    const d = cfg.templates.find(t => t.id === "tpl_1");
    const c = cfg.templates.find(t => t.id === "tpl_2");
    cfg.tpl_1 = d ? d.template_id : "";
    cfg.tpl_2 = c ? c.template_id : "";
  }
  return { cfg, sources };
}
// ===== 微信测试号模板列表（可增删改）=====
// 存渠道 config.templates: [{id,name,template_id}]。初始渠道没存过列表时，用旧绑定
// WX_TPL_ID_1 / WX_TPL_ID_2（或旧 channel_config 覆盖）种出初始两条
// （id 固定 tpl_1/tpl_2，名字「示例模板1」「示例模板2」），「通用模板」
// （id 固定 general，模板ID留空待填）始终排第一条，可改名/删除/添加；
// 已有列表缺通用模板时自动补到第一条、已有但不在第一条时重排到第一条
// （其余顺序不变，不覆盖已有条目）；面板保存过列表后置
// wx_general_template_seeded，用户删掉通用模板不会复活。其他条目删了不回退绑定。
const WX_GENERAL_TEMPLATE = { id: "general", name: "通用模板", template_id: "" };
function isGeneralWxTemplate(t) {
  return !!t && (t.id === WX_GENERAL_TEMPLATE.id || t.name === WX_GENERAL_TEMPLATE.name);
}
function withGeneralWxTemplate(list, seeded) {
  const out = Array.isArray(list) ? list.slice() : [];
  const at = out.findIndex(isGeneralWxTemplate);
  if (at > 0) out.unshift(out.splice(at, 1)[0]); // 通用模板排第一条，其余顺序不变
  else if (at < 0 && !seeded) out.unshift({ ...WX_GENERAL_TEMPLATE, source: "none" });
  return out;
}
function wxGeneralTemplateNeeded(ch) {
  if (!ch || ch.type !== "wx") return false;
  const stored = ch.config && Array.isArray(ch.config.templates) ? sanitizeWxTemplates(ch.config.templates) : null;
  if (!stored) return !(ch.config && ch.config.wx_general_template_seeded);
  const at = stored.findIndex(isGeneralWxTemplate);
  if (at >= 0) return at > 0; // 已有但不在第一条也要重排（哪怕已 seeded）
  return !(ch.config && ch.config.wx_general_template_seeded); // 删掉后不复活
}
function sanitizeWxTemplates(list) {
  if (!Array.isArray(list)) return null;
  const out = [], seen = new Set();
  for (const raw of list.slice(0, 20)) {
    if (!raw || typeof raw !== "object") continue;
    const name = String(raw.name || "").trim().slice(0, 30);
    const template_id = String(raw.template_id != null ? raw.template_id : (raw.templateId || "")).trim().slice(0, 128);
    if (!name && !template_id) continue;
    let id = String(raw.id || "").trim();
    if (!/^[A-Za-z0-9_-]{1,40}$/.test(id) || seen.has(id)) id = "tpl_" + randomId(8);
    seen.add(id);
    out.push({ id, name: name || "未命名模板", template_id });
  }
  return out;
}
function wxTemplatesFor(env, ch, legacyCfg) {
  const stored = ch.config && Array.isArray(ch.config.templates) ? sanitizeWxTemplates(ch.config.templates) : null;
  if (stored) {
    // 迁移时序坑：模板列表可能先以空 template_id 落 KV，后补迁的旧绑定 ID 在 legacyCfg 里，
    // 空条目要从 legacyCfg 补上，否则模板永远发不出（客服超48h后无卡片兜底）。
    const legById = { tpl_1: "wx_tpl_1", tpl_2: "wx_tpl_2" };
    const filled = stored.map(t => {
      if (!t.template_id && ch.builtin && legById[t.id] && legacyCfg && legacyCfg[legById[t.id]])
        return { ...t, template_id: String(legacyCfg[legById[t.id]]), source: "kv" };
      return { ...t, source: "kv" };
    });
    // 已有用户列表补/重排通用模板到第一条（不覆盖已有；保存过列表后 seeded，删掉不复活）
    return withGeneralWxTemplate(filled, !!(ch.config && ch.config.wx_general_template_seeded));
  }
  const seed = [];
  if (ch.builtin) {
    const pairs = [
      ["tpl_1", "示例模板1", "wx_tpl_1"],
      ["tpl_2", "示例模板2", "wx_tpl_2"],
    ];
    for (const [id, name, legKey] of pairs) {
      const leg = legacyCfg && typeof legacyCfg[legKey] === "string" && legacyCfg[legKey] ? legacyCfg[legKey] : "";
      seed.push({ id, name, template_id: leg || "", source: leg ? "kv" : "none" });
    }
    return withGeneralWxTemplate(seed, !!(ch.config && ch.config.wx_general_template_seeded));
  }
  // 后加的微信渠道旧版填过 tpl_1/tpl_2 的，迁移成列表；没填过就是空列表
  if (ch.config && (ch.config.tpl_1 || ch.config.tpl_2)) {
    if (ch.config.tpl_1) seed.push({ id: "tpl_1", name: "示例模板1", template_id: String(ch.config.tpl_1), source: "kv" });
    if (ch.config.tpl_2) seed.push({ id: "tpl_2", name: "示例模板2", template_id: String(ch.config.tpl_2), source: "kv" });
  }
  return withGeneralWxTemplate(seed, !!(ch.config && ch.config.wx_general_template_seeded));
}

// ===== 绑定变量 -> KV 迁移（首次请求自动跑，幂等）=====
// 把 Cloudflare 绑定变量（初始渠道变量 + PATH_SECRET）迁入 KV：
//   渠道值 -> channels_config 各内置渠道 config（同步旧 channel_config，旧入口直读 env 的代码靠 effectiveEnv 从 KV 取）
//   入口密钥 -> path_secret_override
// 已有 KV 配置不覆盖；已删的内置渠道不复活；记录只存字段名，不回显密钥明文。
// 迁移完成后只读 KV，面板提示可删 Cloudflare 旧变量（保留 KV 绑定）。
function envBindingNamesPresent(env) {
  const names = [...new Set(CHANNEL_FIELDS.map(f => f.env).concat(["PATH_SECRET", "WX_TPL_ID"]))];
  return names.filter(n => typeof env[n] === "string" && env[n].trim());
}
async function migrateEnvToKv(env) {
  const present = envBindingNamesPresent(env);
  if (!env.KV) return { done: false, env_present: present };
  const existing = await readKvJson(env, ENV_MIGRATION_KEY, null);
  // 已迁移过也要补迁：部署时序可能让普通变量晚到（先摘变量后迁移），done 后发现 env 里还有
  // KV 缺失的字段就补上；已有 KV 配置不覆盖，补完仍幂等。
  if (existing && existing.done && !present.length) {
    // 变量已迁完也要给已有微信渠道补/重排通用模板；不需要处理才直接返回，避免每请求写 KV
    const curList = await loadChannelList(env);
    if (!curList.some(wxGeneralTemplateNeeded)) return { ...existing, env_present: present };
  }
  const migrated = [];
  // 1) 旧 channel_config：缺的字段用绑定变量补（已有不覆盖）
  const legacyCfg = { ...((await readKvJson(env, CHANNEL_CONFIG_KEY, {})) || {}) };
  let legacyChanged = false;
  for (const f of CHANNEL_FIELDS) {
    const v = typeof env[f.env] === "string" ? env[f.env].trim() : "";
    if (v && !(typeof legacyCfg[f.key] === "string" && legacyCfg[f.key])) {
      legacyCfg[f.key] = v; legacyChanged = true; migrated.push(f.env);
    }
  }
  // 旧单模板绑定 WX_TPL_ID：没有 WX_TPL_ID_1 时迁到示例模板条目
  const singleTpl = typeof env.WX_TPL_ID === "string" ? env.WX_TPL_ID.trim() : "";
  if (singleTpl && !(typeof legacyCfg.wx_tpl_1 === "string" && legacyCfg.wx_tpl_1)) {
    legacyCfg.wx_tpl_1 = singleTpl; legacyChanged = true; migrated.push("WX_TPL_ID");
  }
  if (legacyChanged) await env.KV.put(CHANNEL_CONFIG_KEY, JSON.stringify(legacyCfg));
  // 2) channels_config：内置渠道 config 缺的字段从 legacyCfg（= KV 旧覆盖或刚迁的绑定值）补；
  //    列表不存在时把初始四渠道落 KV；已删的内置渠道不在列表里，不复活
  const storedList = await readKvJson(env, CHANNELS_CONFIG_KEY, null);
  const list = await loadChannelList(env);
  let listChanged = !Array.isArray(storedList);
  for (const ch of list) {
    if (ch.type === "wx" && wxGeneralTemplateNeeded(ch)) {
      const cur = Array.isArray(ch.config.templates) ? sanitizeWxTemplates(ch.config.templates) : null;
      if (cur) {
        ch.config.templates = withGeneralWxTemplate(cur, false).map(t => ({ id: t.id, name: t.name, template_id: t.template_id }));
      }
      // cur 为空时下面 builtin 分支种初始列表（含通用模板）；后加渠道在下方单独补
      if (cur || !ch.builtin) {
        if (!cur) ch.config.templates = [{ ...WX_GENERAL_TEMPLATE }];
        ch.config.wx_general_template_seeded = true;
        listChanged = true;
      }
    }
    if (!ch.builtin) continue;
    for (const f of CHANNEL_TYPES[ch.type].fields) {
      if (!(typeof ch.config[f.key] === "string" && ch.config[f.key])) {
        const v = legacyCfg[ch.legacy[f.key]];
        if (typeof v === "string" && v) { ch.config[f.key] = v; listChanged = true; }
      }
    }
    if (ch.type === "wx") {
      if (!Array.isArray(ch.config.templates)) {
        ch.config.templates = [
          { ...WX_GENERAL_TEMPLATE },
          { id: "tpl_1", name: "示例模板1", template_id: legacyCfg.wx_tpl_1 || "" },
          { id: "tpl_2", name: "示例模板2", template_id: legacyCfg.wx_tpl_2 || "" },
        ];
        ch.config.wx_general_template_seeded = true;
        listChanged = true;
      } else {
        for (const t of ch.config.templates) {
          const leg = t.id === "tpl_1" ? legacyCfg.wx_tpl_1 : t.id === "tpl_2" ? legacyCfg.wx_tpl_2 : "";
          if (t && !t.template_id && leg) { t.template_id = leg; listChanged = true; }
        }
      }
    }
  }
  if (listChanged) await saveChannelList(env, list);
  // 3) 入口密钥：KV 没有才迁绑定 PATH_SECRET（已有不覆盖）
  const override = await readPathSecretOverride(env);
  const envSecret = typeof env.PATH_SECRET === "string" ? env.PATH_SECRET.trim() : "";
  let pathSecretMigrated = false;
  if (!override && envSecret && /^[^\s/]{1,128}$/.test(envSecret)) {
    await env.KV.put(PATH_SECRET_KEY, envSecret);
    pathSecretMigrated = true; migrated.push("PATH_SECRET");
  }
  // 已迁移且这次什么都没补：直接返回，不重写迁移记录（省 KV write）。
  if (existing && existing.done && !migrated.length && !listChanged && !legacyChanged && !pathSecretMigrated) {
    return { ...existing, env_present: present };
  }
  const record = {
    ...(existing && existing.done ? existing : {}),
    done: true,
    at: existing && existing.done ? existing.at : Date.now(),
    migrated_fields: [...new Set([...((existing && existing.migrated_fields) || []), ...migrated])],
    path_secret_migrated: pathSecretMigrated,
    // 「恢复默认」恢复到这个值（原绑定 PATH_SECRET；没绑过则为迁移时 KV 里的密钥）
    path_secret_default: envSecret || override || (existing && existing.path_secret_default) || null,
    env_present_at_migration: present,
  };
  // 记录没变化就不重写：绑着 PATH_SECRET 的部署否则每个请求都白写一次 KV。
  if (JSON.stringify(record) !== JSON.stringify(existing)) {
    await env.KV.put(ENV_MIGRATION_KEY, JSON.stringify(record));
  }
  if (migrated.length) {
    await appendOpLog(env, "变量迁移", "Cloudflare 绑定变量已迁入 KV：" + migrated.join("、") + "；可删旧变量（保留 KV 绑定）");
  }
  return { ...record, env_present: present };
}
// 按选择器（模板条目 id 或名字）挑模板；没选时默认第一条填了模板ID的
function pickWxTemplate(templates, selector) {
  const list = Array.isArray(templates) ? templates : [];
  if (!selector) return list.find(t => t.template_id) || list[0] || null;
  return list.find(t => t.id === selector || t.name === selector) || null;
}
async function sendPushPlusCfg(cfg, title, content) {
  if (!cfg.token) throw new Error("PushPlus 未配置：token");
  return fetch("https://www.pushplus.plus/send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: cfg.token, title: title || "通知", content: content || title || "", channel: cfg.channel || "qq" }),
  });
}
// ===== 主流推送渠道投递（企业微信/钉钉/飞书/Telegram/Bark/Server酱/通用Webhook/微信ClawBot）=====
async function hmacSha256Base64(keyStr, msgStr) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(keyStr), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msgStr));
  let bin = "";
  for (const b of new Uint8Array(sig)) bin += String.fromCharCode(b);
  return btoa(bin);
}
function postJson(url, body, headers) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(headers || {}) },
    body: JSON.stringify(body),
  });
}
// 从完整 Webhook 地址里抠参数，抠不到就当原值用
function extractParam(value, param) {
  const v = String(value || "").trim();
  const m = v.match(new RegExp("[?&]" + param + "=([^&\s]+)"));
  return m ? decodeURIComponent(m[1]) : v;
}

// ===== 微信 ClawBot（腾讯 iLink 协议）=====
// 扫码绑定拿 bot_token，通知发到绑定者本人微信私聊（只能发自己，不能进群/发好友）。
const ILINK_BASE = "https://ilinkai.weixin.qq.com";
function ilinkHeaders(botToken) {
  const uin = new Uint32Array(1);
  crypto.getRandomValues(uin);
  const h = { "Content-Type": "application/json", "AuthorizationType": "ilink_bot_token",
    "X-WECHAT-UIN": btoa(String(uin[0])) };
  if (botToken) h.Authorization = "Bearer " + botToken;
  return h;
}
function ilinkBase(cfg) {
  let b = String((cfg && cfg.base_url) || "").trim() || ILINK_BASE;
  if (!/^https:\/\//i.test(b)) throw new Error("微信ClawBot 接口地址不对：base_url 须 https");
  return b.replace(/\/+$/, "");
}
async function ilinkJson(url, opts) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  if (!data || typeof data !== "object")
    throw new Error("iLink 接口返回异常（HTTP " + res.status + "）：" + text.slice(0, 120));
  return data;
}

// context_token 实测约 24 小时窗口、每 token 约 10 条发送额度，过期/额度用尽/短时连发
// sendmessage 回 ret=-2 "prepare failed"（HTTP 仍 200）。所以：发送前短超时 getupdates
// 刷新最新入站 token（有新消息立刻返回，没有就超时用缓存）；失败先刷新重试，
// 还不行去掉 context_token 再试一次（iLink 接受无 token 发送，社区实测可送达）。
async function clawbotRefresh(env, ch, cfg, timeoutMs) {
  // 返回 true 表示拿到了新入站消息并已更新 cfg/ch.config（并落 KV）
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 2000);
  let d;
  try {
    d = await ilinkJson(ilinkBase(cfg) + "/ilink/bot/getupdates", {
      method: "POST", headers: ilinkHeaders(cfg.bot_token), signal: ctrl.signal,
      body: JSON.stringify({ get_updates_buf: (ch.config && ch.config.get_updates_buf) || "",
        base_info: { channel_version: "1.0.2" } }),
    });
  } catch { return false; } finally { clearTimeout(timer); }
  if (!d || (typeof d.ret === "number" && d.ret !== 0)) return false;
  let dirty = false;
  if (typeof d.get_updates_buf === "string" && d.get_updates_buf &&
      d.get_updates_buf !== (ch.config && ch.config.get_updates_buf)) {
    ch.config.get_updates_buf = d.get_updates_buf; dirty = true;
  }
  const msgs = Array.isArray(d.msgs) ? d.msgs : [];
  const inbound = msgs.filter(m => m && m.message_type === 1 && m.context_token && m.from_user_id);
  let got = false;
  if (inbound.length) {
    const last = inbound[inbound.length - 1];
    if (String(last.context_token) !== cfg.context_token) { got = true;
      ch.config.quota_used = 0; ch.config.quota_since = Date.now(); delete ch.config.locked_until; }
    cfg.context_token = String(last.context_token);
    cfg.to_user_id = String(last.from_user_id);
    ch.config.context_token = cfg.context_token;
    ch.config.to_user_id = cfg.to_user_id;
    dirty = true;
  }
  if (dirty && env && env.KV) {
    try {
      const list = await loadChannelList(env);
      const target = list.find(c => c.id === ch.id);
      if (target) { target.config = { ...target.config, ...ch.config }; await saveChannelList(env, list); }
    } catch {}
  }
  return got;
}
async function clawbotSendOnce(cfg, text, withContext, clientId) {
  // client_id 是服务端去重 ID：缺失/不唯一会被静默丢弃（第一条到、后面全没）。
  // from_user_id 必须为空字符串。同一条消息的重试复用同一 client_id（幂等）。
  const msg = { from_user_id: "", to_user_id: cfg.to_user_id,
    client_id: clientId || ("openclaw-weixin:" + Date.now() + "-" + randomId(8)),
    message_type: 2, message_state: 2,
    item_list: [{ type: 1, text_item: { text: text.slice(0, 4000) } }] };
  if (withContext && cfg.context_token) msg.context_token = cfg.context_token;
  const res = await fetch(ilinkBase(cfg) + "/ilink/bot/sendmessage", {
    method: "POST", headers: ilinkHeaders(cfg.bot_token),
    body: JSON.stringify({ msg, base_info: { channel_version: "1.0.2" } }),
  });
  const body = await res.text();
  let d = null; try { d = JSON.parse(body); } catch {}
  const ret = d && typeof d.ret === "number" ? d.ret : null;
  const errmsg = d ? String(d.errmsg || d.err_msg || d.message || "") : "";
  return { http: res.status, ret, errmsg, body, client_id: msg.client_id,
    ok: res.ok && (ret === null || ret === 0) };
}

async function clawbotPersist(env, ch) {
  if (!env || !env.KV || !ch.id) return;
  try { const list = await loadChannelList(env); const t = list.find(c => c.id === ch.id);
    if (t) { t.config = { ...t.config, ...ch.config };
      if (!ch.config.pending) delete t.config.pending;
      if (!ch.config.locked_until) delete t.config.locked_until;
      await saveChannelList(env, list); } } catch {}
}
function clawbotQueue(ch, text) {
  const q = Array.isArray(ch.config.pending) ? ch.config.pending : [];
  q.push({ t: Date.now(), text: text.slice(0, 2000) });
  ch.config.pending = q.slice(-20);
  return ch.config.pending.length;
}
async function sendClawbotChannel(env, ch, cfg, title, content) {
  if (!cfg.bot_token) throw new Error("微信ClawBot 未绑定：去「渠道对接」扫码绑定");
  if (!cfg.to_user_id) throw new Error("微信ClawBot 未配置：to_user_id（重新扫码绑定）");
  let text = content ? (title || "通知") + "\n\n" + content : (title || "通知");
  const attempts = [];
  // 发送前刷新：用户刚给 ClawBot 发过消息时，这里能拿到最新 context_token（新 token 重置额度计数）
  const refreshed = await clawbotRefresh(env, ch, cfg, 2000).catch(() => false);
  // 熔断：上次带 token 与无 token 都 ret=-2 后 30 分钟内不再撞接口（社区实测硬撞会把拒绝拖到十几小时），
  // 消息排队；用户回一条消息刷新 token 后，下一条发送会把队列合并成一条发出，只耗 1 条额度。
  if (!refreshed && ch.config.locked_until && Date.now() < ch.config.locked_until) {
    const n = clawbotQueue(ch, text); await clawbotPersist(env, ch);
    return new Response(JSON.stringify({ ok: false, queued: true, pending: n,
      error: "微信ClawBot 额度已用尽/被限流，消息已排队（共 " + n + " 条）；在微信里给「微信ClawBot」回一条消息刷新，队列会自动合并发出" }),
      { status: 502, headers: { "Content-Type": "application/json" } });
  }
  // 有排队消息时合并成一条发（省额度）
  const pending = Array.isArray(ch.config.pending) ? ch.config.pending : [];
  if (pending.length) {
    text = pending.map(x => x.text).concat([text]).join("\n\n———\n\n").slice(0, 3900);
    attempts.push({ merged_pending: pending.length });
  }
  // 额度搭载提醒：每条消息尾巴都带提醒（从第 1 条起），不额外耗额度
  const usedBefore = Number(ch.config.quota_used || 0);
  text += "\n\n（ClawBot 额度约剩 " + Math.max(0, 9 - usedBefore) + " 条，回我一条消息可刷新额度）";
  const clientId = "openclaw-weixin:" + Date.now() + "-" + randomId(8);
  let r = await clawbotSendOnce(cfg, text, true, clientId);
  attempts.push({ client_id: clientId, with_context_token: !!cfg.context_token, ret: r.ret, errmsg: r.errmsg, http: r.http });
  if (!r.ok && r.ret === -2) {
    // token 过期/额度用尽/限流：先刷新拿新 token 重试
    const got = await clawbotRefresh(env, ch, cfg, 3000).catch(() => false);
    if (got) {
      r = await clawbotSendOnce(cfg, text, true, clientId);
      attempts.push({ client_id: clientId, refreshed: true, with_context_token: true, ret: r.ret, errmsg: r.errmsg, http: r.http });
    }
    if (!r.ok && r.ret === -2) {
      // 还不行：去掉 context_token 发送（iLink 接受，社区实测可送达）
      r = await clawbotSendOnce(cfg, text, false, clientId);
      attempts.push({ client_id: clientId, contextless_fallback: true, ret: r.ret, errmsg: r.errmsg, http: r.http });
    }
  }
  if (r.ok) {
    if (attempts.some(a => a.with_context_token)) ch.config.quota_used = Number(ch.config.quota_used || 0) + 1;
    delete ch.config.pending; delete ch.config.locked_until;
    await clawbotPersist(env, ch);
    let d = null; try { d = JSON.parse(r.body); } catch {}
    const out = { ...(d && typeof d === "object" ? d : {}), ok: true, attempts };
    return new Response(JSON.stringify(out), { status: 200, headers: { "Content-Type": "application/json" } });
  }
  let queued = 0;
  if (r.ret === -2 && env && env.KV && ch.id) {
    ch.config.locked_until = Date.now() + 30 * 60 * 1000;
    ch.config.pending = [{ t: Date.now(), text: text.slice(0, 3900) }]; queued = 1; await clawbotPersist(env, ch);
  }
  const hint = r.ret === -2
    ? "context_token 可能已过期/额度用尽或发送太频繁：在微信里给「微信ClawBot」发一条消息刷新，再重试；连发时拉开间隔"
    : (r.ret === -14 ? "iLink 会话异常（ret=-14）：等约 1 小时再试，或重新扫码绑定" : "看 ret/errmsg 定位");
  return new Response(JSON.stringify({ ok: false, ret: r.ret, errmsg: r.errmsg, http: r.http,
    queued: queued > 0, pending: queued,
    error: "微信ClawBot 发送失败 ret=" + r.ret + (r.errmsg ? " errmsg=" + r.errmsg : "") + "；" + hint,
    attempts }), { status: 502, headers: { "Content-Type": "application/json" } });
}
// ===== 通用 SMTP 邮件（cloudflare:sockets 手写最小客户端）=====
// 465 隐式 TLS，587 先明文 EHLO 再 STARTTLS 升级。单次读超时 30 秒
// （QQ 问候可慢到 20 秒）。错误只带 SMTP 回复码和服务器原文，
// 绝不把 AUTH 的 Base64 账号/授权码拼进错误信息（面板会展示错误）。
function smtpB64(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function smtpSubject(title) {
  // 中文主题 RFC 2047 编码，按字节切分避免单行过长
  const bytes = new TextEncoder().encode(title);
  if (!bytes.some(b => b > 127)) return title.replace(/[\r\n]/g, " ");
  const parts = [];
  for (let i = 0; i < bytes.length; i += 45) {
    let bin = "";
    for (const b of bytes.slice(i, i + 45)) bin += String.fromCharCode(b);
    parts.push("=?UTF-8?B?" + btoa(bin) + "?=");
  }
  return parts.join("\r\n ");
}
async function sendSmtpMail(cfg, title, content, text) {
  const host = String(cfg.smtp_host || "").trim();
  const port = Number(cfg.smtp_port || 465);
  let username = String(cfg.username || "").trim();
  const password = String(cfg.password || "").trim();
  const sender = String(cfg.sender_email || "").trim();
  const tos = String(cfg.to_email || "").split(/[,;，；\s]+/).map(x => x.trim()).filter(Boolean);
  if (!host) throw new Error("邮件(SMTP)未配置：smtp_host（如 smtp.qq.com）");
  if (port !== 465 && port !== 587) throw new Error("邮件(SMTP)端口不对：smtp_port 只能填 465 或 587");
  if (!username) throw new Error("邮件(SMTP)未配置：username（一般是完整邮箱地址）");
  if (!password) throw new Error("邮件(SMTP)未配置：password（QQ 邮箱填 16 位授权码，不是 QQ 密码）");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(sender)) throw new Error("邮件(SMTP)发件邮箱不对：sender_email");
  if (!tos.length || tos.some(x => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x))) throw new Error("邮件(SMTP)收件邮箱不对：to_email");
  // 账号只填了 @ 前面部分、且和发件邮箱同名时，自动补成完整邮箱（多数服务商要求完整地址）
  if (username && !username.includes("@") && sender.split("@")[0] === username) username = sender;
  const senderName = (String(cfg.sender_name || "").trim() || "webhook").replace(/[<>"\r\n]/g, "").trim() || "webhook";
  const html = "<div style=\"font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;line-height:1.6\">"
    + "<h3 style=\"margin:0 0 12px\">" + escapeHtml(title) + "</h3>"
    + (content ? "<div style=\"white-space:pre-wrap\">" + escapeHtml(content) + "</div>" : "")
    + "</div>";
  const boundary = "----=_webhook_" + Math.random().toString(36).slice(2) + Date.now().toString(36);
  const fold = b64 => b64.replace(/(.{76})/g, "$1\r\n");
  const message = [
    "From: " + smtpSubject(senderName) + " <" + sender + ">",
    "To: " + tos.join(", "),
    "Subject: " + smtpSubject(title),
    "Date: " + new Date().toUTCString(),
    "MIME-Version: 1.0",
    "Content-Type: multipart/alternative; boundary=\"" + boundary + "\"",
    "",
    "--" + boundary,
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    fold(smtpB64(text)),
    "--" + boundary,
    "Content-Type: text/html; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    fold(smtpB64(html)),
    "--" + boundary + "--",
    "",
  ].join("\r\n");

  let socket = connect({ hostname: host, port }, { secureTransport: port === 465 ? "on" : "starttls" });
  let reader, writer, buffer = "";
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  function attach() {
    reader = socket.readable.getReader();
    writer = socket.writable.getWriter();
  }
  attach();
  async function readReply() {
    // 多行回复：中间行 "NNN-..."，最后一行 "NNN ..." 或裸 "NNN"；兼容只发 LF 的服务器
    const deadline = Date.now() + 30000;
    for (;;) {
      const lines = [];
      let start = 0, idx;
      while ((idx = buffer.indexOf("\n", start)) >= 0) {
        const line = buffer.slice(start, idx).replace(/\r$/, "");
        lines.push(line);
        if (/^\d{3}( |$)/.test(line)) {
          buffer = buffer.slice(idx + 1);
          return lines.join("\n");
        }
        start = idx + 1;
      }
      const remain = deadline - Date.now();
      if (remain <= 0) throw new Error("邮件(SMTP)超时：等服务器回复超过 30 秒（检查服务器/端口，465 和 587 别混）");
      const chunk = await Promise.race([
        reader.read(),
        new Promise((_, reject) => setTimeout(() => reject(new Error("邮件(SMTP)超时：等服务器回复超过 30 秒（检查服务器/端口，465 和 587 别混）")), remain)),
      ]);
      if (chunk.done) throw new Error("邮件(SMTP)连接被服务器关闭（检查服务器/端口，465 和 587 别混）");
      buffer += decoder.decode(chunk.value, { stream: true });
    }
  }
  async function command(cmd, expect, label) {
    await writer.write(encoder.encode(cmd + "\r\n"));
    const reply = await readReply();
    const code = Number(reply.slice(0, 3));
    if (!expect.includes(code)) {
      const hint = code === 535 ? "（账号/授权码不对，或异地 IP 风控：去邮箱网页版确认 SMTP 已开启、授权码没过期）"
        : code === 504 ? "（服务器不认这个命令参数：多半认证方式或 EHLO 名字不被接受，已自动换方式重试仍失败时，检查 SMTP 服务器/端口是否填对）"
        : code === 550 ? "（多半发件邮箱和账号不一致，或被收件方拒收）" : "";
      throw new Error("邮件(SMTP)" + label + "失败，服务器回复 " + code + hint + "：" + reply.replace(/\s+/g, " ").slice(0, 200));
    }
    return reply;
  }
  async function rawCommand(cmd) {
    await writer.write(encoder.encode(cmd + "\r\n"));
    const reply = await readReply();
    return { code: Number(reply.slice(0, 3)), reply };
  }
  // EHLO 名字必须是全域名（FQDN）：发 "EHLO webhook" 会被严格服务器回 504 5.5.2 拒绝
  const ehloName = "webhook.example.com";
  let authMechs = [];
  async function ehlo() {
    let r = await rawCommand("EHLO " + ehloName);
    if (r.code !== 250) r = await rawCommand("EHLO [127.0.0.1]");
    if (r.code !== 250) r = await rawCommand("HELO " + ehloName);
    if (r.code !== 250)
      throw new Error("邮件(SMTP)EHLO失败，服务器回复 " + r.code + "：" + r.reply.replace(/\s+/g, " ").slice(0, 200));
    // 解析服务器广告的认证方式：250-AUTH LOGIN PLAIN / 250-AUTH=LOGIN 两种写法都认
    authMechs = [];
    for (const line of r.reply.split("\n")) {
      const m = line.match(/^\d{3}[- ]AUTH[ =](.+)$/i);
      if (m) authMechs.push(...m[1].trim().toUpperCase().split(/\s+/));
    }
    return r.reply;
  }
  async function tryAuth(mech) {
    if (mech === "PLAIN") {
      let r = await rawCommand("AUTH PLAIN " + smtpB64("\0" + username + "\0" + password));
      if (r.code === 334) r = await rawCommand(smtpB64("\0" + username + "\0" + password));
      return r;
    }
    let r = await rawCommand("AUTH LOGIN");
    if (r.code !== 334) return r;
    r = await rawCommand(smtpB64(username));
    if (r.code !== 334) { try { await rawCommand("*"); } catch (e) {} return r; }
    return rawCommand(smtpB64(password));
  }
  try {
    const greeting = await readReply();
    if (Number(greeting.slice(0, 3)) !== 220)
      throw new Error("邮件(SMTP)连接失败，服务器回复 " + greeting.replace(/\s+/g, " ").slice(0, 200));
    await ehlo();
    if (port === 587) {
      await command("STARTTLS", [220], "STARTTLS");
      // 升级 TLS 前必须释放 reader/writer 锁
      reader.releaseLock(); writer.releaseLock();
      socket = socket.startTls();
      buffer = "";
      attach();
      await ehlo();
    }
    // 按服务器广告的 AUTH 机制选认证方式：只认 PLAIN 的服务器对 AUTH LOGIN 回 504。
    // 广告里有的优先（LOGIN 在前，QQ 等常用），没广告就两种都试；504/502 才换下一种，
    // 535 是账号/授权码问题，换方式也没用，直接报错。
    const order = ["LOGIN", "PLAIN"].filter(m => !authMechs.length || authMechs.includes(m));
    if (!order.length)
      throw new Error("邮件(SMTP)认证失败：服务器只支持 " + authMechs.join("/") + " 认证，本面板支持 LOGIN/PLAIN（检查 SMTP 服务器/端口是否填对）");
    let authR = null;
    for (const mech of order) {
      authR = await tryAuth(mech);
      if (authR.code === 235) break;
      if (![500, 502, 504].includes(authR.code)) break;
    }
    if (!authR || authR.code !== 235) {
      const code = authR ? authR.code : 0;
      const hint = code === 535 ? "（账号/授权码不对，或异地 IP 风控：去邮箱网页版确认 SMTP 已开启、授权码没过期）"
        : code === 504 ? "（服务器不认 LOGIN/PLAIN 认证方式，检查 SMTP 服务器/端口是否填对，465 和 587 别混）" : "";
      throw new Error("邮件(SMTP)认证失败，服务器回复 " + code + hint + "：" + (authR ? authR.reply.replace(/\s+/g, " ").slice(0, 200) : ""));
    }
    await command("MAIL FROM:<" + sender + ">", [250], "发件人");
    for (const to of tos) await command("RCPT TO:<" + to + ">", [250, 251], "收件人");
    await command("DATA", [354], "发送");
    // 正文行首的 . 要转义成 ..，避免提前结束 DATA
    const data = message.replace(/\r\n\./g, "\r\n..");
    await writer.write(encoder.encode(data + "\r\n.\r\n"));
    const done = await readReply();
    const code = Number(done.slice(0, 3));
    if (code !== 250)
      throw new Error("邮件(SMTP)发送失败，服务器回复 " + code + "：" + done.replace(/\s+/g, " ").slice(0, 200));
    try { await command("QUIT", [221], "退出"); } catch (e) { /* 邮件已发，QUIT 失败不算失败 */ }
    return new Response(JSON.stringify({ ok: true, via: "smtp", to: tos, reply: done.replace(/\s+/g, " ").slice(0, 200) }),
      { status: 200, headers: { "Content-Type": "application/json" } });
  } finally {
    try { writer.releaseLock(); } catch (e) {}
    try { reader.releaseLock(); } catch (e) {}
    try { await socket.close(); } catch (e) {}
  }
}
async function sendGenericChannel(type, cfg, title, content) {
  const t = title || "通知";
  const c = content || "";
  const text = c ? t + "\n\n" + c : t;
  if (type === "wecom") {
    const key = extractParam(cfg.webhook_key, "key");
    if (!key) throw new Error("企业微信机器人未配置：webhook_key");
    return postJson("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=" + encodeURIComponent(key),
      { msgtype: "markdown", markdown: { content: "**" + t + "**" + (c ? "\n" + c : "") } });
  }
  if (type === "dingtalk") {
    const token = extractParam(cfg.access_token, "access_token");
    if (!token) throw new Error("钉钉机器人未配置：access_token");
    let url = "https://oapi.dingtalk.com/robot/send?access_token=" + encodeURIComponent(token);
    if (cfg.secret) {
      const ts = Date.now();
      const sign = await hmacSha256Base64(cfg.secret, ts + "\n" + cfg.secret);
      url += "&timestamp=" + ts + "&sign=" + encodeURIComponent(sign);
    }
    return postJson(url, { msgtype: "markdown", markdown: { title: t, text: "### " + t + (c ? "\n\n" + c : "") } });
  }
  if (type === "feishu") {
    const raw = String(cfg.webhook || "").trim();
    if (!raw) throw new Error("飞书机器人未配置：webhook");
    const url = /^https?:\/\//i.test(raw) ? raw : "https://open.feishu.cn/open-apis/bot/v2/hook/" + raw;
    const body = { msg_type: "text", content: { text } };
    if (cfg.secret) {
      const ts = Math.floor(Date.now() / 1000);
      body.timestamp = String(ts);
      body.sign = await hmacSha256Base64(ts + "\n" + cfg.secret, "");
    }
    return postJson(url, body);
  }
  if (type === "telegram") {
    if (!cfg.bot_token || !cfg.chat_id) throw new Error("Telegram Bot 未配置：bot_token / chat_id");
    return postJson("https://api.telegram.org/bot" + cfg.bot_token + "/sendMessage",
      { chat_id: cfg.chat_id, text: text.slice(0, 4096) });
  }
  if (type === "bark") {
    if (!cfg.device_key) throw new Error("Bark 未配置：device_key");
    let server = String(cfg.server || "").trim() || "https://api.day.app";
    if (!/^https?:\/\//i.test(server)) server = "https://" + server;
    server = server.replace(/\/+$/, "");
    return postJson(server + "/push", { device_key: cfg.device_key, title: t, body: c || t });
  }
  if (type === "serverchan") {
    if (!cfg.sendkey) throw new Error("Server酱未配置：sendkey");
    return fetch("https://sctapi.ftqq.com/" + encodeURIComponent(cfg.sendkey) + ".send", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ title: t, desp: c || t }).toString(),
    });
  }
  if (type === "clawbot") {
    // 正常投递走 deliverToOneChannel 的 sendClawbotChannel（带刷新/重试/落 KV）；
    // 这里是无 env 上下文的兜底，同样带 ret=-2 去 token 重试。
    return sendClawbotChannel(null, { id: "", config: {} }, cfg, t, c);
  }
  if (type === "smtp") {
    return sendSmtpMail(cfg, t, c, text);
  }
  if (type === "webhook") {
    const url = String(cfg.url || "").trim();
    if (!/^https?:\/\//i.test(url)) throw new Error("通用 Webhook 未配置或地址不对：url");
    const headers = cfg.bearer_token ? { Authorization: "Bearer " + cfg.bearer_token } : {};
    return postJson(url, {
      title: t, content: c, text,
      time: new Date(Date.now() + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19),
      source: "webhook",
    }, headers);
  }
  throw new Error("未知渠道类型：" + type);
}
const GENERIC_CHANNEL_TYPES = ["wecom", "dingtalk", "feishu", "telegram", "bark", "serverchan", "smtp", "webhook", "clawbot"];
function wxEnvFor(env, cfg) {
  return Object.assign({}, env, {
    WX_TPL_APPID: cfg.appid, WX_TPL_SECRET: cfg.secret, WX_TPL_OPENID: cfg.openid,
    WX_TPL_ID_1: cfg.tpl_1, WX_TPL_ID_2: cfg.tpl_2,
    WX_TPL_ID: (cfg.templates && cfg.templates.find(t => t.template_id) || {}).template_id || cfg.tpl_1 || "",
  });
}
// ===== 入口多渠道投递 =====
// 一个入口可勾选多个渠道，投递时同时发到所有选中渠道（并行）；
// 任一成功算成功（200），全部失败 502，多渠道响应汇总各渠道结果。
// 单渠道入口响应与旧版一致（原样透传/微信 via 格式/NAS包装），旧调用方不受影响。
// 微信测试号按渠道选：?template= > 报文 template > 该渠道勾选时选的模板 > 列表第一条。
async function deliverToOneChannel(env, url, raw, payload, sel, chanList, ctx) {
  const ch = chanList.find(c => c.id === sel.channel);
  if (!ch) {
    return { channel: sel.channel, name: sel.channel, type: null, ok: false, status: 502,
      error: "渠道不存在：" + sel.channel + "（可能已被删除，去面板「渠道对接」重新添加或改入口渠道）" };
  }
  const base = { channel: ch.id, name: ch.name, type: ch.type };
  try {
    const { cfg } = await resolveChannel(env, ch);
    if (ch.type === "qq") {
      const res = await sendQq(env, payload.title, payload.content, {
        appId: cfg.app_id, appSecret: cfg.app_secret,
        targetType: url.searchParams.get("type") || cfg.target_type || "user",
        targetId: url.searchParams.get("id") || cfg.target_id,
      });
      return { ...base, ok: res.ok, status: res.status, body: await res.text() };
    }
    if (ch.type === "pushplus") {
      const res = await sendPushPlusCfg(cfg, payload.title, payload.content);
      return { ...base, ok: res.ok, status: res.status, body: await res.text() };
    }
    if (ch.type === "wx") {
      const wxEnv = wxEnvFor(env, cfg);
      let extra = {};
      try { const d = JSON.parse(raw); if (d && typeof d === "object") extra = d; } catch {}
      const wxPayload = { ...payload, data: extra.data, to: extra.to,
        url: extra.url || (url.origin + "/m/" + ctx.mid) };
      const selector = url.searchParams.get("template") || extra.template || sel.template || "";
      const picked = pickWxTemplate(cfg.templates, selector);
      if (selector && !picked && (ctx.templateExplicit || url.searchParams.get("template") || extra.template || sel.template)) {
        return { ...base, ok: false, status: 502,
          error: "微信测试号不存在：" + selector + "（可能已被删除，去面板「入口管理」重新选择模板）" };
      }
      wxPayload.templateId = extra.templateId || (picked ? picked.template_id : null);
      let customErr = null;
      // 投递策略与旧微信入口一致：?via=auto|custom|template，默认 auto（客服消息优先，失败退模板卡片）
      const via = url.searchParams.get("via") || "auto";
      if (via !== "template") {
        const c = await sendWxCustom(wxEnv, wxPayload).catch((e) => ({ errcode: -1, errmsg: String((e && e.message) || e) }));
        if (c && c.errcode === 0) return { ...base, ok: true, status: 200, json: { via: "custom", ...c } };
        if (via === "custom") return { ...base, ok: false, status: 502,
          json: { via: "custom", ...c, hint: wxErrHint(c && c.errcode) } };
        customErr = c;
      }
      if (!wxPayload.templateId) {
        return { ...base, ok: false, status: 502, json: { via: "template", errcode: -2,
          errmsg: "微信测试号模板ID为空：去「渠道对接」微信测试号模板列表填模板ID（测试号页面模板列表里那串）",
          custom_fallback: customErr ? { errcode: customErr.errcode, errmsg: customErr.errmsg, hint: wxErrHint(customErr.errcode) } : undefined } };
      }
      let r;
      try { r = await sendWxTemplate(wxEnv, wxPayload); }
      catch (e) { r = { errcode: -1, errmsg: String((e && e.message) || e) }; }
      const ok = !!(r && r.errcode === 0);
      const out = { via: "template", template: picked ? picked.name : null, ...r };
      if (!ok && wxErrHint(r && r.errcode)) out.hint = wxErrHint(r.errcode);
      if (customErr) out.custom_fallback = { errcode: customErr.errcode, errmsg: customErr.errmsg, hint: wxErrHint(customErr.errcode) };
      return { ...base, ok, status: ok ? 200 : 502, json: out };
    }
    if (ch.type === "clawbot") {
      const res = await sendClawbotChannel(env, ch, cfg, payload.title, payload.content);
      return { ...base, ok: res.ok, status: res.status, body: await res.text() };
    }
    if (GENERIC_CHANNEL_TYPES.includes(ch.type)) {
      const res = await sendGenericChannel(ch.type, cfg, payload.title, payload.content);
      return { ...base, ok: res.ok, status: res.status, body: await res.text() };
    }
    return { ...base, ok: false, status: 400, error: "未知渠道类型" };
  } catch (err) {
    return { ...base, ok: false, status: 500, error: String((err && err.message) || err) };
  }
}
async function deliverRoute(request, env, url, route, opts) {
  opts = opts || {};
  try {
    const selections = routeChannelsOf(route);
    if (!selections.length) {
      return new Response(JSON.stringify({ error: "入口未配置投递渠道，去面板「入口管理」勾选渠道" }),
        { status: 502, headers: { "Content-Type": "application/json" } });
    }
    const chanList = await loadChannelList(env);
    // 微信旧入口 GET 自检：入口里有微信渠道就查它（多渠道也一样）
    if (opts.wxSelfCheck && request.method === "GET") {
      const sel = selections.find(s => { const c = chanList.find(x => x.id === s.channel); return c && c.type === "wx"; }) || selections[0];
      const ch = chanList.find(c => c.id === sel.channel);
      const { cfg } = ch ? await resolveChannel(env, ch) : { cfg: {} };
      const picked = ch && ch.type === "wx" ? pickWxTemplate(cfg.templates, url.searchParams.get("template") || sel.template) : null;
      const tplId = picked ? picked.template_id : null;
      return new Response(JSON.stringify({
        configured: !!(cfg.appid && cfg.secret && tplId && cfg.openid),
        appid: cfg.appid || null, template_id: tplId || null, template_name: picked ? picked.name : null,
        openid_tail: cfg.openid ? String(cfg.openid).slice(-6) : null, route: url.pathname,
        channels: selections.map(s => s.channel),
      }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
    }
    if (opts.postOnly && request.method !== "POST") return new Response("Not Found", { status: 404 });
    const raw = await request.text();
    let payload;
    if (opts.fnos) {
      const fp = parseFnosPayload(raw);
      payload = { title: route.title && route.title !== BUILTIN_ROUTE_META.nas_notify.title ? route.title : fp.title, content: fp.body };
    } else {
      payload = parseFlexiblePayload(raw, route.title || "");
    }
    // 选了微信渠道才存档全文（msg:<id>），多微信渠道共用同一全文页
    const hasWx = selections.some(s => { const c = chanList.find(x => x.id === s.channel); return c && c.type === "wx"; });
    const mid = randomId(12);
    if (hasWx) {
      const nowMs = Date.now();
      await archiveMsg(env, mid, {
        t: nowMs, time: new Date(nowMs + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19),
        route: url.pathname, title: payload.title || "通知", content: payload.content || "",
      });
    }
    const ctx = { mid, templateExplicit: !!route.template_explicit };
    const results = await Promise.all(selections.map(sel => deliverToOneChannel(env, url, raw, payload, sel, chanList, ctx)));
    const okCount = results.filter(r => r.ok).length;
    if (results.length === 1) {
      // 单渠道：响应与旧版一致
      const r = results[0];
      if (opts.fnos) {
        return new Response(JSON.stringify({ ok: r.ok, to: r.type || r.channel, title: payload.title, result: r.body != null ? r.body : (r.error || "") }),
          { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (r.error && r.json == null && r.body == null) {
        return new Response(JSON.stringify({ error: r.error }), { status: r.status, headers: { "Content-Type": "application/json" } });
      }
      if (r.json != null) {
        return new Response(JSON.stringify(r.json), { status: r.status, headers: { "Content-Type": "application/json" } });
      }
      return new Response(r.body, { status: r.status, headers: { "Content-Type": "application/json" } });
    }
    // 多渠道：汇总各渠道结果，任一成功 200、全部失败 502
    return new Response(JSON.stringify({
      ok: okCount > 0, delivered: okCount, total: results.length,
      results: results.map(r => {
        const out = { channel: r.channel, name: r.name, type: r.type, ok: r.ok, status: r.status };
        if (r.error) out.error = r.error;
        if (r.json != null) out.result = r.json;
        else if (r.body != null) { try { out.result = JSON.parse(r.body); } catch { out.result = r.body; } }
        return out;
      }),
    }), { status: okCount > 0 ? 200 : 502, headers: { "Content-Type": "application/json" } });
  } catch (err) {
    return new Response(JSON.stringify({ error: String((err && err.message) || err) }), { status: 500, headers: { "Content-Type": "application/json" } });
  }
}
async function handleCustomRoute(request, env, url, route) {
  return deliverRoute(request, env, url, route, {});
}
// 被改过的内置入口走通用投递（渠道/标题/名字以覆盖为准，可多选渠道）
async function handleOverriddenBuiltin(request, env, url, origName, eff) {
  const isWxTpl = origName === "wx_tpl_1" || origName === "wx_tpl_2";
  return deliverRoute(request, env, url, eff, {
    wxSelfCheck: isWxTpl, postOnly: true, fnos: origName === "nas_notify",
  });
}

async function handleAdminApi(request, env, url, action) {
  const sec = await effectivePathSecret(env);
  const json = (o, st, extraHeaders) => new Response(JSON.stringify(o), {
    status: st || 200,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...(extraHeaders || {}) },
  });
  try {
    if (action === "status" && request.method === "GET") {
      const s = sec;
      const o = url.origin;
      let lastWxtpl = null, lastCb = null, lastCb2 = null, msgCount = 0;
      if (env.KV) {
        try { const v = await env.KV.get("last_wxtpl"); if (v) lastWxtpl = JSON.parse(v); } catch {}
        try { const v = await env.KV.get("last_cb"); if (v) lastCb = JSON.parse(v); } catch {}
        try { const v = await env.KV.get("last_cb2"); if (v) lastCb2 = JSON.parse(v); } catch {}
        try { let cur; do { const l = await env.KV.list({ prefix: "msg:", cursor: cur, limit: 1000 }); msgCount += (l.keys || []).length; cur = l.list_complete ? null : l.cursor; } while (cur); } catch {}
      }
      try {
        if (await ensureD1(env)) {
          const row = await env.DB.prepare("SELECT COUNT(*) AS c FROM messages").first();
          msgCount += Number((row && row.c) || 0);
        }
      } catch {}
      const ep = (method, path, note) => ({ method, url: o + path, note });
      // status 仍返回渠道列表（接口不变），概览页不再展示
      const chanList = await loadChannelList(env);
      const channels = [];
      for (const ch of chanList) {
        const { cfg } = await resolveChannel(env, ch);
        const required = CHANNEL_TYPES[ch.type].required || [];
        const missing = CHANNEL_TYPES[ch.type].fields.filter(f => required.includes(f.key) && !cfg[f.key]).map(f => f.label);
        channels.push({ id: ch.id, type: ch.type, type_label: CHANNEL_TYPES[ch.type].label, name: ch.name,
          configured: missing.length === 0, missing,
          detail: ch.type === "wx" ? ("模板 " + (cfg.templates || []).filter(t => t.template_id).length + "/" + (cfg.templates || []).length + " 个" + (cfg.openid ? " · OpenID …" + String(cfg.openid).slice(-6) : ""))
            : ch.type === "qq" ? (cfg.app_id ? "AppID " + cfg.app_id : "未配置")
            : ch.type === "pushplus" ? (cfg.token ? "渠道 " + (cfg.channel || "qq") : "未配置")
            : ch.type === "smtp" ? (cfg.to_email ? "发到 " + cfg.to_email : "未配置")
            : ch.type === "clawbot" ? (!cfg.bot_token ? "未绑定" : (cfg.context_token ? ("已绑定 · 已激活 · 额度约 " + Number(cfg.quota_used || 0) + "/10" + ((cfg.pending || []).length ? " · 待发 " + cfg.pending.length + " 条" : "")) : "已绑定 · 待激活 context_token"))
            : (missing.length === 0 ? "已配置" : "未配置") });
      }
      return json({
        ok: true,
        origin: o,
        now: new Date(Date.now() + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19),
        env: {
          path_secret_set: !!sec,
          path_secret_source: (await readPathSecretOverride(env)) ? "panel" : "default",
          kv: !!env.KV,
          d1: !!env.DB,
          wx_appid: env.WX_TPL_APPID || null,
          wx_secret: !!env.WX_TPL_SECRET,
          wx_openid_tail: env.WX_TPL_OPENID ? String(env.WX_TPL_OPENID).slice(-6) : null,
          tpl_1: env.WX_TPL_ID_1 || null,
          tpl_2: env.WX_TPL_ID_2 || null,
          qq1: !!(env.QQ_APP_ID && env.QQ_APP_SECRET && env.TARGET_ID),
          qq2: !!(env.QQ2_APP_ID && env.QQ2_APP_SECRET && env.QQ2_TARGET_ID),
        },
        channels,
        migration: env.__migration ? {
          done: !!env.__migration.done,
          at: env.__migration.at || null,
          migrated_fields: env.__migration.migrated_fields || [],
          env_present: env.__migration.env_present || [],
          can_delete_env: !!(env.__migration.done && (env.__migration.env_present || []).length),
        } : null,
        last_wxtpl: lastWxtpl,
        last_cb: lastCb,
        last_cb2: lastCb2,
        msg_count: msgCount,
        endpoints: [
          ep("POST", "/qq_notify_1/" + s, "QQ机器人1 · 示例模板1"),
          ep("POST", "/qq_notify_2/" + s, "QQ机器人2 · 通用"),
          ep("POST", "/notify_3/" + s, "QQ机器人2 · 路由器"),
          ep("POST", "/notify_4/" + s, "QQ机器人2 · Lucky"),
          ep("POST", "/notify_5/" + s, "QQ机器人2 · OpenWrt"),
          ep("POST", "/notify_6/" + s, "QQ机器人2 · 示例模板2"),
          ep("POST", "/nas_notify/" + s, "QQ机器人2 · NAS 通知"),
          ep("POST", "/wx_tpl_1/" + s, "微信 · 示例模板1模板卡片（?via=auto|custom|template）"),
          ep("POST", "/wx_tpl_2/" + s, "微信 · 示例模板2模板卡片（?via=auto|custom|template）"),
          ep("GET", "/wx_tpl_1/" + s, "微信 · 自检状态"),
          ep("GET", "/wx_tpl_2/" + s, "微信 · 自检状态"),
          ep("GET", "/m/<id>", "微信卡片全文页（POST 推送后自动生成）"),
          ep("POST", "/qq/callback/qq1", "QQ机器人1 专属回调（op=13 验签）"),
          ep("POST", "/qq/callback/qq2", "QQ机器人2 专属回调（op=13 验签）"),
          ep("POST", "/qq/callback", "QQ机器人1 旧回调（兼容保留）"),
          ep("POST", "/qq2/callback", "QQ机器人2 旧回调（兼容保留）"),
          ep("GET", "/admin", "本控制台"),
        ],
      });
    }
    if (action === "kv" && request.method === "GET") {
      const prefix = url.searchParams.get("prefix") || "";
      const cursorParam = url.searchParams.get("cursor") || undefined;
      // 消息记录在 D1：按时间倒序分页，cursor 是偏移量（对前端不透明）；第一页合并旧 KV 记录
      if (prefix === "msg:" && env.DB) {
        try {
          await ensureD1(env);
          const offset = Math.max(0, parseInt(cursorParam || "0", 10) || 0);
          const r = await env.DB.prepare(
            "SELECT id, t, route, title FROM messages ORDER BY t DESC LIMIT 101 OFFSET ?").bind(offset).all();
          const rows = (r && r.results) || [];
          const page = rows.slice(0, 100);
          const keys = page.map(row => ({ name: "msg:" + row.id,
            metadata: { t: row.t, route: row.route || "", title: row.title || "" } }));
          if (offset === 0 && env.KV) {
            try {
              const seen = new Set(keys.map(k => k.name));
              const l = await env.KV.list({ prefix: "msg:", limit: 100 });
              for (const k of (l.keys || [])) if (!seen.has(k.name)) keys.push(k);
            } catch {}
          }
          const complete = rows.length <= 100;
          return json({ ok: true, keys, list_complete: complete,
            cursor: complete ? null : String(offset + 100) });
        } catch (e) {
          return json({ ok: false, error: "D1 读取失败：" + String((e && e.message) || e) }, 500);
        }
      }
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      const l = await env.KV.list({ prefix, cursor: cursorParam, limit: 100 });
      return json({ ok: true, keys: l.keys || [], list_complete: l.list_complete !== false, cursor: l.cursor || null });
    }
    if (action === "kv/item") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      const key = url.searchParams.get("key") || "";
      if (!key) return json({ ok: false, error: "缺少 key" }, 400);
      if (request.method === "GET") {
        if (key === ADMIN_PWD_KEY) return json({ ok: true, key, value: "(密码哈希，已隐藏)" });
        if (key === CHANNEL_CONFIG_KEY || key === CHANNELS_CONFIG_KEY) return json({ ok: true, key, value: "(渠道配置含密钥，已隐藏，去「渠道对接」里改)" });
        if (key === PATH_SECRET_KEY) return json({ ok: true, key, value: "(入口密钥，已隐藏，去「入口管理」里改)" });
        if (key === ENV_MIGRATION_KEY) return json({ ok: true, key, value: "(变量迁移记录，已隐藏)" });
        if (key.startsWith("msg:")) {
          const rec = await readMsgRecord(env, key.slice(4));
          return json({ ok: true, key, value: rec ? JSON.stringify(rec) : null });
        }
        const v = await env.KV.get(key);
        return json({ ok: true, key, value: v });
      }
      if (request.method === "DELETE") {
        if (key === PATH_SECRET_KEY) return json({ ok: false, error: "入口密钥不能在这里删，去「入口管理」里改/恢复默认" }, 403);
        if (key === ENV_MIGRATION_KEY || key === CHANNEL_CONFIG_KEY || key === CHANNELS_CONFIG_KEY || key === ROUTE_OVERRIDES_KEY || key === ROUTES_CONFIG_KEY || key === DISABLED_ROUTES_KEY || key === DELETED_ROUTES_KEY || key === OP_LOG_KEY) return json({ ok: false, error: "配置记录不能在这里删，去「入口管理/渠道对接」里改" }, 403);
        if (key === ADMIN_PWD_KEY) return json({ ok: false, error: "密码记录不能在这里删，要改密码用顶栏「改密码」" }, 403);
        if (key.startsWith("msg:")) await deleteMsgRecord(env, key.slice(4));
        else await env.KV.delete(key);
        await appendOpLog(env, key.startsWith("msg:") ? "消息记录删除" : "记录删除", key);
        return json({ ok: true, deleted: key });
      }
    }

    if (action === "routes" && request.method === "GET") {
      const custom = await readKvJson(env, ROUTES_CONFIG_KEY, []);
      const deletedSet = await readDeletedRoutes(env);
      const sec2 = sec;
      const mkUrl = (n) => url.origin + "/" + n + "/" + sec2;
      const chanList = await loadChannelList(env);
      const chanName = (id, fallback) => {
        const c = chanList.find(x => x.id === id);
        return c ? c.name : ((fallback || CUSTOM_CHANNELS[id] || id) + "（渠道已删除）");
      };
      const chanType = (id) => { const c = chanList.find(x => x.id === id); return c ? c.type : null; };
      const overrides = await readRouteOverrides(env);
      // 渠道元信息（入口选微信渠道时选模板用）：微信渠道带模板列表（id+名字，不带模板ID）
      const channel_meta = {};
      for (const c of chanList) {
        channel_meta[c.id] = { name: c.name, type: c.type, templates: [] };
        if (c.type === "wx") {
          const { cfg } = await resolveChannel(env, c);
          channel_meta[c.id].templates = (cfg.templates || []).map(t => ({ id: t.id, name: t.name, has_id: !!t.template_id }));
        }
      }
      const tplLabel = (chanId, tplId) => {
        if (!tplId) return "";
        const t = ((channel_meta[chanId] || {}).templates || []).find(x => x.id === tplId);
        return t ? t.name : tplId + "（模板已删除）";
      };
      const routeView = (id, name, title, selections, fallbackLabel) => {
        const chans = selections.map(sel => ({ channel: sel.channel, channel_type: chanType(sel.channel),
          channel_label: chanName(sel.channel, selections.length === 1 ? fallbackLabel : null),
          template: sel.template || "", template_label: tplLabel(sel.channel, sel.template) }));
        const wx = chans.find(c => c.channel_type === "wx");
        return { id, name, title, channels: chans,
          channel: chans.length ? chans[0].channel : "", channel_type: chans.length ? chans[0].channel_type : null,
          channel_types: chans.map(c => c.channel_type),
          channel_label: chans.map(c => c.channel_label).join("、"),
          channel_labels: chans.map(c => c.channel_label),
          template: wx ? wx.template : "", template_label: wx ? wx.template_label : "", url: mkUrl(name) };
      };
      const routes = [];
      for (const n of DISABLEABLE_BUILTIN) {
        if (deletedSet.has(n)) continue;
        const eff = effectiveBuiltinRoute(n, overrides);
        routes.push(routeView(n, eff.name, eff.title, eff.channels, BUILTIN_ROUTE_META[n].channel_label));
      }
      for (const r of (Array.isArray(custom) ? custom : [])) {
        routes.push(routeView(r.id, r.name, r.title || "", routeChannelsOf(r), null));
      }
      const channels = {};
      for (const c of chanList) channels[c.id] = c.name;
      return json({ ok: true, routes, channels, channel_meta });
    }
    // 入口渠道多选解析：body.channels=[{channel,template}|id]，兼容旧 body.channel+template
    const parseRouteSelections = async (body, chanList) => {
      const selections = normalizeRouteChannels(body.channels, body.channel, body.template);
      if (!selections.length) return { error: "至少勾选一个投递渠道" };
      const names = [];
      for (const sel of selections) {
        const ch = chanList.find(c => c.id === sel.channel);
        if (!ch) return { error: "渠道不存在：" + sel.channel };
        if (sel.template && ch.type !== "wx") return { error: "只有微信测试号渠道能选模板" };
        if (ch.type !== "wx") sel.template = "";
        let templateName = "";
        if (sel.template) {
          const { cfg } = await resolveChannel(env, ch);
          const t = (cfg.templates || []).find(x => x.id === sel.template);
          if (!t) return { error: "微信测试号不存在，去「渠道对接」里添加" };
          templateName = t.name;
        }
        names.push((ch.name || sel.channel) + (templateName ? "（模板「" + templateName + "」）" : ""));
      }
      const wxSel = selections.find(sel => { const c = chanList.find(x => x.id === sel.channel); return c && c.type === "wx"; });
      return { selections, names, channel: selections[0].channel, template: wxSel ? wxSel.template : "" };
    };
    if (action === "routes" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const name = String(body.name || "").trim().toLowerCase();
      const title = String(body.title || "").trim().slice(0, 40);
      if (!/^[a-z0-9][a-z0-9_-]{1,30}$/.test(name)) return json({ ok: false, error: "入口名只能小写字母/数字/-/_，2-31位" }, 400);
      if (["admin","admin_api","m","qq","qq2"].includes(name)) return json({ ok: false, error: "这个名字是系统保留的" }, 400);
      const chanList2 = await loadChannelList(env);
      const parsed2 = await parseRouteSelections(body, chanList2);
      if (parsed2.error) return json({ ok: false, error: parsed2.error }, 400);
      const custom = await readKvJson(env, ROUTES_CONFIG_KEY, []);
      const list = Array.isArray(custom) ? custom : [];
      if (list.some(r => r.name === name)) return json({ ok: false, error: "入口已存在" }, 400);
      // 还在的原内置入口名字占用；已完全删除的可同名重新添加，按自定义入口走
      // （删除名单保留作拦截原内置入口，自定义入口分发优先，见 fetch 里）
      const overrides2 = await readRouteOverrides(env);
      const deletedSet2 = await readDeletedRoutes(env);
      if (DISABLEABLE_BUILTIN.some(n => !deletedSet2.has(n) &&
          (n === name || effectiveBuiltinRoute(n, overrides2).name === name)))
        return json({ ok: false, error: "这个名字已被占用" }, 400);
      const route = { id: randomId(10), name, title: title ? (title.startsWith("【") ? title : "【" + title + "】") : "",
        channels: parsed2.selections, channel: parsed2.channel, template: parsed2.template, created: Date.now() };
      list.push(route);
      await env.KV.put(ROUTES_CONFIG_KEY, JSON.stringify(list));
      await appendOpLog(env, "入口添加", "入口「" + name + "」" + (route.title ? " 标题 " + route.title : "") + " 渠道 " + parsed2.names.join("、"));
      return json({ ok: true, route: { ...route, url: url.origin + "/" + name + "/" + sec } });
    }
    if (action === "routes/delete" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const custom = await readKvJson(env, ROUTES_CONFIG_KEY, []);
      const list = Array.isArray(custom) ? custom : [];
      const target = list.find(r => r.id === body.id || r.name === body.name);
      if (target) {
        await env.KV.put(ROUTES_CONFIG_KEY, JSON.stringify(list.filter(r => r !== target)));
        await appendOpLog(env, "入口删除", "入口「" + target.name + "」" + (target.title ? " 标题 " + target.title : "") + " 渠道 " + routeChannelsOf(target).map(c => c.channel).join("、") + "（完全删除）");
        return json({ ok: true, deleted: target.name });
      }
      const name = DISABLEABLE_BUILTIN.includes(String(body.id || "")) ? String(body.id) : String(body.name || body.id || "");
      if (DISABLEABLE_BUILTIN.includes(name)) {
        // 完全删除：进删除名单拦截原内置入口（兼容已有数据），并清掉它的改名/标题/渠道覆盖
        const set = await readDeletedRoutes(env);
        set.add(name);
        await writeDeletedRoutes(env, set);
        const overrides3 = await readRouteOverrides(env);
        if (overrides3[name]) { delete overrides3[name]; await env.KV.put(ROUTE_OVERRIDES_KEY, JSON.stringify(overrides3)); }
        await appendOpLog(env, "入口删除", "入口「" + (body.name || name) + "」（完全删除）");
        return json({ ok: true, deleted: name });
      }
      return json({ ok: false, error: "入口不存在" }, 404);
    }
    if (action === "routes/update" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const name = String(body.name || "").trim().toLowerCase();
      let title = String(body.title == null ? "" : body.title).trim().slice(0, 40);
      if (title && !title.startsWith("【")) title = "【" + title + "】";
      if (!/^[a-z0-9][a-z0-9_-]{1,30}$/.test(name)) return json({ ok: false, error: "入口名只能小写字母/数字/-/_，2-31位" }, 400);
      if (["admin","admin_api","m","qq","qq2"].includes(name)) return json({ ok: false, error: "这个名字是系统保留的" }, 400);
      const chanList3 = await loadChannelList(env);
      const custom = await readKvJson(env, ROUTES_CONFIG_KEY, []);
      const list = Array.isArray(custom) ? custom : [];
      const overrides = await readRouteOverrides(env);
      const target = list.find(r => r.id === body.id);
      const isBuiltin = !target && DISABLEABLE_BUILTIN.includes(String(body.id || ""));
      if (!target && !isBuiltin) return json({ ok: false, error: "入口不存在" }, 404);
      const oldRoute = target ? { name: target.name, title: target.title || "", channels: routeChannelsOf(target) } : effectiveBuiltinRoute(body.id, overrides);
      // 渠道多选：传了 channels 以它为准；老调用传 channel+template 按单渠道；都没传保留原选择
      const selBody = ("channels" in body || "channel" in body) ? body
        : { channels: oldRoute.channels };
      const parsed3 = await parseRouteSelections(selBody, chanList3);
      if (parsed3.error) return json({ ok: false, error: parsed3.error }, 400);
      const selections = parsed3.selections, channel = parsed3.channel, template = parsed3.template;
      // 名字不能和别的入口生效名冲突
      const taken = new Set();
      for (const r of list) if (!target || r !== target) taken.add(r.name);
      const deletedSet3 = await readDeletedRoutes(env);
      for (const n of DISABLEABLE_BUILTIN) if ((!isBuiltin || n !== body.id) && !deletedSet3.has(n)) taken.add(effectiveBuiltinRoute(n, overrides).name);
      if (taken.has(name)) return json({ ok: false, error: "这个名字已被占用" }, 400);
      const chanNameOf = (id) => (chanList3.find(c => c.id === id) || {}).name || id;
      const routeLogDetail = "入口「" + oldRoute.name + "」→「" + name + "」 标题 " + (oldRoute.title || "（无）") + "→" + (title || "（无）") + " 渠道 " + oldRoute.channels.map(c => chanNameOf(c.channel)).join("、") + "→" + parsed3.names.join("、");
      if (target) {
        target.name = name; target.title = title; target.channels = selections; target.channel = channel; target.template = template;
        await env.KV.put(ROUTES_CONFIG_KEY, JSON.stringify(list));
        await appendOpLog(env, "入口修改", routeLogDetail);
        return json({ ok: true, route: { id: target.id, name, title, channels: selections, channel, template, url: url.origin + "/" + name + "/" + sec } });
      }
      overrides[body.id] = { name, title, channels: selections, channel, template };
      await env.KV.put(ROUTE_OVERRIDES_KEY, JSON.stringify(overrides));
      await appendOpLog(env, "入口修改", routeLogDetail);
      return json({ ok: true, route: { id: body.id, name, title, channels: selections, channel, template, url: url.origin + "/" + name + "/" + sec } });
    }
    if (action === "channels" && request.method === "GET") {
      const list = await loadChannelList(env);
      const mask = (v) => v ? "••••" + String(v).slice(-4) : "";
      const channels = [];
      for (const ch of list) {
        const { cfg, sources } = await resolveChannel(env, ch);
        channels.push({ id: ch.id, type: ch.type, type_label: CHANNEL_TYPES[ch.type].label, name: ch.name, builtin: !!ch.builtin,
          callback_url: ch.type === "qq" ? url.origin + qqCallbackPath(ch.id) : null,
          legacy_callback_url: ch.type === "qq" && qqLegacyCallbackPath(ch.id) ? url.origin + qqLegacyCallbackPath(ch.id) : null,
          templates: ch.type === "wx" ? (cfg.templates || []) : undefined,
          fields: CHANNEL_TYPES[ch.type].fields.map(f => ({
            key: f.key, label: f.label, secret: !!f.secret, source: sources[f.key], placeholder: f.placeholder || "",
            options: f.options || undefined, default: f.default || undefined,
            value: f.secret ? mask(cfg[f.key]) : cfg[f.key], masked: f.secret ? mask(cfg[f.key]) : "",
          })) });
      }
      return json({ ok: true, channels,
        types: Object.fromEntries(Object.entries(CHANNEL_TYPES).map(([k, v]) => [k, { label: v.label, fields: v.fields }])) });
    }
    if (action === "channels" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const list = await loadChannelList(env);
      const ch = list.find(c => c.id === body.id);
      if (!ch) return json({ ok: false, error: "渠道不存在" }, 404);
      const values = (body.values && typeof body.values === "object") ? body.values : body;
      if (ch.type === "qq" && values.target_type && !["user", "group"].includes(String(values.target_type).trim()))
        return json({ ok: false, error: "目标类型只能选用户（私聊）或群聊" }, 400);
      if (ch.type === "wx" && "templates" in body && !Array.isArray(body.templates))
        return json({ ok: false, error: "模板列表格式不对" }, 400);
      const oldChanName = ch.name;
      if (typeof body.name === "string" && body.name.trim()) ch.name = body.name.trim().slice(0, 30);
      const legacyCfg = await readKvJson(env, CHANNEL_CONFIG_KEY, {}) || {};
      let changed = 0, legacyChanged = false;
      const changedFields = [];
      for (const f of CHANNEL_TYPES[ch.type].fields) {
        if (!(f.key in values)) continue;
        const v = String(values[f.key] == null ? "" : values[f.key]).trim();
        if (!v) continue; // 留空不改
        if (v === "__clear__") {
          delete ch.config[f.key];
          if (ch.builtin) { delete legacyCfg[ch.legacy[f.key]]; legacyChanged = true; }
          changed++; changedFields.push(f.label + "（清除覆盖）"); continue;
        }
        ch.config[f.key] = v;
        if (ch.builtin) { legacyCfg[ch.legacy[f.key]] = v; legacyChanged = true; } // 同步旧覆盖，内置入口立即生效
        changed++; changedFields.push(f.label);
      }
      // 微信测试号列表增删改（名字+模板ID）；旧调用传 tpl_1/tpl_2 的合并进列表
      if (ch.type === "wx" && (Array.isArray(body.templates) || "tpl_1" in values || "tpl_2" in values)) {
        const { cfg: curCfg } = await resolveChannel(env, ch);
        let next = Array.isArray(body.templates) ? sanitizeWxTemplates(body.templates)
          : (curCfg.templates || []).map(t => ({ id: t.id, name: t.name, template_id: t.template_id }));
        for (const [key, id, name] of [["tpl_1", "tpl_1", "示例模板1"], ["tpl_2", "tpl_2", "示例模板2"]]) {
          if (!(key in values)) continue;
          const v = String(values[key] || "").trim();
          const at = next.findIndex(t => t.id === id);
          if (!v || v === "__clear__") { if (at >= 0) next.splice(at, 1); }
          else if (at >= 0) next[at].template_id = v;
          else next.push({ id, name, template_id: v });
        }
        next = withGeneralWxTemplate(next, true); // 通用模板始终第一条；已删掉的不复活
        const before = JSON.stringify((curCfg.templates || []).map(t => [t.id, t.name, t.template_id]));
        if (JSON.stringify(next.map(t => [t.id, t.name, t.template_id])) !== before) {
          changed++; changedFields.push("微信测试号模板列表（" + next.length + " 个：" + (next.map(t => t.name).join("、") || "无") + "）");
        }
        ch.config.templates = next;
        ch.config.wx_general_template_seeded = true; // 已见过通用模板，删掉不复活
        delete ch.config.tpl_1; delete ch.config.tpl_2;
        if (ch.builtin) {
          // 同步旧覆盖：回滚旧版/旧入口仍能读到 tpl_1/tpl_2 两条；删了就清掉（新版以列表为准，不回退绑定）
          for (const [id, legKey] of [["tpl_1", "wx_tpl_1"], ["tpl_2", "wx_tpl_2"]]) {
            const t = next.find(x => x.id === id);
            if (t && t.template_id) legacyCfg[legKey] = t.template_id; else delete legacyCfg[legKey];
          }
          legacyChanged = true;
        }
      }
      await saveChannelList(env, list);
      if (legacyChanged) await env.KV.put(CHANNEL_CONFIG_KEY, JSON.stringify(legacyCfg));
      if (changed || ch.name !== oldChanName)
        await appendOpLog(env, "渠道修改", "渠道「" + oldChanName + "」" + (ch.name !== oldChanName ? " 改名为「" + ch.name + "」" : "") + (changedFields.length ? " 修改字段：" + changedFields.join("、") : ""));
      return json({ ok: true, changed });
    }
    if (action === "channels/add" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const type = String(body.type || "");
      if (!CHANNEL_TYPES[type]) return json({ ok: false, error: "渠道类型不对" }, 400);
      const name = String(body.name || "").trim().slice(0, 30);
      if (!name) return json({ ok: false, error: "给渠道起个名字" }, 400);
      const values = (body.values && typeof body.values === "object") ? body.values : {};
      if (type === "qq" && values.target_type && !["user", "group"].includes(String(values.target_type).trim()))
        return json({ ok: false, error: "目标类型只能选用户（私聊）或群聊" }, 400);
      if (type === "wx" && "templates" in body && !Array.isArray(body.templates))
        return json({ ok: false, error: "模板列表格式不对" }, 400);
      const config = {};
      for (const f of CHANNEL_TYPES[type].fields) {
        const v = String(values[f.key] == null ? "" : values[f.key]).trim();
        if (v) config[f.key] = v;
      }
      if (type === "wx") {
        // 新微信渠道不种示例/CK 两条；通用模板初始条目自动补到第一条（模板ID留空待填）
        config.templates = withGeneralWxTemplate(sanitizeWxTemplates(Array.isArray(body.templates) ? body.templates : []), false)
          .map(t => ({ id: t.id, name: t.name, template_id: t.template_id }));
        config.wx_general_template_seeded = true;
        for (const [key, id, tname] of [["tpl_1", "tpl_1", "示例模板1"], ["tpl_2", "tpl_2", "示例模板2"]]) {
          const v = String(values[key] || "").trim();
          if (v && !config.templates.some(t => t.id === id)) config.templates.push({ id, name: tname, template_id: v });
        }
      }
      const list = await loadChannelList(env);
      const ch = { id: type + "_" + randomId(8), type, name, config, created: Date.now() };
      list.push(ch);
      await saveChannelList(env, list);
      await appendOpLog(env, "渠道添加", "渠道「" + name + "」（" + CHANNEL_TYPES[type].label + "）");
      return json({ ok: true, channel: { id: ch.id, type, name,
        templates: type === "wx" ? config.templates : undefined,
        callback_url: type === "qq" ? url.origin + qqCallbackPath(ch.id) : null } });
    }
    if (action === "channels/delete" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const list = await loadChannelList(env);
      const target = list.find(c => c.id === body.id);
      if (!target) return json({ ok: false, error: "渠道不存在" }, 404);
      await saveChannelList(env, list.filter(c => c !== target));
      await appendOpLog(env, "渠道删除", "渠道「" + target.name + "」（" + (CHANNEL_TYPES[target.type] ? CHANNEL_TYPES[target.type].label : target.type) + "）");
      return json({ ok: true, deleted: target.id, name: target.name });
    }
    if (action === "clawbot/qrcode" && request.method === "GET") {
      const d = await ilinkJson(ILINK_BASE + "/ilink/bot/get_bot_qrcode?bot_type=3",
        { method: "GET", headers: ilinkHeaders("") });
      if (!d.qrcode) return json({ ok: false, error: "获取二维码失败：" + JSON.stringify(d).slice(0, 160) }, 502);
      return json({ ok: true, qrcode: d.qrcode, qrcode_img_content: d.qrcode_img_content || "" });
    }
    if (action === "clawbot/qrcode-status" && request.method === "GET") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      const qrcode = url.searchParams.get("qrcode") || "";
      if (!qrcode) return json({ ok: false, error: "缺少 qrcode" }, 400);
      const d = await ilinkJson(ILINK_BASE + "/ilink/bot/get_qrcode_status?qrcode=" + encodeURIComponent(qrcode),
        { method: "GET", headers: ilinkHeaders("") });
      const status = String(d.status || "wait");
      if (status !== "confirmed") return json({ ok: true, status });
      if (!d.bot_token) return json({ ok: false, status, error: "扫码已确认但没拿到 bot_token" }, 502);
      // 确认后直接落 KV：channel_id 传了是重新绑定该渠道，没传是新建渠道；token 不回显给前端
      const list = await loadChannelList(env);
      const bindId = url.searchParams.get("channel_id") || "";
      let ch = bindId ? list.find(c => c.id === bindId && c.type === "clawbot") : null;
      if (bindId && !ch) return json({ ok: false, status, error: "要重新绑定的渠道不存在" }, 404);
      if (!ch) ch = list.find(c => c.type === "clawbot" && c.config && c.config.bot_token === d.bot_token) || null;
      const isNew = !ch;
      if (isNew) {
        const name = String(url.searchParams.get("name") || "").trim().slice(0, 30) || "微信ClawBot";
        ch = { id: "clawbot_" + randomId(8), type: "clawbot", name, config: {}, created: Date.now() };
        list.push(ch);
      }
      const sameUser = ch.config.to_user_id && d.ilink_user_id && ch.config.to_user_id === d.ilink_user_id;
      ch.config.bot_token = String(d.bot_token);
      if (d.baseurl) ch.config.base_url = String(d.baseurl);
      if (d.ilink_user_id) ch.config.to_user_id = String(d.ilink_user_id);
      if (d.ilink_bot_id) ch.config.bot_id = String(d.ilink_bot_id);
      if (!sameUser && !isNew) { delete ch.config.context_token; delete ch.config.get_updates_buf; }
      await saveChannelList(env, list);
      await appendOpLog(env, isNew ? "渠道添加" : "渠道修改",
        "渠道「" + ch.name + "」（微信ClawBot）扫码绑定" + (isNew ? "" : "（重新绑定）"));
      return json({ ok: true, status, channel: { id: ch.id, type: "clawbot", name: ch.name },
        activated: !!ch.config.context_token });
    }
    if (action === "clawbot/activate" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const list = await loadChannelList(env);
      const ch = list.find(c => c.id === body.id && c.type === "clawbot");
      if (!ch) return json({ ok: false, error: "渠道不存在" }, 404);
      const { cfg } = await resolveChannel(env, ch);
      if (!cfg.bot_token) return json({ ok: false, error: "还没扫码绑定，先扫码绑定" }, 400);
      // 长轮询收消息拿 context_token（服务器最多 hold 约 35 秒）；先给 ClawBot 发过消息才有
      const d = await ilinkJson(ilinkBase(cfg) + "/ilink/bot/getupdates", {
        method: "POST", headers: ilinkHeaders(cfg.bot_token),
        body: JSON.stringify({ get_updates_buf: ch.config.get_updates_buf || "",
          base_info: { channel_version: "1.0.2" } }),
      });
      if (typeof d.get_updates_buf === "string" && d.get_updates_buf)
        ch.config.get_updates_buf = d.get_updates_buf;
      const msgs = Array.isArray(d.msgs) ? d.msgs : [];
      const inbound = msgs.filter(m => m && m.message_type === 1 && m.context_token && m.from_user_id);
      if (!inbound.length) {
        await saveChannelList(env, list);
        return json({ ok: false, error: "还没收到你发给 ClawBot 的消息：先在微信里打开「微信ClawBot」联系人发一条消息，再点获取" }, 400);
      }
      const last = inbound[inbound.length - 1];
      ch.config.to_user_id = String(last.from_user_id);
      ch.config.context_token = String(last.context_token);
      await saveChannelList(env, list);
      await appendOpLog(env, "渠道修改", "渠道「" + ch.name + "」（微信ClawBot）已获取 context_token 激活");
      return json({ ok: true, activated: true });
    }
    if (action === "path-secret" && request.method === "GET") {
      const override = await readPathSecretOverride(env);
      return json({ ok: true, secret: sec, masked: "••••" + sec.slice(-4), source: override ? "panel" : "default" });
    }
    if (action === "path-secret" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const pwdRecord = await getAdminPwdRecord(env);
      if (!pwdRecord) return json({ ok: false, error: "尚未设置登录密码" }, 401);
      if (!body.password) return json({ ok: false, error: "修改入口密钥需要输入登录密码" }, 403);
      if (!(await checkAdminPassword(pwdRecord, body.password))) return json({ ok: false, error: "登录密码不对" }, 403);
      const next = String(body.secret || "").trim();
      if (!PATH_SECRET_RE.test(next)) return json({ ok: false, error: "入口密钥只能字母/数字/-/_，6-64位" }, 400);
      await env.KV.put(PATH_SECRET_KEY, next);
      await appendOpLog(env, "入口密钥修改", "已修改入口密钥，旧链接全部失效");
      return json({ ok: true, secret: next, masked: "••••" + next.slice(-4), source: "panel" });
    }
    if (action === "path-secret/reset" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const pwdRecord = await getAdminPwdRecord(env);
      if (!pwdRecord) return json({ ok: false, error: "尚未设置登录密码" }, 401);
      if (!body.password) return json({ ok: false, error: "恢复默认密钥需要输入登录密码" }, 403);
      if (!(await checkAdminPassword(pwdRecord, body.password))) return json({ ok: false, error: "登录密码不对" }, 403);
      const record = await readKvJson(env, ENV_MIGRATION_KEY, null);
      const fallback = (record && typeof record.path_secret_default === "string" && record.path_secret_default.trim()) || "";
      if (!fallback) return json({ ok: false, error: "没有可恢复的默认密钥（配置已全存 KV），请直接改密钥" }, 400);
      await env.KV.put(PATH_SECRET_KEY, fallback);
      await appendOpLog(env, "入口密钥恢复默认", "已恢复为迁移前的默认入口密钥");
      return json({ ok: true, secret: fallback, masked: "••••" + fallback.slice(-4), source: "panel" });
    }
    if (action === "password" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {};
      try { body = await request.json(); } catch {}
      const record = await getAdminPwdRecord(env);
      if (!record) return json({ ok: false, error: "尚未设置密码" }, 401);
      if (!(await checkAdminPassword(record, body.old_password || ""))) {
        return json({ ok: false, error: "旧密码不对" }, 403);
      }
      const newPwd = String(body.new_password || "");
      if (newPwd.length < 6) return json({ ok: false, error: "新密码至少 6 位" }, 400);
      const saved = await saveAdminPassword(env, newPwd);
      await appendOpLog(env, "改密码", "已修改面板登录密码");
      const value = await makeAdminSessionValue(saved);
      return json({ ok: true }, 200, { "Set-Cookie": adminCookieHeader(url, value, ADMIN_SESSION_MS / 1000) });
    }
    if (action === "logout" && request.method === "POST") {
      await appendOpLog(env, "退出登录", "已退出面板");
      return json({ ok: true }, 200, { "Set-Cookie": adminCookieHeader(url, "", 0) });
    }

    // ===== 备份导出/导入 =====
    // 备份 = KV 原始值打包（kv:{key:原始字符串|null} + 可选 messages:{msg:<id>:原始字符串}），
    // 导入原样写回，往返不丢字段。含渠道密钥/入口密钥明文，导出导入都要登录密码；
    // 不含 admin_pwd_hash（登录密码不随备份走），不含 token 缓存等临时数据。
    const BACKUP_KV_KEYS = [CHANNELS_CONFIG_KEY, CHANNEL_CONFIG_KEY, ROUTES_CONFIG_KEY,
      ROUTE_OVERRIDES_KEY, DELETED_ROUTES_KEY, DISABLED_ROUTES_KEY, PATH_SECRET_KEY,
      ENV_MIGRATION_KEY, OP_LOG_KEY];
    const backupPwdOk = async (body, what) => {
      const rec = await getAdminPwdRecord(env);
      if (!rec) return "尚未设置登录密码";
      if (!body.password) return what + "需要输入登录密码";
      if (!(await checkAdminPassword(rec, body.password))) return "登录密码不对";
      return "";
    };
    const backupSummary = (kv, messages) => {
      const count = (key) => { try { const v = JSON.parse(kv[key] || "null"); return Array.isArray(v) ? v.length : 0; } catch { return 0; } };
      return { channels: count(CHANNELS_CONFIG_KEY), routes: count(ROUTES_CONFIG_KEY),
        messages: messages ? Object.keys(messages).length : 0 };
    };
    if (action === "backup/export" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      let body = {}; try { body = await request.json(); } catch {}
      const pwdErr = await backupPwdOk(body, "导出备份");
      if (pwdErr) return json({ ok: false, error: pwdErr }, 403);
      const kv = {};
      for (const k of BACKUP_KV_KEYS) kv[k] = await env.KV.get(k);
      // 操作日志在 D1 时，导出成旧格式 kv.op_log，备份文件格式不变、新旧版都能导入
      try {
        if (env.DB) {
          const logs = await readOpLogs(env);
          if (logs.length) kv[OP_LOG_KEY] = JSON.stringify(logs);
        }
      } catch {}
      let messages = null;
      if (body.include_messages) {
        messages = {};
        try {
          if (await ensureD1(env)) {
            const r = await env.DB.prepare(
              "SELECT id, record FROM messages ORDER BY t DESC LIMIT 5000").all();
            for (const row of ((r && r.results) || []))
              if (row && row.id && row.record) messages["msg:" + row.id] = row.record;
          }
        } catch {}
        let cursor;
        do {
          const l = await env.KV.list({ prefix: "msg:", cursor, limit: 1000 });
          for (const key of (l.keys || [])) {
            if (Object.keys(messages).length >= 5000) break;
            if (messages[key.name]) continue;
            const v = await env.KV.get(key.name);
            if (v != null) messages[key.name] = v;
          }
          cursor = l.list_complete === false ? l.cursor : null;
        } while (cursor && Object.keys(messages).length < 5000);
      }
      const summary = backupSummary(kv, messages);
      const stamp = new Date(Date.now() + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19);
      const backup = { format: "webhook-panel-backup", version: 1, exported_at: stamp,
        include_messages: !!messages, summary, kv, messages };
      await appendOpLog(env, "备份导出", "渠道 " + summary.channels + " 个 · 自定义入口 " + summary.routes +
        " 个" + (messages ? " · 含消息记录 " + summary.messages + " 条" : " · 不含消息记录"));
      return new Response(JSON.stringify(backup, null, 2), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
          "Content-Disposition": 'attachment; filename="webhook-backup-' +
            stamp.replace(/[-: ]/g, "").slice(0, 8) + "-" + stamp.replace(/[-: ]/g, "").slice(8, 12) + '.json"' },
      });
    }
    if (action === "backup/import" && request.method === "POST") {
      if (!env.KV) return json({ ok: false, error: "KV 未绑定" }, 500);
      const rawText = await request.text();
      if (rawText.length > 10 * 1024 * 1024) return json({ ok: false, error: "备份文件太大（超过 10MB）" }, 413);
      let body = {}; try { body = JSON.parse(rawText); } catch {}
      const pwdErr = await backupPwdOk(body, "导入恢复");
      if (pwdErr) return json({ ok: false, error: pwdErr }, 403);
      const backup = body.backup;
      if (!backup || backup.format !== "webhook-panel-backup" || !backup.kv || typeof backup.kv !== "object")
        return json({ ok: false, error: "这不是本面板导出的备份文件" }, 400);
      if (Number(backup.version || 1) > 1) return json({ ok: false, error: "备份版本比当前面板新，先升级面板再导入" }, 400);
      // 校验：只认白名单 key，值只能是字符串或 null，JSON 类 key 必须能解析，渠道类型必须认识
      for (const [k, v] of Object.entries(backup.kv)) {
        if (!BACKUP_KV_KEYS.includes(k)) return json({ ok: false, error: "备份里有不认识的配置项：" + k }, 400);
        if (v != null && typeof v !== "string") return json({ ok: false, error: "备份格式不对：" + k }, 400);
        if (v && k !== PATH_SECRET_KEY) {
          let parsed; try { parsed = JSON.parse(v); } catch { return json({ ok: false, error: "备份里 " + k + " 不是有效 JSON" }, 400); }
          if (k === CHANNELS_CONFIG_KEY) {
            if (!Array.isArray(parsed)) return json({ ok: false, error: "备份里渠道列表格式不对" }, 400);
            for (const c of parsed)
              if (!c || (!CHANNEL_TYPES[c.type] && c.type !== "brevo" && c.type !== "resend")) return json({ ok: false, error: "备份里有不认识的渠道类型：" + (c && c.type) }, 400);
          }
          if ((k === ROUTES_CONFIG_KEY || k === DELETED_ROUTES_KEY || k === DISABLED_ROUTES_KEY || k === OP_LOG_KEY) && !Array.isArray(parsed))
            return json({ ok: false, error: "备份里 " + k + " 格式不对" }, 400);
        }
      }
      const messages = (backup.messages && typeof backup.messages === "object" && !Array.isArray(backup.messages))
        ? backup.messages : null;
      if (messages) {
        const mkeys = Object.keys(messages);
        if (mkeys.length > 5000) return json({ ok: false, error: "备份里消息记录太多（超过 5000 条）" }, 400);
        for (const k of mkeys)
          if (!/^msg:[A-Za-z0-9_-]{1,64}$/.test(k) || typeof messages[k] !== "string")
            return json({ ok: false, error: "备份里消息记录格式不对：" + k }, 400);
      }
      // 覆盖写回：备份里是 null 的 key 删掉（恢复到无此配置状态），没带的 key 不动
      // op_log 有 D1 时进 D1 表，不写 KV（格式仍是旧备份的 kv.op_log 数组）
      const useD1 = !!(await ensureD1(env).catch(() => false));
      for (const k of BACKUP_KV_KEYS) {
        if (!(k in backup.kv)) continue;
        if (k === OP_LOG_KEY && useD1) continue;
        if (backup.kv[k] == null) await env.KV.delete(k);
        else await env.KV.put(k, backup.kv[k]);
      }
      if (useD1 && OP_LOG_KEY in backup.kv) {
        let logs = [];
        try { logs = JSON.parse(backup.kv[OP_LOG_KEY] || "[]"); } catch {}
        await env.DB.prepare("DELETE FROM op_logs").run();
        if (Array.isArray(logs) && logs.length) {
          const stmts = logs.slice(0, 200).reverse().map(l =>
            env.DB.prepare("INSERT INTO op_logs (t, action, detail) VALUES (?, ?, ?)")
              .bind(Number(l.t) || Date.now(), String(l.action || "").slice(0, 40), String(l.detail || "").slice(0, 300)));
          for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
        }
      }
      if (messages) {
        // 清旧：D1 表 + KV msg:* 都清，避免新旧两份混在一起
        if (useD1) await env.DB.prepare("DELETE FROM messages").run();
        let cursor;
        do {
          const l = await env.KV.list({ prefix: "msg:", cursor, limit: 1000 });
          for (const key of (l.keys || [])) await env.KV.delete(key.name);
          cursor = l.list_complete === false ? l.cursor : null;
        } while (cursor);
        if (useD1) {
          const stmts = [];
          for (const [k, v] of Object.entries(messages)) {
            let rec = {}; try { rec = JSON.parse(v); } catch {}
            stmts.push(env.DB.prepare(
              "INSERT OR REPLACE INTO messages (id, t, route, title, content, time, record) VALUES (?, ?, ?, ?, ?, ?, ?)"
            ).bind(k.slice(4), Number(rec.t) || Date.now(), rec.route || "", rec.title || "",
              rec.content || "", rec.time || "", v));
          }
          for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
        } else {
          for (const [k, v] of Object.entries(messages)) await env.KV.put(k, v);
        }
      }
      const summary = backupSummary(backup.kv, messages);
      await appendOpLog(env, "备份导入", "已覆盖恢复（备份时间 " + String(backup.exported_at || "未知").slice(0, 30) +
        "）：渠道 " + summary.channels + " 个 · 自定义入口 " + summary.routes + " 个" +
        (messages ? " · 消息记录 " + summary.messages + " 条" : " · 消息记录保留现有"));
      return json({ ok: true, include_messages: !!messages, summary });
    }
    if (action === "op-log" && request.method === "GET") {
      return json({ ok: true, logs: await readOpLogs(env) });
    }
    if (action === "op-log" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      if (body.action !== "测试发送") return json({ ok: false, error: "不支持的日志类型" }, 400);
      await appendOpLog(env, "测试发送", String(body.detail || "").slice(0, 200));
      return json({ ok: true });
    }
    return json({ ok: false, error: "未知接口" }, 404);
  } catch (err) {
    return json({ ok: false, error: String((err && err.message) || err) }, 500);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const migration = await migrateEnvToKv(env).catch(() => null);
    env = await effectiveEnv(env);
    env.__migration = migration;
    env.__ctx = ctx;
    const sec = await effectivePathSecret(env);
    // 管理面板：/admin/<PATH_SECRET>（页面）与 /admin_api/<PATH_SECRET>/*（接口）
    const adminPath = "/admin";
    if (url.pathname === adminPath || url.pathname === adminPath + "/") {
      const pageHeaders = {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
      };
      if (!env.KV) {
        return new Response(renderAuthPage("login", "KV 未绑定，无法保存登录密码"), { status: 500, headers: pageHeaders });
      }
      const record = await getAdminPwdRecord(env);
      if (request.method === "POST") {
        let form = null;
        try { form = await request.formData(); } catch {}
        const password = form ? String(form.get("password") || "") : "";
        if (!record) {
          const password2 = form ? String(form.get("password2") || "") : "";
          if (password.length < 6) {
            return new Response(renderAuthPage("setup", "密码至少 6 位"), { status: 400, headers: pageHeaders });
          }
          if (password !== password2) {
            return new Response(renderAuthPage("setup", "两次输入的密码不一致"), { status: 400, headers: pageHeaders });
          }
          const saved = await saveAdminPassword(env, password);
          await appendOpLog(env, "首次设置密码", "已设置面板登录密码并登录");
          const value = await makeAdminSessionValue(saved);
          return new Response(null, {
            status: 303,
            headers: { Location: adminPath, "Set-Cookie": adminCookieHeader(url, value, ADMIN_SESSION_MS / 1000), "Cache-Control": "no-store" },
          });
        }
        if (await checkAdminPassword(record, password)) {
          await appendOpLog(env, "登录", "登录成功");
          const value = await makeAdminSessionValue(record);
          return new Response(null, {
            status: 303,
            headers: { Location: adminPath, "Set-Cookie": adminCookieHeader(url, value, ADMIN_SESSION_MS / 1000), "Cache-Control": "no-store" },
          });
        }
        return new Response(renderAuthPage("login", "密码不对，再试一次"), { status: 401, headers: pageHeaders });
      }
      if (request.method === "GET") {
        if (!record) return new Response(renderAuthPage("setup"), { headers: pageHeaders });
        if (await hasValidAdminSession(request, record)) {
          return new Response(renderAdminPage(sec), { headers: pageHeaders });
        }
        return new Response(renderAuthPage("login"), { headers: pageHeaders });
      }
      return new Response("Method Not Allowed", { status: 405 });
    }
    const adminApi = "/admin_api/";
    if (url.pathname.startsWith(adminApi)) {
      const record = await getAdminPwdRecord(env);
      if (!record || !(await hasValidAdminSession(request, record))) {
        return new Response(JSON.stringify({ ok: false, error: record ? "未登录" : "尚未设置密码" }), {
          status: 401,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      return handleAdminApi(request, env, url, url.pathname.slice(adminApi.length));
    }
    // 微信卡片全文页：GET /m/<id>
    if (request.method === "GET" && url.pathname.startsWith("/m/")) {
      const id = url.pathname.slice(3);
      if (!/^[a-z0-9]{6,32}$/.test(id) || (!env.KV && !env.DB)) return new Response("Not Found", { status: 404 });
      const msg = await readMsgRecord(env, id);
      if (!msg) return new Response("Not Found", { status: 404 });
      return renderMsgPage(msg);
    }
    // QQ 回调验签：统一专属地址 /qq/callback/<渠道id>（每个 QQ 渠道添加时生成）；旧地址 /qq/callback（qq1）、/qq2/callback（qq2）兼容保留
    // 验签用渠道当前生效的 AppSecret（面板填写优先于绑定），改了 Secret 验签自动跟随
    {
      const cbm = url.pathname.match(/^\/(qq|qq2)\/callback(?:\/([^/]+))?$/);
      if (request.method === "POST" && cbm) {
        const chanId = cbm[2] ? decodeURIComponent(cbm[2]) : (cbm[1] === "qq2" ? "qq2" : "qq1");
        const chanList = await loadChannelList(env);
        const ch = chanList.find(c => c.id === chanId && c.type === "qq");
        if (!ch) return new Response(JSON.stringify({ error: "QQ 渠道不存在：" + chanId }), { status: 404, headers: { "Content-Type": "application/json" } });
        const { cfg } = await resolveChannel(env, ch);
        if (!cfg.app_secret) return new Response(JSON.stringify({ error: "该 QQ 渠道 AppSecret 未配置，无法验签" }), { status: 503, headers: { "Content-Type": "application/json" } });
        return handleQqCallback(request, env, { appSecret: cfg.app_secret, kvKey: chanId === "qq1" ? "last_cb" : chanId === "qq2" ? "last_cb2" : "last_cb_" + chanId });
      }
    }
    // 自定义入口优先：原内置入口完全删除后同名重新添加的，按自定义入口投递
    // （删除名单仍保留拦截原内置入口，所以这里必须排在删除检查和内置路由前面）
    if (request.method === "POST") {
      const m0 = url.pathname.match(/^\/([^/]+)\/(.+)$/);
      if (m0 && m0[2] === sec) {
        const custom0 = await readKvJson(env, ROUTES_CONFIG_KEY, []);
        const route0 = (Array.isArray(custom0) ? custom0 : []).find(r => r.name === m0[1]);
        if (route0) return handleCustomRoute(request, env, url, route0);
      }
    }
    // 已删除入口检查（系统路由 admin/m/qq回调 不在此列，删不掉）
    {
      const m = url.pathname.match(/^\/([^/]+)\/(.+)$/);
      if (m && m[2] === sec && DISABLEABLE_BUILTIN.includes(m[1])) {
        const deletedSet = await readDeletedRoutes(env);
        if (deletedSet.has(m[1])) {
          return new Response("Not Found", { status: 404 });
        }
      }
    }
    // 内置入口修改覆盖：改名后旧地址 404、新地址按覆盖投递；渠道被删报错
    {
      const m = url.pathname.match(/^\/([^/]+)\/(.+)$/);
      if (m && m[2] === sec) {
        const overrides = await readRouteOverrides(env);
        // 命中生效名（且被改过）→ 通用投递
        for (const n of DISABLEABLE_BUILTIN) {
          const eff = effectiveBuiltinRoute(n, overrides);
          if (eff.overridden && eff.name === m[1]) {
            const deletedSet = await readDeletedRoutes(env);
            if (deletedSet.has(n)) return new Response("Not Found", { status: 404 });
            return handleOverriddenBuiltin(request, env, url, n, eff);
          }
        }
        // 命中原名但已改名 → 旧地址失效
        if (DISABLEABLE_BUILTIN.includes(m[1])) {
          const eff = effectiveBuiltinRoute(m[1], overrides);
          if (eff.name !== m[1]) return new Response("Not Found", { status: 404 });
          const chanList = await loadChannelList(env);
          if (!eff.channels.some(sel => chanList.some(c => c.id === sel.channel))) {
            return new Response(JSON.stringify({ error: "渠道不存在：" + eff.channel + "（可能已被删除，去面板「渠道对接」重新添加）" }),
              { status: 502, headers: { "Content-Type": "application/json" } });
          }
        }
      }
    }
    // 第二个机器人（QQ机器人2 qq_notify_2）推送入口：/qq_notify_2 主入口 + /notify_3 /notify_4 /notify_5 /notify_6 + /<PATH_SECRET>
    //   ?id=xxx          覆盖接收方 openid / 群 openid
    //   ?type=user|group 覆盖接收类型（默认读 QQ2_TARGET_TYPE）
    const secondBotRoutes = [
      ["/qq_notify_2/" + sec, "【通用通知】"],
      ["/notify_3/" + sec, "【通知3】"],
      ["/notify_4/" + sec, "【通知4】"],
      ["/notify_5/" + sec, "【通知5】"],
      ["/notify_6/" + sec, "【示例通知2】"],
    ];
    if (request.method === "POST") {
      for (const [p, title] of secondBotRoutes) {
        if (url.pathname === p) return handleSecondBot(request, env, url, title);
      }
    }
    // 微信测试号模板消息：/wx_tpl_1/<sec> + /wx_tpl_2/<sec>（旧入口，行为不变）
    //   模板不再写死绑定：从微信渠道的模板列表里按初始条目 id 取
    //     /wx_tpl_1 -> 模板条目 tpl_1（初始名「示例模板1」，源 WX_TPL_ID_1）
    //     /wx_tpl_2     -> 模板条目 tpl_2    （初始名「示例模板2」，源 WX_TPL_ID_2）
    //   列表里改名/改ID自动跟随；删掉该条目后这里就没有模板（不回退绑定，删了不复活）；
    //   也可用 ?template=<条目id/名字> 临时换模板。GET 自检；POST 发模板消息。
    const wxtplRoutes = [
      ["/wx_tpl_1/" + sec, "【示例通知1】", "tpl_1", "WX_TPL_ID_1"],
      ["/wx_tpl_2/" + sec, "【示例通知2】", "tpl_2", "WX_TPL_ID_2"],
    ];
    for (const [wxtplPath, wxtplPrefix, tplSelector, tplBinding] of wxtplRoutes) {
      if (url.pathname !== wxtplPath) continue;
      const wxChanList = await loadChannelList(env);
      const wxCh = wxChanList.find(c => c.id === "wx" && c.type === "wx");
      if (!wxCh) {
        return new Response(JSON.stringify({ error: "渠道不存在：wx（可能已被删除，去面板「渠道对接」重新添加）" }),
          { status: 502, headers: { "Content-Type": "application/json" } });
      }
      const { cfg: wxCfg } = await resolveChannel(env, wxCh);
      const wxEnv = wxEnvFor(env, wxCfg);
      const pickedTpl = pickWxTemplate(wxCfg.templates, url.searchParams.get("template") || tplSelector);
      const routeTplId = pickedTpl ? pickedTpl.template_id : null;
      if (request.method === "GET") {
        let last = null;
        if (env.KV) {
          try { const v = await env.KV.get("last_wxtpl"); if (v) last = JSON.parse(v); } catch {}
        }
        return new Response(JSON.stringify({
          configured: !!(wxCfg.appid && wxCfg.secret && routeTplId && wxCfg.openid),
          appid: wxCfg.appid || null,
          template_id: routeTplId,
          template_name: pickedTpl ? pickedTpl.name : null,
          template_binding: tplBinding,
          openid_tail: wxCfg.openid ? String(wxCfg.openid).slice(-6) : null,
          route: wxtplPath,
          last_wxtpl: last,
        }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      }
      if (request.method === "POST") {
        try {
          const raw = await request.text();
          const payload = parseFlexiblePayload(raw, wxtplPrefix);
          let extra = {};
          try { const d = JSON.parse(raw); if (d && typeof d === "object") extra = d; } catch {}
          payload.data = extra.data;
          payload.url = extra.url;
          payload.to = extra.to;
          payload.templateId = extra.templateId || routeTplId;
          // 存档全文到 KV（msg:<id>），并把模板消息的 url 指向 /m/<id> 全文页，
          // 这样微信卡片虽然只显示 20 字摘要，点进去能看完整内容。
          const mid = randomId(12);
          {
            const msgTitle = payload.title || wxtplPrefix;
            const nowMs = Date.now();
            await archiveMsg(env, mid, {
              t: nowMs,
              time: new Date(nowMs + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19),
              route: wxtplPath,
              title: msgTitle,
              content: payload.content || "",
            });
          }
          if (!payload.url) payload.url = url.origin + "/m/" + mid;
          // 不再写 last_wxtpl 留痕：首页卡片已去掉，消息记录里已有全文，
          // 每条微信消息省一次 KV write（免费额度 1000 次/天）。
          // 投递策略（?via=auto|custom|template，默认 auto）：
          //   auto：先发客服消息（明文，全文+换行+emoji）→ 成功即止；
          //         失败（典型 45015 超出 48h 互动窗口）自动退回模板卡片（20 字摘要）
          const via = url.searchParams.get("via") || "auto";
          let customErr = null;
          if (via === "custom" || via === "auto") {
            const c = await sendWxCustom(wxEnv, payload).catch((e) => ({ errcode: -1, errmsg: String((e && e.message) || e) }));
            if (c && c.errcode === 0) {
              return new Response(JSON.stringify({ via: "custom", ...c }), { status: 200, headers: { "Content-Type": "application/json" } });
            }
            if (via === "custom") {
              return new Response(JSON.stringify({ via: "custom", ...c, hint: wxErrHint(c && c.errcode) }), { status: 502, headers: { "Content-Type": "application/json" } });
            }
            customErr = c;
          }
          let r;
          if (!payload.templateId) r = { errcode: -2, errmsg: "微信测试号模板ID为空：去「渠道对接」微信测试号模板列表填模板ID" };
          else { try { r = await sendWxTemplate(wxEnv, payload); } catch (e) { r = { errcode: -1, errmsg: String((e && e.message) || e) }; } }
          const ok = r && r.errcode === 0;
          const out = { via: "template", ...r };
          if (!ok && wxErrHint(r && r.errcode)) out.hint = wxErrHint(r.errcode);
          if (customErr) out.custom_fallback = { errcode: customErr.errcode, errmsg: customErr.errmsg, hint: wxErrHint(customErr.errcode) };
          return new Response(JSON.stringify(out), { status: ok ? 200 : 502, headers: { "Content-Type": "application/json" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: String((err && err.message) || err) }), {
            status: 500,
            headers: { "Content-Type": "application/json" },
          });
        }
      }
    }
    // NAS 系统通知 Webhook：POST /nas_notify/<PATH_SECRET>  → QQ机器人2（QQ2）
    const fnosPath = "/nas_notify/" + sec;
    if (request.method === "POST" && url.pathname === fnosPath) {
      try {
        const raw = await request.text();
        const p = parseFnosPayload(raw);
        const res = await sendQq(env, p.title, p.body, {
          appId: env.QQ2_APP_ID,
          appSecret: env.QQ2_APP_SECRET,
          targetType: env.QQ2_TARGET_TYPE || "user",
          targetId: env.QQ2_TARGET_ID,
        });
        const result = await res.text();
        // 对 fnOS 一律回 200，避免 QQ 侧频控导致NAS「测试发送」误报配置失败；投递结果放进响应体
        return new Response(JSON.stringify({ ok: res.ok, to: "qq", title: p.title, result }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      } catch (err) {
        return new Response(JSON.stringify({ ok: false, error: String((err && err.message) || err) }), {
          status: 500,
          headers: { "Content-Type": "application/json" },
        });
      }
    }
    // 第一个机器人（QQ机器人1 qq1）：只剩 /qq_notify_1（示例模板1）；其余全部走QQ机器人2（QQ2）
    const firstBotRoutes = {
      ["/qq_notify_1/" + sec]: "【示例通知1】",
    };
    const firstTitle = firstBotRoutes[url.pathname];
    if (request.method !== "POST" || !firstTitle) {
      return new Response("Not Found", { status: 404 });
    }
    try {
      const raw = await request.text();
      const payload = parseFlexiblePayload(raw, firstTitle);
      const res = await sendQq(env, payload.title, payload.content);
      const result = await res.text();
      return new Response(result, { status: res.status, headers: { "Content-Type": "application/json" } });
    } catch (err) {
      return new Response(JSON.stringify({ error: String((err && err.message) || err) }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  },
};
