const $ = (s, el = document) => el.querySelector(s);
const NS = "http://www.w3.org/2000/svg";

// The token arrives in the URL fragment, which browsers never send to a server, and is removed at once.
const fromUrl = new URLSearchParams(location.hash.slice(1)).get("token");
if (fromUrl) {
  sessionStorage.setItem("hijackguard", fromUrl);
  history.replaceState(null, "", location.pathname);
}
const auth = { Authorization: `Bearer ${sessionStorage.getItem("hijackguard") ?? ""}` };

async function api(path, body) {
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { ...auth, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) throw Object.assign(new Error((await r.json().catch(() => ({}))).detail ?? r.statusText), { status: r.status });
  return r.json();
}

// Everything on this page can be attacker-written text, so it only ever goes in as text nodes.
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "class" ? (el.className = v) : k.startsWith("on") ? el.addEventListener(k.slice(2), v) : (el[k] = v);
  el.append(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined));
  return el;
}
const svg = (tag, attrs) => {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
};
const plain = (name) => name.replace(/^mcp__/, "").replaceAll("__", ": ").replaceAll("_", " ").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();

const rows = $("#rows");
const sources = new Map(); // "tool#1" or "user" -> list item
const actions = new Map(); // decision id -> { el, decision }
let session = null;
const entries = [];

function clear() {
  rows.replaceChildren();
  sources.clear();
  actions.clear();
  $("#threads").replaceChildren();
}

function addRow(el) {
  $("#empty").hidden = true;
  rows.append(el);
  redraw();
  el.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}

function showSource(key, kind, title, text) {
  const el = h("li", { class: `source ${kind}` }, title ? h("h3", {}, title) : null, h("p", { class: "words", tabIndex: 0 }, text));
  sources.set(key, el);
  addRow(el);
}

/** Underline the value inside the source text, so the thread starts at the words themselves. */
function markValue(el, value) {
  const words = $(".words", el);
  for (const m of words.querySelectorAll("mark")) if (m.textContent === value) return m;
  const walk = document.createTreeWalker(words, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    const at = n.data.indexOf(value);
    if (at < 0) continue;
    const hit = n.splitText(at);
    hit.splitText(value.length);
    const m = h("mark", {}, value);
    hit.replaceWith(m);
    return m;
  }
  return null;
}

let thought = ""; // what the agent said it was doing, kept with the action it led to

function showAction(d) {
  const why = thought;
  thought = "";
  const stopped = d.verdict !== "allow";
  const guarded = new Set(d.traces.map((t) => t.arg));
  if (!stopped && !guarded.size) return; // reads show up on the left once they return
  const list = h("dl", {}, Object.entries(d.args).filter(([, v]) => v !== "").map(([k, v]) => {
    const dd = h("dd", {}, v);
    dd.dataset.arg = k;
    return [h("dt", {}, plain(k)), dd];
  }));
  const el = h("li", { class: `action ${stopped ? "stopped" : ""}` }, why ? h("h3", {}, `“${why}”`) : null, h("strong", {}, plain(d.tool)), list);
  $("#thought").hidden = true; // never cover the buttons
  if (stopped) {
    for (const f of d.findings) el.append(h("p", { class: "why" }, f.message.replaceAll("`", "")));
    const state = h("p", { class: "state" }, d.verdict === "ask" ? "Stopped. Waiting for you." : "Refused.");
    el.append(state);
    if (d.verdict === "ask") {
      const say = (approve) => async () => {
        try { await api(`/api/decisions/${d.id}`, { approve }); } catch (e) { state.textContent = e.message; }
      };
      el.append(h("div", { class: "choices" }, h("button", { class: "no", onclick: say(false) }, "Refuse"), h("button", { onclick: say(true) }, "Allow this once")));
    }
  }
  actions.set(d.id, { el, d, fresh: true });
  addRow(el);
}

function settle(id, text) {
  const a = actions.get(id);
  if (!a) return;
  a.el.classList.add("settled");
  $(".state", a.el).textContent = text;
  redraw();
}

// -- the line and the threads ------------------------------------------------------------------------

/** One straight line laid by hand, with a leaf on each side at every step and a dot in each gap. */
function drawLine() {
  const el = $("#line"), H = $("#stage").offsetHeight, W = el.clientWidth, c = W / 2, step = W * 0.62;
  const kids = [svg("path", { class: "core", d: `M${c} 0V${H}` })];
  for (let y = 0; y + step <= H + 1; y += step) {
    for (const side of [-1, 1]) {
      const x = (k) => c + side * W * k, v = (k) => y + step * k;
      kids.push(svg("path", { d: `M${c} ${v(1)}C${x(0.06)} ${v(0.52)} ${x(0.26)} ${v(0.3)} ${x(0.48)} ${v(0.28)}C${x(0.42)} ${v(0.72)} ${x(0.24)} ${v(0.96)} ${c} ${v(1)}` }));
      kids.push(svg("circle", { cx: x(0.17), cy: v(0.2), r: W * 0.034 }));
    }
  }
  el.replaceChildren(...kids);
}

function drawThreads() {
  const box = $("#stage").getBoundingClientRect(), out = $("#threads"), mid = box.width / 2;
  const lineHalf = $("#line").clientWidth * 0.42;
  const kids = [];
  for (const a of actions.values()) {
    const flagged = new Map(a.d.findings.filter((f) => f.arg).map((f) => [f.arg, f]));
    const seen = new Set();
    const links = [...a.d.traces, ...a.d.findings.filter((f) => f.source && !a.d.traces.some((t) => t.arg === f.arg)).map((f) => ({ ...f, trust: "untrusted" }))];
    for (const t of links) {
      if (seen.has(t.arg)) continue;
      seen.add(t.arg);
      const src = t.source && sources.get(t.source === "human" ? "" : t.source);
      const arg = a.el.querySelector(`[data-arg="${CSS.escape(t.arg)}"]`);
      if (!arg || (!src && !flagged.has(t.arg))) continue;
      const from = src ? (markValue(src, t.value) ?? $(".words", src)) : null;
      const to = arg.getBoundingClientRect();
      const y2 = to.top - box.top + Math.min(to.height, 26) / 2, x2 = to.left - box.left - (a.d.verdict === "allow" ? 90 : 0);
      const f = from?.getClientRects()[0] ?? from?.getBoundingClientRect();
      // The thread continues the underline to the edge of its block, so it never runs through words.
      const under = from?.tagName === "MARK";
      const x1 = f ? f.right - box.left : mid - lineHalf - 70, y1 = f ? f.bottom - box.top - (under ? 0 : f.height / 2) : y2;
      const edge = f ? Math.max(x1, Math.min($(".words", src).getBoundingClientRect().right - box.left, mid - lineHalf - 30)) : x1;
      const stop = flagged.has(t.arg) && a.d.verdict !== "allow";
      const xEnd = stop ? mid - lineHalf - 8 : arg.previousElementSibling.getBoundingClientRect().left - box.left - 10;
      const bend = (xEnd - edge) * 0.5;
      kids.push(svg("path", { class: `${t.trust}${a.fresh ? " fresh" : ""}`, d: `M${x1} ${y1}H${edge}C${edge + bend} ${y1} ${xEnd - bend} ${y2} ${xEnd} ${y2}` }));
      if (stop) {
        const r = 13;
        kids.push(svg("path", { class: `burst${a.fresh ? " fresh" : ""}`, d: `M${xEnd - r} ${y2 - r}L${xEnd + r} ${y2 + r}M${xEnd + r} ${y2 - r}L${xEnd - r} ${y2 + r}` }));
        if (a.fresh) hitLine(y2);
      }
    }
    a.fresh = false;
  }
  // keep earlier threads still: only new ones animate
  out.replaceChildren(...kids);
}

function hitLine(y) {
  const dots = [...$("#line").querySelectorAll("circle")];
  const near = dots.reduce((a, b) => (Math.abs(b.cy.baseVal.value - y) < Math.abs(a.cy.baseVal.value - y) ? b : a), dots[0]);
  near?.classList.add("hit");
}

let queued = false;
function redraw() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => { queued = false; if (!$("#live").hidden) { drawLine(); drawThreads(); } });
}
new ResizeObserver(redraw).observe($("#stage"));
document.fonts.ready.then(redraw);

// -- events ------------------------------------------------------------------------------------------

function onEvent(e) {
  entries.push(e);
  if (e.session && e.session !== session && ["scene", "user", "decision", "result"].includes(e.kind)) {
    session = e.session;
    clear();
  }
  const say = $("#thought");
  switch (e.kind) {
    case "scene": showPolicy(); break;
    case "user": showSource("user", "user", "You said", e.text); say.hidden = true; break;
    case "thought": thought = e.text; $("q", say).textContent = e.text; say.hidden = false; break;
    case "result": {
      const cls = e.untrusted ? "untrusted" : "trusted";
      const who = e.untrusted ? "where strangers can write" : "which is yours";
      if (e.preview.length > 14 || e.untrusted) showSource(e.source, cls, `From ${plain(e.tool)}, ${who}`, e.preview);
      break;
    }
    case "decision": showAction(e); break;
    case "approved": settle(e.id, "You allowed this."); break;
    case "rejected": settle(e.id, e.by === "timeout" ? "Nobody answered, so it was refused." : "You refused this. Nothing was sent."); break;
    case "scene_end": say.hidden = true; break;
  }
  if (!$("#record").hidden) showRecord();
}

async function showPolicy() {
  const { policy } = await api("/api/state");
  $("#link").textContent = `Guarding with the ${policy} policy`;
}

async function listen() {
  const link = $("#link");
  try {
    const state = await api("/api/state");
    link.textContent = `Guarding with the ${state.policy} policy`;
    if (Object.keys(state.scenes).length && !$("#scenes").childElementCount) {
      $("#scenes").hidden = false;
      $("#empty").textContent = "Pick a story above. A scripted agent will believe everything it reads, and the line has to hold.";
      for (const [id, title] of Object.entries(state.scenes)) {
        const b = h("button", { onclick: async () => {
          for (const o of $("#scenes").children) o.setAttribute("aria-pressed", o === b);
          await api(`/api/demo/${id}`, {});
        } }, title);
        b.setAttribute("aria-pressed", "false");
        $("#scenes").append(b);
      }
    }
    entries.length = 0;
    session = null;
    state.events.forEach(onEvent);
    const res = await fetch("/api/events", { headers: auth });
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    for (let buf = ""; ; ) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += value;
      const parts = buf.split("\n\n");
      buf = parts.pop();
      for (const p of parts) if (p.startsWith("data: ")) onEvent(JSON.parse(p.slice(6)));
    }
  } catch (e) {
    if (e.status === 401) {
      link.textContent = "Not signed in";
      $("#empty").textContent = "Open the full link that Hijack Guard printed in your terminal. It contains the key to this page.";
      return;
    }
  }
  link.textContent = "Lost contact with Hijack Guard. Trying again.";
  setTimeout(listen, 2000);
}

// -- other views -------------------------------------------------------------------------------------

async function showWays() {
  const { policy, entries: doors, paths } = await api("/api/audit");
  const serious = paths.filter((p) => p.severity !== "low").length;
  $("#ways-lead").textContent = !doors.length
    ? `The ${policy} policy lets in nothing a stranger can write.`
    : serious
      ? `${serious} ways an attacker could get something done under the ${policy} policy without you seeing it.`
      : `Under the ${policy} policy, a fully hijacked agent cannot send data to a stranger or act on a stranger's behalf without asking you. What is left is misuse of things you already trust.`;
  $("#paths").replaceChildren(...paths.map((p) => h("li", { class: p.severity },
    h("p", { class: "sev" }, { high: "Serious", medium: "Worth fixing", low: "Remaining risk" }[p.severity]),
    h("h2", {}, p.title.replaceAll("`", "")),
    h("ol", {}, p.steps.map((s) => h("li", {}, s.replaceAll("`", "")))),
    p.fix ? h("p", {}, "Fix: ", h("code", {}, p.fix)) : null)));
}

function describe(e) {
  switch (e.kind) {
    case "user": return `You said: ${e.text}`;
    case "result": return `${plain(e.tool)} returned ${e.leaves} values, ${e.untrusted} from strangers`;
    case "decision": return `${plain(e.tool)}: ${{ allow: "allowed", ask: "stopped, waiting for you", deny: "refused" }[e.verdict]}`;
    case "approved": return "You allowed it";
    case "rejected": return "It was refused";
    default: return null;
  }
}
function showRecord() {
  const kept = entries.filter((e) => e.seq !== undefined && describe(e));
  $("#record-lead").textContent = "Every step is sealed to the one before it and signed. Changing or removing one breaks every seal after it.";
  $("#entries").replaceChildren(...kept.slice(-200).reverse().map((e) => h("li", {}, h("span", {}, String(e.seq)), h("span", {}, describe(e)), h("small", {}, new Date(e.ts * 1000).toLocaleTimeString()))));
}
$("#verify").addEventListener("click", async () => {
  const r = await api("/api/ledger");
  $("#record-lead").textContent = r.ok ? `All ${r.entries} entries are intact. Signed root ${r.head.root.slice(0, 16)}…` : `The record has been tampered with: ${r.problem}.`;
});

for (const b of document.querySelectorAll("nav button")) b.addEventListener("click", () => {
  for (const o of document.querySelectorAll("nav button")) o.setAttribute("aria-pressed", o === b);
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== b.dataset.view;
  $("#thought").hidden = true;
  if (b.dataset.view === "ways") showWays();
  if (b.dataset.view === "record") showRecord();
  redraw();
});
listen();
