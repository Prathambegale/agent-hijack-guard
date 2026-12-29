"""Draws docs/img/architecture.png.   python docs/diagram/build.py   (needs playwright and Chrome)"""

import asyncio
import html
import os
from pathlib import Path

from playwright.async_api import async_playwright

HERE = Path(__file__).parent
FONTS = HERE.parent.parent / "src/hijackguard/static/fonts"
W, H = 1920, 1490
parts: list[str] = []
wires: list[str] = []


def box(x, y, w, h, title, body="", cls="", file=""):
    f = f"<i>{html.escape(file)}</i>" if file else ""
    parts.append(
        f'<div class="box {cls}" style="left:{x}px;top:{y}px;width:{w}px;height:{h}px">'
        f"<b>{title}</b>{f}<p>{body}</p></div>"
    )


def label(x, y, w, text, cls=""):
    parts.append(f'<div class="label {cls}" style="left:{x}px;top:{y}px;width:{w}px">{text}</div>')


def wire(d, cls="", arrow=True):
    end = ' marker-end="url(#a)"' if arrow else ""
    if cls == "both":
        end += ' marker-start="url(#a)"'
    wires.append(f'<path class="{cls}" d="{d}"{end}/>')


def step(n, x, y):
    parts.append(f'<div class="step" style="left:{x - 15}px;top:{y - 15}px">{n}</div>')


# -- before anything runs ----------------------------------------------------------------------------
label(56, 146, 400, "Before an agent runs", "h")
y, h = 190, 118
box(56, y, 300, h, "Tool schemas", "From your MCP servers. Treated as claims, not facts.", "line")
box(430, y, 330, h, "Drafter", "Writes a first policy. Guards any argument it does not recognise.", "", "infer.py")
box(
    834,
    y,
    420,
    h,
    "Policy",
    "Facts about tools: which argument carries authority, whose results can be trusted.",
    "rice",
    "policy.yaml",
)
box(
    1328,
    y,
    536,
    h,
    "Auditor",
    "Finds every path from a stranger's text to a harmful action, step by step, and closes it. A serious one fails the build.",
    "",
    "audit.py",
)
for a, b in ((356, 430), (760, 834), (1254, 1328)):
    wire(f"M{a} {y + h / 2}H{b - 8}")
wire(f"M1328 {y + h - 18}H1262", "thin")

# -- left of the line: can be fooled -----------------------------------------------------------------
label(56, 352, 640, "The agent's side: assume it is fooled", "h")
label(56, 396, 270, "What the agent reads")
label(398, 396, 280, "The agent")
box(56, 432, 270, 100, "The user's message", "What was really asked for.", "turmeric")
box(56, 556, 270, 128, "The user's own systems", "Contacts, standing orders, the company handbook.", "line")
box(
    56,
    708,
    270,
    190,
    "Places strangers can write",
    "Web pages, inbound email, tickets, bills, reviews, packages, tool descriptions.",
    "indigo",
)
AG = [
    (432, "Claude Code"),
    (552, "Claude Desktop, Cursor,<br>any MCP client"),
    (672, "LangGraph agent<br>with RAG on Qdrant"),
    (792, "Your own agent,<br>in any language"),
]
parts.append('<div class="group" style="left:398px;top:432px;width:270px;height:466px"></div>')
for ay, t in AG:
    parts.append(f'<div class="agent" style="left:398px;top:{ay}px;width:270px;height:106px"><b>{t}</b></div>')
wire("M326 482H390", "user")
wire("M326 620H390", "")
wire("M326 803H390", "stranger")

# -- the four ways in --------------------------------------------------------------------------------
label(822, 352, 1042, "The guard's side: no model, nothing to persuade", "h")
label(822, 396, 300, "Four ways in")
AD = [
    (432, "Hooks", "Sees the prompt, each call and each result.", "hooks.py"),
    (552, "MCP gateway", "Pins tool descriptions. Prefixes names.", "gateway.py"),
    (672, "Middleware", "Pauses the graph. Signs every RAG chunk.", "langgraph.py, rag.py"),
    (792, "HTTP API", "FastAPI. Separate agent and human keys.", "server.py"),
]
for ay, t, b, f in AD:
    box(822, ay, 296, 106, t, b, "tight", f)
    wire(f"M668 {ay + 53}H814")
    wire(f"M1118 {ay + 53}H1146", "", False)
wire("M1146 485V845", "", False)

# -- the engine --------------------------------------------------------------------------------------
label(1192, 396, 380, "The engine")
parts.append('<div class="engine" style="left:1192px;top:432px;width:380px;height:466px"></div>')
box(
    1212,
    452,
    340,
    126,
    "Memory",
    "Every value the agent has seen, who could have written it, and what the agent has passed on.",
    "inner",
    "provenance.py",
)
box(
    1212, 626, 340, 252, "Reference monitor",
    "<span>Is this tool in the policy?</span><span>Was it planned before exposure?</span>"
    "<span>Who could have written each value?</span><span>Is a secret on its way out?</span><span>Is it over a limit?</span>",
    "inner checks", "monitor.py",
)  # fmt: skip
wire("M1146 515H1184")
wire("M1146 752H1184")
wire("M1400 626V588", "dark")
wire("M1044 308V330H1542V424", "thin")

# -- the outcomes ------------------------------------------------------------------------------------
label(1640, 396, 224, "The world")
box(1640, 432, 224, 160, "Tools", "Send money, send email, run a command, read a file.", "rice")
wire("M1552 700H1752V600", "allow")
wire("M1640 512H1581", "back")
label(1586, 670, 60, "Allow", "out")
box(1640, 768, 224, 130, "Refused", "The model hears one fixed sentence, never the reason.", "line")
wire("M1552 833H1632")
label(1577, 806, 60, "Deny", "out")

# -- people and evidence -----------------------------------------------------------------------------
label(56, 944, 700, "People and evidence", "h")
y, h = 990, 124
box(1192, y, 380, h, "Approval desk", "The action waits. No answer means no.", "", "desk.py")
wire("M1382 878V982")
label(1396, 936, 60, "Ask", "out")
box(822, y, 296, h, "Dashboard", "Shows the value, and where it came from.", "", "server.py")
wire(f"M1184 {y + 62}H1126", "both")
box(398, y, 270, h, "A person", "Refuses, or allows this exact value once.", "turmeric")
wire(f"M814 {y + 62}H676", "both")
box(1640, y, 224, h, "Ledger", "Hash chain, Merkle tree, Ed25519 signatures.", "", "ledger.py")
wire("M1532 898V940H1606V1052H1632", "thin")
box(56, y, 270, h, "An outside auditor", "Checks one entry with only the public key.", "line")
wire(f"M1752 {y + h}V{y + h + 26}H191V{y + h + 8}", "thin")

# -- security ----------------------------------------------------------------------------------------
label(56, 1176, 700, "What happens, in order", "h")
STEPS = [
    "The agent asks to use a tool. The request has to cross the line.",
    "Prompts and results are remembered, each value with its label.",
    "Every call is checked before it runs.",
    "The monitor looks up who could have written each value.",
    "If every value is accounted for, the tool runs.",
    "Its result is labelled and goes back into memory.",
    "If a stranger could have chosen a value, a person decides.",
    "Every step is sealed into the ledger.",
]
for i, t in enumerate(STEPS):
    x, yy = 56 + (i % 4) * 459, 1222 + (i // 4) * 54
    step(i + 1, x + 15, yy + 21)
    parts.append(f'<div class="say" style="left:{x + 42}px;top:{yy}px;width:386px">{t}</div>')
label(56, 1346, 700, "How the guard itself is secured", "h")
SEC = [
    ("Fails closed", "A crash, a typo, a timeout or a lost session all mean no."),
    ("Two keys", "The agent's key can ask. Only the person's key can approve."),
    ("Pinned tools", "A server that edits a tool you approved loses that tool."),
    ("Signed chunks", "Editing the vector database cannot raise a document's trust."),
    ("Locked container", "Not root, read-only, no capabilities, no outbound network."),
    ("Signed releases", "SBOM, build provenance and keyless image signing."),
]
cw = (W - 112 - 5 * 26) / 6
for i, (t, b) in enumerate(SEC):
    parts.append(
        f'<div class="sec" style="left:{56 + i * (cw + 26):.0f}px;top:1388px;width:{cw:.0f}px"><b>{t}</b><p>{b}</p></div>'
    )

for n, x, yy in (
    (1, 686, 485),
    (2, 1146, 515),
    (3, 1146, 752),
    (4, 1366, 602),
    (5, 1660, 700),
    (6, 1606, 484),
    (7, 1382, 920),
    (8, 1606, 985),
):
    step(n, x, yy)

# the line: the same drawing as the dashboard
cx, top, bot, w = 745, 432, 898, 78
leaf, s = [f'<path class="core" d="M{cx} {top - 34}V{bot + 34}"/>'], w * 0.62
yy = top - 34
while yy + s <= bot + 36:
    for side in (-1, 1):
        X = lambda k, side=side: cx + side * w * k  # noqa: E731
        V = lambda k, yy=yy: yy + s * k  # noqa: E731
        leaf.append(
            f'<path d="M{cx} {V(1)}C{X(0.06)} {V(0.52)} {X(0.26)} {V(0.3)} {X(0.48)} {V(0.28)}C{X(0.42)} {V(0.72)} {X(0.24)} {V(0.96)} {cx} {V(1)}"/>'
            f'<circle cx="{X(0.17)}" cy="{V(0.2)}" r="{w * 0.034}"/>'
        )
    yy += s

PAGE = f"""<!doctype html><meta charset="utf-8"><style>
@font-face{{font-family:Anek;src:url({FONTS.as_uri()}/anek-latin.woff2);font-weight:100 800;font-stretch:75% 125%}}
*{{box-sizing:border-box;margin:0}}
body{{width:{W}px;height:{H}px;position:relative;overflow:hidden;color:#fbf6ec;font:400 18.5px/1.3 Anek;
 background:radial-gradient(90% 70% at 40% 0,#8f3022,#7a2117 62%)}}
svg{{position:absolute;inset:0;z-index:1}}
header{{position:absolute;left:56px;top:40px;right:56px;display:flex;align-items:baseline;gap:18px}}
header span{{font-size:52px;line-height:1;font-weight:750;font-stretch:118%;color:#f7bf3a}} header b{{font-size:52px;line-height:1;font-weight:750;font-stretch:118%}}
header p{{font-size:25px;margin-left:14px;color:#ecc9bd}}
.key{{position:absolute;right:56px;top:96px;display:flex;gap:30px;font-size:18px}} .key u{{display:inline-block;width:44px;margin-right:10px;vertical-align:5px;border-top:4px solid;text-decoration:none}}
.box,.agent,.group,.engine,.label,.sec,.step{{position:absolute}}
.box{{background:#571209;border-radius:4px;padding:12px 16px;z-index:2}}
.box b{{font-size:22px;font-weight:700;line-height:1.15}} .box i{{font-style:normal;color:#e8b9aa;font-size:16.5px;margin-left:9px}}
.box p{{margin-top:4px}}
.line{{background:#7a2117;box-shadow:inset 0 0 0 2.5px #fbf6ec}}
.rice{{background:#fbf6ec;color:#571209}} .rice i{{color:#8a4436}}
.turmeric{{background:#f7bf3a;color:#3d0d06}}
.indigo{{background:#1a1c4e;box-shadow:inset 0 0 0 2.5px #b9c6ff}}
.tight{{padding:10px 14px}}
.engine{{background:#fbf6ec;border-radius:6px}}
.inner{{background:#571209}}
.checks p span{{display:block;padding:6px 0;border-top:1.5px solid #7f2c1f}} .checks p{{margin-top:8px}}
.group{{background:#571209;border-radius:4px}} .agent{{display:grid;align-content:center;padding:0 18px;border-bottom:2px solid #7a2117;z-index:2;height:120px!important}}
.agent:last-of-type{{border:0}} .agent b{{font-size:21px;font-weight:650;line-height:1.2}}
.label{{font-size:19px;color:#ecc9bd;line-height:1.2}} .label.h{{font-size:27px;font-weight:700;font-stretch:112%;color:#fbf6ec;white-space:nowrap}}
.out{{color:#fbf6ec;font-weight:700;font-size:19px;z-index:3}}
.say{{position:absolute;height:44px;display:grid;align-content:center;font-size:18px;line-height:1.2}}
.sec{{border-top:3px solid #fbf6ec;padding-top:10px}} .sec b{{font-size:20px;font-weight:700}} .sec p{{font-size:17px;color:#f3dcd3;line-height:1.28;margin-top:2px}}
.step{{width:30px;height:30px;border-radius:50%;background:#fbf6ec;color:#571209;font-weight:750;font-size:18px;line-height:30px;text-align:center;z-index:4;box-shadow:0 0 0 4px #7a2117}}
#w path{{fill:none;stroke:#fbf6ec;stroke-width:3}} #w .thin{{stroke:#e8b9aa;stroke-width:2.5}}
#w .dark{{stroke:#571209}} #w .user{{stroke:#f7bf3a}} #w .stranger{{stroke:#b9c6ff;stroke-width:4;stroke-dasharray:2 9;stroke-linecap:round}}
#l path{{fill:none;stroke:#fbf6ec;stroke-width:3;stroke-linecap:round}} #l .core{{stroke-width:9}} #l circle{{fill:#fbf6ec}}
</style><header><span>Agent</span><b>Hijack Guard</b><p>Assume the model has been fooled. Decide what it may do somewhere it cannot reach.</p></header>
<div class="key"><span><u style="color:#f7bf3a"></u>the user</span><span><u style="color:#fbf6ec"></u>trusted</span><span><u style="color:#b9c6ff;border-top-style:dotted"></u>a stranger</span></div>
<svg id="w" viewBox="0 0 {W} {H}"><defs><marker id="a" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="4.6" markerHeight="4.6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" style="fill:context-stroke;stroke:none"/></marker></defs>{"".join(wires)}</svg>
<svg id="l" viewBox="0 0 {W} {H}">{"".join(leaf)}</svg>{"".join(parts)}"""


async def main() -> None:
    page_file = HERE / "architecture.html"
    page_file.write_text(PAGE, encoding="utf-8")
    async with async_playwright() as p:
        browser = await p.chromium.launch(
            executable_path=os.environ.get("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"]
        )
        page = await browser.new_page(viewport={"width": W, "height": H}, device_scale_factor=2)
        await page.goto(page_file.as_uri())
        await page.evaluate("document.fonts.ready")
        spill = await page.evaluate(
            "[...document.querySelectorAll('.box,.agent,.sec')].filter(e=>e.scrollHeight>e.clientHeight+1).map(e=>e.innerText.slice(0,40))"
        )
        print("text that does not fit:", spill or "none")
        await page.screenshot(path=HERE.parent / "img/architecture.png")
        await browser.close()
    page_file.unlink()


asyncio.run(main())
