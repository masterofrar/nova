#!/usr/bin/env python3
"""Builds Nova's documentation website from README.md and docs/*.md.

    python3 tools/gen_site.py [OUT_DIR]        (default: site/)

Standard library only. The output is plain static HTML (one CSS file, one small
script for search and the theme switch), ready for GitHub Pages or any web server.
"""
import html, json, os, re, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "https://github.com/masterofrar/nova"
sys.path.insert(0, ROOT)

# README "## " sections -> pages. The first page also gets the text before the first section.
PAGES = [
    ("index.html", "Introduction", ["Requirements", "Install", "Quick start"]),
    ("projects.html", "Projects and packages", ["Projects, packages and formatting"]),
    ("editors.html", "Editors", ["Editors", "@docs/editors.md"]),
    ("debugging.html", "Debugging", ["@docs/debugging.md"]),
    ("tour.html", "Language tour", ["Language tour"]),
    ("platforms.html", "Platforms and CPUs", ["Platforms and CPUs"]),
    ("stdlib.html", "Standard library", ["Standard library"]),
    ("api.html", "API reference", ["@api"]),
    ("internals.html", "How it works", ["How it works"]),
    ("security.html", "Security review", ["@docs/security-review.md"]),
    ("roadmap.html", "Roadmap", ["Roadmap", "License"]),
]

KEYWORDS = set("""fun val var class interface object enum data sealed abstract open override
private protected internal public if else when while for in is as return break continue
throw try catch finally import package this super null true false where by get set init
constructor companion inline const async await spawn unsafe mut ref out typealias annotation
extern macro yield suspend lateinit operator infix vararg reified crossinline noinline
defer match shared weak""".split())
TYPES = set("""Int Int8 Int16 Int32 Int64 UInt UInt8 UInt16 UInt32 UInt64 Float Float32 Float64
Bool Char String Unit Nothing Any List Map Set Array Task Result Option Rc Arc Box Mutex
Channel Flow Sequence Slice""".split())


def slug(text):
    t = re.sub(r"<[^>]+>", "", text)
    t = html.unescape(t).lower()
    t = re.sub(r"[^\w\- ]", "", t)
    return t.strip().replace(" ", "-")


# ---------------------------------------------------------------- highlighting

_TOKEN = re.compile(r"""
    (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])')
  | (?P<annot>@[A-Za-z_]\w*)
  | (?P<number>\b0x[0-9A-Fa-f_]+\b|\b\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?[A-Za-z]*\b)
  | (?P<word>[A-Za-z_]\w*)
""", re.S | re.X)


def highlight_nova(code):
    out, pos = [], 0
    for m in _TOKEN.finditer(code):
        out.append(html.escape(code[pos:m.start()]))
        kind, text = m.lastgroup, m.group()
        cls = None
        if kind == "word":
            if text in KEYWORDS:
                cls = "k"
            elif text in TYPES or (text[0].isupper() and len(text) > 1):
                cls = "t"
        else:
            cls = {"comment": "c", "string": "s", "annot": "a", "number": "n"}[kind]
        out.append(f'<span class="{cls}">{html.escape(text)}</span>' if cls else html.escape(text))
        pos = m.end()
    out.append(html.escape(code[pos:]))
    return "".join(out)


def highlight_shell(code):
    lines = []
    for line in code.split("\n"):
        if line.lstrip().startswith("#"):
            lines.append(f'<span class="c">{html.escape(line)}</span>')
        else:
            lines.append(html.escape(line))
    return "\n".join(lines)


# ---------------------------------------------------------------- markdown

class Renderer:
    def __init__(self, link_fixer):
        self.fix_link = link_fixer
        self.headings = []        # (level, id, text)
        self.used_ids = set()

    def inline(self, text):
        codes = []

        def keep_code(m):
            codes.append(f"<code>{html.escape(m.group(2))}</code>")
            return f"\x00{len(codes) - 1}\x00"
        text = re.sub(r"(`+)(.+?)\1", keep_code, text)

        def autolink(m):
            codes.append(f'<a href="{html.escape(m.group(1))}" rel="noopener">{html.escape(m.group(1))}</a>')
            return f"\x00{len(codes) - 1}\x00"
        text = re.sub(r"<(https?://[^>\s]+)>", autolink, text)
        text = html.escape(text, quote=False)

        def img(m):
            return f'<img alt="{m.group(1)}" src="{self.fix_link(html.unescape(m.group(2)))}">'
        text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", img, text)

        def link(m):
            href = self.fix_link(html.unescape(m.group(2)))
            ext = ' rel="noopener"' if href.startswith("http") else ""
            return f'<a href="{html.escape(href)}"{ext}>{m.group(1)}</a>'
        text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)\s]+)\)", link, text)
        text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", text)
        text = re.sub(r"(?<![\w_])_(?!\s)(.+?)(?<!\s)_(?![\w_])", r"<em>\1</em>", text)
        return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], text)

    def heading(self, level, text):
        base = slug(text) or "section"
        hid, n = base, 1
        while hid in self.used_ids:
            n += 1
            hid = f"{base}-{n}"
        self.used_ids.add(hid)
        inner = self.inline(text)
        self.headings.append((level, hid, re.sub(r"<[^>]+>", "", inner)))
        return f'<h{level} id="{hid}">{inner}<a class="anchor" href="#{hid}" aria-label="Link to this section">#</a></h{level}>'

    def render(self, md):
        lines = md.split("\n")
        out, i = [], 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("```"):
                lang = line[3:].strip()
                j = i + 1
                body = []
                while j < len(lines) and not lines[j].startswith("```"):
                    body.append(lines[j])
                    j += 1
                code = "\n".join(body)
                if lang in ("kotlin", "nova", ""):
                    looks_nova = lang in ("kotlin", "nova") or re.search(r"\b(fun|val|class)\b", code)
                    hl = highlight_nova(code) if looks_nova else html.escape(code)
                elif lang in ("sh", "bash", "toml"):
                    hl = highlight_shell(code)
                else:
                    hl = html.escape(code)
                label = {"kotlin": "nova", "": "text"}.get(lang, lang)
                out.append(f'<div class="code"><button class="copy" type="button">Copy</button>'
                           f'<pre data-lang="{label}"><code>{hl}</code></pre></div>')
                i = j + 1
                continue
            m = re.match(r"(#{1,6}) +(.*)", line)
            if m:
                out.append(self.heading(len(m.group(1)), m.group(2).strip()))
                i += 1
                continue
            if re.match(r"^(-{3,}|\*{3,})\s*$", line):
                out.append("<hr>")
                i += 1
                continue
            if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|\s*$", lines[i + 1]):
                def cells(row):
                    row = row.strip().strip("|")
                    parts, cur, in_code = [], "", False
                    for ch in row:
                        if ch == "`":
                            in_code = not in_code
                        if ch == "|" and not in_code:
                            parts.append(cur)
                            cur = ""
                        else:
                            cur += ch
                    parts.append(cur)
                    return [p.strip() for p in parts]
                head = cells(line)
                rows = []
                j = i + 2
                while j < len(lines) and lines[j].startswith("|"):
                    rows.append(cells(lines[j]))
                    j += 1
                t = ['<div class="table"><table><thead><tr>']
                t += [f"<th>{self.inline(c)}</th>" for c in head]
                t.append("</tr></thead><tbody>")
                for r in rows:
                    t.append("<tr>" + "".join(f"<td>{self.inline(c)}</td>" for c in r) + "</tr>")
                t.append("</tbody></table></div>")
                out.append("".join(t))
                i = j
                continue
            if line.startswith(">"):
                j, quote = i, []
                while j < len(lines) and lines[j].startswith(">"):
                    quote.append(lines[j][1:].lstrip())
                    j += 1
                out.append(f"<blockquote>{self.render(chr(10).join(quote))}</blockquote>")
                i = j
                continue
            lm = re.match(r"^(\s*)([-*]|\d+\.) +(.*)", line)
            if lm:
                ordered = lm.group(2)[0].isdigit()
                items, j = [], i
                while j < len(lines):
                    im = re.match(r"^(\s*)([-*]|\d+\.) +(.*)", lines[j])
                    if im and (im.group(2)[0].isdigit()) == ordered:
                        items.append([im.group(3)])
                        j += 1
                    elif items and lines[j].startswith(("  ", "\t")) and lines[j].strip():
                        items[-1].append(lines[j].strip())
                        j += 1
                    else:
                        break
                tag = "ol" if ordered else "ul"
                start = ""
                if ordered and lm.group(2) != "1.":
                    start = f' start="{lm.group(2)[:-1]}"'
                out.append(f"<{tag}{start}>" + "".join(f"<li>{self.inline(' '.join(it))}</li>" for it in items) + f"</{tag}>")
                i = j
                continue
            if not line.strip():
                i += 1
                continue
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r"^(```|#{1,6} |\||>|\s*([-*]|\d+\.) )", lines[i]):
                para.append(lines[i].strip())
                i += 1
            if para:
                out.append(f"<p>{self.inline(' '.join(para))}</p>")
        return "\n".join(out)


# ---------------------------------------------------------------- site

def split_sections(md):
    """README -> (intro, {section title: markdown including its heading})."""
    parts = re.split(r"(?m)^(?=## )", md)
    intro = parts[0]
    sections = {}
    for p in parts[1:]:
        title = p.split("\n", 1)[0][3:].strip()
        sections[title] = p
    return intro, sections


def shift_headings(md, by):
    """Moves every heading (outside code fences) up or down `by` levels."""
    out, fence = [], False
    for line in md.split("\n"):
        if line.startswith("```"):
            fence = not fence
        m = None if fence else re.match(r"(#{1,6}) ", line)
        if m:
            level = max(1, min(6, len(m.group(1)) + by))
            line = "#" * level + line[len(m.group(1)):]
        out.append(line)
    return "\n".join(out)


MODULE_TITLES = {
    "sys": "Core", "os": "Files, processes and the OS", "time": "Time", "math": "Math",
    "data": "Data formats", "seq": "Sequences", "flow": "Flows", "reflect": "Reflection",
    "template": "Templates", "crypto": "Hashing and cryptography", "compress": "Compression",
    "net": "Networking and HTTP", "db": "Databases", "platform": "Platform and CPU",
    "delegate": "Delegates", "arena": "Arenas", "macro": "Code generators",
}


def api_reference(r):
    """The API reference page, from the same index the language server uses."""
    from compiler.stdindex import build_index
    std = build_index()
    by_mod = {}
    for name, t in std["types"].items():
        by_mod.setdefault(t["module"], []).append((name, t))
    order = [m for m in MODULE_TITLES if m in by_mod] + sorted(m for m in by_mod if m not in MODULE_TITLES)
    out = [r.heading(1, "API reference"),
           "<p>Every type and function in Nova's standard library, generated from the library's own "
           "declarations (the same list the editor's completion uses). Nothing needs importing. "
           "For an overview with examples, see the <a href=\"stdlib.html\">standard library</a> page.</p>"]

    def sig_block(lines):
        return '<div class="code"><pre data-lang="nova"><code>' + "\n".join(
            highlight_nova(x) for x in lines) + "</code></pre></div>"

    out.append(r.heading(2, "Global functions"))
    fns = sorted(std["functions"], key=lambda f: f["name"])
    out.append('<div class="code"><pre data-lang="nova"><code>' + "\n".join(
        f'<span id="fn-{html.escape(f["name"])}">{highlight_nova(f["sig"])}</span>' for f in fns) + "</code></pre></div>")
    r.used_ids.update("fn-" + f["name"] for f in fns)
    for mod in order:
        out.append(r.heading(2, f"{MODULE_TITLES.get(mod, mod)} `std.{mod}`"))
        for name, t in sorted(by_mod[mod]):
            r.used_ids.add(name)
            r.headings.append((4, name, name))
            lines = []
            if t.get("ctor"):
                lines.append(f"{t['kind']} {t['ctor']}")
            # an object's functions are called on its name: Fs.readText(...)
            prefix = f"{name}." if t["kind"] == "object" else ""
            for m in t["statics"]:
                lines.append(re.sub(r"^(fun|val|var) ", lambda k: f"{k.group(1)} {name}.", m["sig"]) if not prefix
                             else re.sub(r"^(fun|val|var) ", lambda k: f"{k.group(1)} {prefix}", m["sig"]))
            lines += [m["sig"] for m in t["members"]]
            head = f'<h3 id="{html.escape(name)}"><code>{html.escape(name)}</code> <small>{t["kind"]}</small>' \
                   f'<a class="anchor" href="#{html.escape(name)}" aria-label="Link to {html.escape(name)}">#</a></h3>'
            out.append(head + (sig_block(lines) if lines else "<p>No public members.</p>"))
    ext = {}
    for e in std["extensions"]:
        ext.setdefault(e["receiver"], []).append(e["sig"])
    if ext:
        out.append(r.heading(2, "Extensions on built-in types"))
        for recv in sorted(ext):
            out.append(f"<h3><code>{html.escape(recv)}</code></h3>" + sig_block(sorted(set(ext[recv]))))
    return "\n".join(out)


def collect_anchor_pages(sections, pages):
    """Every heading id in the README -> the page it lands on, for cross-page links."""
    where = {}
    for fname, _, wanted in pages:
        for name in wanted:
            body = sections.get(name, "")
            for m in re.finditer(r"(?m)^#{1,6} +(.*)", body):
                where.setdefault(slug(m.group(1)), fname)
    return where


CSS = r"""
:root{--bg:#fbfbfd;--fg:#1d1d24;--muted:#5d6070;--line:#e3e4ea;--side:#f3f4f8;--accent:#5b4bd6;
--code-bg:#f4f4f8;--k:#7c3aed;--t:#0e7490;--s:#15803d;--c:#7a7f8f;--n:#b45309;--a:#be185d}
[data-theme=dark]{--bg:#14151b;--fg:#e6e6ec;--muted:#9a9db0;--line:#2a2c37;--side:#1a1b23;--accent:#a99cff;
--code-bg:#1c1d26;--k:#c4a5ff;--t:#67d3e8;--s:#86d993;--c:#7d8296;--n:#f0b36b;--a:#f38bbd}
*{box-sizing:border-box}
html{scroll-padding-top:72px}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:16px;height:56px;padding:0 20px;
background:color-mix(in srgb,var(--bg) 92%,transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
header .brand{font-weight:700;font-size:18px;color:var(--fg);letter-spacing:-.01em}
header .brand span{color:var(--accent)}
header .ver{color:var(--muted);font-size:13px}
header .grow{flex:1}
#search{width:min(320px,40vw);padding:7px 11px;border:1px solid var(--line);border-radius:8px;background:var(--side);color:var(--fg);font:inherit;font-size:14px}
#results{position:absolute;top:50px;right:110px;width:min(420px,90vw);max-height:60vh;overflow:auto;background:var(--bg);
border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 30px rgba(0,0,0,.15);display:none}
#results a{display:block;padding:8px 12px;color:var(--fg);border-bottom:1px solid var(--line)}
#results a small{display:block;color:var(--muted)}
#results a:hover,#results a.sel{background:var(--side);text-decoration:none}
header button,header .gh{display:inline-flex;align-items:center;border:1px solid var(--line);background:var(--side);color:var(--fg);border-radius:8px;padding:6px 10px;font:inherit;font-size:14px;cursor:pointer}
#menu{display:none}
.wrap{display:grid;grid-template-columns:250px minmax(0,1fr) 220px;max-width:1400px;margin:0 auto}
nav.side{position:sticky;top:56px;height:calc(100vh - 56px);overflow:auto;padding:20px 12px;border-right:1px solid var(--line)}
nav.side a{display:block;padding:5px 10px;border-radius:6px;color:var(--fg);font-size:15px}
nav.side a.on{background:var(--side);color:var(--accent);font-weight:600}
nav.toc{position:sticky;top:56px;height:calc(100vh - 56px);overflow:auto;padding:24px 16px;font-size:13.5px}
nav.toc b{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px}
nav.toc a{display:block;padding:3px 0;color:var(--muted)}nav.toc a.l3{padding-left:12px}nav.toc a.on{color:var(--accent)}
main{padding:28px 44px 80px;min-width:0}
main h1{font-size:2.2em;letter-spacing:-.02em;margin:.2em 0 .5em}
main h2{font-size:1.55em;margin:2em 0 .6em;padding-top:.3em;border-top:1px solid var(--line)}
main h3{font-size:1.2em;margin:1.8em 0 .5em}main h3 small{color:var(--muted);font-weight:400;font-size:.7em;margin-left:6px}main h4{margin:1.5em 0 .4em}
h1 .anchor,h2 .anchor,h3 .anchor,h4 .anchor{margin-left:8px;color:var(--line);font-weight:400;opacity:0}
h1:hover .anchor,h2:hover .anchor,h3:hover .anchor,h4:hover .anchor{opacity:1;color:var(--muted)}
code{font:0.88em/1.5 ui-monospace,"SF Mono","Cascadia Code",Menlo,Consolas,monospace;background:var(--code-bg);padding:.1em .35em;border-radius:5px}
.code{position:relative;margin:1em 0}
pre{margin:0;padding:14px 16px;overflow:auto;background:var(--code-bg);border:1px solid var(--line);border-radius:10px}
pre code{background:none;padding:0;font-size:13.5px}
.copy{position:absolute;top:5px;right:6px;font-size:11px;padding:2px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--muted);cursor:pointer;opacity:0;transition:opacity .15s}
.code:hover .copy,.copy:focus{opacity:1}@media (hover:none){.copy{opacity:.8}}
.k{color:var(--k)}.t{color:var(--t)}.s{color:var(--s)}.c{color:var(--c);font-style:italic}.n{color:var(--n)}.a{color:var(--a)}
.table{overflow:auto;margin:1em 0}
table{border-collapse:collapse;font-size:14.5px;width:100%}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}
th{background:var(--side)}
blockquote{margin:1em 0;padding:.2em 1em;border-left:3px solid var(--accent);color:var(--muted)}
hr{border:0;border-top:1px solid var(--line);margin:2em 0}
.pager{display:flex;justify-content:space-between;gap:12px;margin-top:60px;padding-top:20px;border-top:1px solid var(--line)}
.pager a{flex:1;padding:12px 16px;border:1px solid var(--line);border-radius:10px;color:var(--fg)}
.pager a small{display:block;color:var(--muted)}.pager a.next{text-align:right}
footer{color:var(--muted);font-size:13px;margin-top:40px}
@media (max-width:1100px){.wrap{grid-template-columns:230px minmax(0,1fr)}nav.toc{display:none}}
@media (max-width:760px){.wrap{display:block}#menu{display:inline-block}
nav.side{display:none;position:fixed;inset:56px 0 0 0;height:auto;background:var(--bg);z-index:4}
body.menu nav.side{display:block}main{padding:20px 18px 60px}#results{right:10px}header .ver,header .gh{display:none}}
"""

JS = r"""
(function(){
var root=document.documentElement;
try{var th=localStorage.getItem('nova-theme');if(th)root.dataset.theme=th;}catch(e){}
if(!root.dataset.theme&&matchMedia('(prefers-color-scheme: dark)').matches)root.dataset.theme='dark';
document.getElementById('theme').onclick=function(){
 root.dataset.theme=root.dataset.theme==='dark'?'light':'dark';
 try{localStorage.setItem('nova-theme',root.dataset.theme);}catch(e){}};
document.getElementById('menu').onclick=function(){document.body.classList.toggle('menu');};
document.querySelectorAll('.copy').forEach(function(b){b.onclick=function(){
 var t=b.parentNode.querySelector('code').innerText;
 navigator.clipboard.writeText(t).then(function(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy';},1200);});};});
var box=document.getElementById('search'),res=document.getElementById('results'),sel=-1;
function show(q){q=q.trim().toLowerCase();res.innerHTML='';sel=-1;
 if(!q){res.style.display='none';return;}
 var words=q.split(/\s+/),hits=[];
 for(var i=0;i<NOVA_INDEX.length;i++){var e=NOVA_INDEX[i],h=(e[0]+' '+e[3]).toLowerCase(),ok=true;
  for(var w=0;w<words.length;w++)if(h.indexOf(words[w])<0){ok=false;break;}
  if(ok)hits.push(e);if(hits.length>=30)break;}
 if(!hits.length){res.innerHTML='<a><small>No matches</small></a>';}
 hits.forEach(function(e){var a=document.createElement('a');a.href=e[1];a.textContent=e[0];
  var s=document.createElement('small');s.textContent=e[2];a.appendChild(s);res.appendChild(a);});
 res.style.display='block';}
box.addEventListener('input',function(){show(box.value);});
box.addEventListener('keydown',function(ev){var links=res.querySelectorAll('a[href]');
 if(ev.key==='ArrowDown'||ev.key==='ArrowUp'){ev.preventDefault();if(!links.length)return;
  if(sel>=0)links[sel].classList.remove('sel');
  sel=(sel+(ev.key==='ArrowDown'?1:links.length-1))%links.length;links[sel].classList.add('sel');links[sel].scrollIntoView({block:'nearest'});}
 else if(ev.key==='Enter'){var l=links[sel>=0?sel:0];if(l)location.href=l.href;}
 else if(ev.key==='Escape'){box.value='';show('');box.blur();}});
document.addEventListener('keydown',function(ev){if(ev.key==='/'&&document.activeElement!==box){ev.preventDefault();box.focus();}});
document.addEventListener('click',function(ev){if(!res.contains(ev.target)&&ev.target!==box)res.style.display='none';});
var toc=document.querySelectorAll('nav.toc a');
if(toc.length&&'IntersectionObserver' in window){var map={};toc.forEach(function(a){map[a.getAttribute('href').slice(1)]=a;});
 var io=new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){
  toc.forEach(function(a){a.classList.remove('on');});var a=map[e.target.id];if(a)a.classList.add('on');}});},{rootMargin:'-60px 0px -70% 0px'});
 document.querySelectorAll('main h2[id],main h3[id]').forEach(function(h){io.observe(h);});}
})();
"""


def page_html(title, fname, body, headings, pages, version, prev_next):
    side = "".join(f'<a href="{f}"{" class=on" if f == fname else ""}>{html.escape(t)}</a>' for f, t, _ in pages)
    toc_items = [(lvl, hid, txt) for lvl, hid, txt in headings if lvl in (2, 3)]
    toc = ""
    if len(toc_items) > 1:
        toc = "<b>On this page</b>" + "".join(
            f'<a class="l{lvl}" href="#{hid}">{html.escape(txt)}</a>' for lvl, hid, txt in toc_items)
    prev, nxt = prev_next
    pager = '<div class="pager">'
    pager += f'<a href="{prev[0]}"><small>Previous</small>{html.escape(prev[1])}</a>' if prev else "<span></span>"
    pager += f'<a class="next" href="{nxt[0]}"><small>Next</small>{html.escape(nxt[1])}</a>' if nxt else "<span></span>"
    pager += "</div>"
    page_title = "Nova" if fname == "index.html" else f"{title} · Nova"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(page_title)}</title>
<meta name="description" content="Nova: a systems programming language with Kotlin-style syntax, Rust-style memory safety and native speed.">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%235b4bd6'/%3E%3Cpath d='M9 23V9l14 14V9' stroke='white' stroke-width='3' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<link rel="stylesheet" href="style.css">
</head>
<body>
<header>
<button id="menu" type="button" aria-label="Menu">☰</button>
<a class="brand" href="index.html"><span>N</span>ova</a><span class="ver">v{version}</span>
<span class="grow"></span>
<input id="search" type="search" placeholder="Search the docs  ( / )" autocomplete="off" aria-label="Search">
<div id="results"></div>
<button id="theme" type="button" aria-label="Switch light and dark"><svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 1.5a6.5 6.5 0 0 1 0 13z" fill="currentColor"/></svg></button>
<a class="gh" href="{REPO}" rel="noopener">GitHub</a>
</header>
<div class="wrap">
<nav class="side">{side}</nav>
<main>
{body}
{pager}
<footer>Nova v{version} · MIT licence · <a href="{REPO}">source on GitHub</a> · <a href="{REPO}/edit/main/README.md">edit this page</a></footer>
</main>
<nav class="toc">{toc}</nav>
</div>
<script src="search-index.js"></script>
<script src="site.js"></script>
</body>
</html>
"""


def build(out_dir):
    from compiler.driver import VERSION
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    intro, sections = split_sections(readme)
    anchor_page = collect_anchor_pages(sections, PAGES)
    md_pages = {"docs/editors.md": "editors.html", "docs/debugging.md": "debugging.html", "docs/security-review.md": "security.html", "README.md": "index.html"}

    def fixer_for(base_dir):
        def fix(href):
            if re.match(r"^[a-z]+:", href):
                return href
            if href.startswith("#"):
                target = anchor_page.get(href[1:])
                return f"{target}{href}" if target else href
            path = os.path.normpath(os.path.join(base_dir, href.split("#")[0])).replace(os.sep, "/")
            frag = "#" + href.split("#", 1)[1] if "#" in href else ""
            if path in md_pages:
                return md_pages[path] + frag
            kind = "tree" if os.path.isdir(os.path.join(ROOT, path)) else "blob"
            return f"{REPO}/{kind}/main/{path}{frag}"
        return fix

    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)
    index = []
    for n, (fname, title, wanted) in enumerate(PAGES):
        r = Renderer(fixer_for(""))
        chunks = []
        if fname == "index.html":
            # drop the CI badge line: it is for GitHub readers
            text = re.sub(r"(?m)^\[!\[CI\].*\n", "", intro)
            chunks.append(r.render(text))
        for name in wanted:
            if name == "@api":
                chunks.append(api_reference(r))
                continue
            if name.startswith("@"):
                path = name[1:]
                md = open(os.path.join(ROOT, path), encoding="utf-8").read()
                r.fix_link = fixer_for(os.path.dirname(path))
                # the docs file's own title becomes a section of this page
                if name != wanted[0]:
                    md = shift_headings(md, +1)      # a section of the page, under its title
                chunks.append(r.render(md))
                r.fix_link = fixer_for("")
                continue
            md = sections.get(name)
            if md is None:
                raise SystemExit(f"gen_site: README has no section '## {name}'")
            if name == wanted[0] and fname != "index.html":
                md = shift_headings(md, -1)      # the page's main section: ## -> #, ### -> ##
            chunks.append(r.render(md))
        body = "\n".join(chunks)
        prev = PAGES[n - 1][:2] if n > 0 else None
        nxt = PAGES[n + 1][:2] if n + 1 < len(PAGES) else None
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as f:
            f.write(page_html(title, fname, body, r.headings, PAGES, VERSION, (prev, nxt)))
        index.append([title, fname, "page", ""])
        for lvl, hid, txt in r.headings:
            if lvl >= 2:
                index.append([txt, f"{fname}#{hid}", title, ""])
    # std types and members: "HttpServer" or "sha256" finds the API reference
    from compiler.stdindex import build_index
    std = build_index()
    for name, t in std["types"].items():
        members = " ".join(m["name"] for m in t["members"] + t["statics"])
        index.append([name, f"api.html#{name}", f"std.{t['module']} {t['kind']}", members])
    for f in std["functions"]:
        index.append([f["name"] + "()", f"api.html#fn-{f['name']}", "global function", ""])
    with open(os.path.join(out_dir, "style.css"), "w", encoding="utf-8") as f:
        f.write(CSS.strip() + "\n")
    with open(os.path.join(out_dir, "site.js"), "w", encoding="utf-8") as f:
        f.write(JS.strip() + "\n")
    with open(os.path.join(out_dir, "search-index.js"), "w", encoding="utf-8") as f:
        f.write("var NOVA_INDEX=" + json.dumps(index, ensure_ascii=False, separators=(",", ":")) + ";\n")
    with open(os.path.join(out_dir, ".nojekyll"), "w") as f:
        f.write("")
    with open(os.path.join(out_dir, "404.html"), "w", encoding="utf-8") as f:
        f.write(page_html("Not found", "404.html",
                          '<h1>Page not found</h1><p>That page doesn\'t exist. Try the search box, or go back to the '
                          '<a href="index.html">introduction</a>.</p>', [], PAGES, VERSION, (None, None)))
    return check(out_dir)


def check(out_dir):
    """Every internal link must point at a page that exists and an id on it."""
    ids, links = {}, []
    for fname in os.listdir(out_dir):
        if not fname.endswith(".html"):
            continue
        text = open(os.path.join(out_dir, fname), encoding="utf-8").read()
        ids[fname] = set(re.findall(r'\sid="([^"]+)"', text))
        for href in re.findall(r'href="([^"]+)"', text):
            if not re.match(r"^[a-z]+:", href) and not href.endswith(".css"):
                links.append((fname, html.unescape(href)))
    bad = []
    for src, href in links:
        page, _, frag = href.partition("#")
        page = page or src
        if page not in ids or (frag and frag not in ids[page]):
            bad.append(f"{src}: {href}")
    return bad


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "site")
    bad = build(out)
    if bad:
        print("broken links:\n  " + "\n  ".join(sorted(set(bad))), file=sys.stderr)
        sys.exit(1)
    print(f"site written to {out}")
