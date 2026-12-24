"""Building blocks of migration-report.html.

Every block function returns an HTML string. Text is escaped here and nowhere
else, so the content modules never build markup themselves.

Two kinds of text:
  str        converter text: `code` and **bold** are rendered
  Data(str)  values from the user's configuration: shown exactly as they are
"""
import html
import re


class Data(str):
    """A value from the configuration (rule name, expression, host)."""


class Mono(Data):
    """Data shown in a fixed-width font."""


class Html(str):
    """Markup that a block function already built."""


def esc(value):
    return html.escape(str(value), quote=True)


def inline(value):
    if isinstance(value, Html):
        return value
    if isinstance(value, Mono):
        return f"<code>{esc(value)}</code>"
    if isinstance(value, Data):
        return esc(value)
    out = []
    for i, part in enumerate(re.split(r"`([^`]+)`", str(value))):
        out.append(f"<code>{esc(part)}</code>" if i % 2 else
                   re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", esc(part)))
    return "".join(out)


def heading(level, text, anchor=None):
    ident = f' id="{esc(anchor)}"' if anchor else ""
    return Html(f"<h{level}{ident}>{inline(text)}</h{level}>\n")


def para(text):
    return Html(f"<p>{inline(text)}</p>\n")


def items(entries, ordered=False):
    tag = "ol" if ordered else "ul"
    return Html(f"<{tag}>" + "".join(f"<li>{inline(e)}</li>" for e in entries) + f"</{tag}>\n")


def code(text):
    return Html(f"<pre><code>{esc(text.strip(chr(10)))}</code></pre>\n")


def table(headers, rows):
    head = "".join(f'<th scope="col">{inline(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in row) + "</tr>\n" for row in rows)
    return Html(f'<div class="table"><table><thead><tr>{head}</tr></thead>\n<tbody>{body}</tbody></table></div>\n')


def details(summary, *blocks):
    return Html(f"<details><summary>{inline(summary)}</summary>\n{''.join(blocks)}</details>\n")


def note(kind, *blocks):
    """kind: stop (do not deploy), act (do this first) or info."""
    return Html(f'<div class="note {kind}">{"".join(blocks)}</div>\n')


LONG_TABLE = 12


def collapsed(what, rows, built):
    """A block of the appendix that starts closed."""
    return details(f"Show {len(rows)} {what if len(rows) != 1 else what.rstrip('s')}", built)


def long_table(headers, rows, what):
    """A table that starts collapsed once it has more than LONG_TABLE rows."""
    built = table(headers, rows)
    return details(f"Show all {len(rows)} {what}", built) if len(rows) > LONG_TABLE else built


def names(values, limit=3):
    """A cell with a list of names: short lists inline, long ones collapsed."""
    values = [Data(v) for v in values]
    if len(values) <= limit:
        return Html("<br>".join(inline(v) for v in values))
    return details(f"{len(values)}", Html("<br>".join(inline(v) for v in values)))


CSS = """
:root{--ivory:#FAF9F5;--slate:#141413;--clay:#D97757;--link:#B2532F;--olive:#788C5D;--rust:#B04A3F;
--gray-100:#F0EEE6;--gray-300:#D1CFC5;--gray-500:#73726B;--gray-700:#3D3D3A;--white:#FFFFFF;
--serif:ui-serif,Georgia,"Times New Roman","Songti SC",serif;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Hiragino Sans","Microsoft YaHei",sans-serif;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
--radius:12px;--border:1.5px solid var(--gray-300)}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{background:var(--ivory);color:var(--gray-700);font:15px/1.7 var(--sans);-webkit-font-smoothing:antialiased;
padding:56px 24px 120px}
.page{max-width:1240px;margin:0 auto;display:grid;grid-template-columns:210px minmax(0,1fr);gap:52px}

nav{position:sticky;top:32px;align-self:start;font-size:13px;line-height:1.5;max-height:calc(100vh - 64px);overflow-y:auto}
nav .label{font:10px var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--gray-500);margin-bottom:12px}
nav a{display:block;padding:5px 0 5px 12px;border:0;border-left:2px solid var(--gray-300);color:var(--gray-700);
transition:border-color .15s,color .15s}
nav a:hover,nav a:focus-visible{color:var(--slate);border-color:var(--clay)}
nav a.l2{padding-left:24px;font-size:12px;color:var(--gray-500)}

h1{font:500 36px/1.2 var(--serif);letter-spacing:-.015em;color:var(--slate);margin-bottom:10px;overflow-wrap:anywhere}
h2{font:500 25px/1.3 var(--serif);letter-spacing:-.01em;color:var(--slate);margin:64px 0 18px;scroll-margin-top:24px}
h2::after{content:"";display:block;width:40px;height:2px;background:var(--clay);margin-top:10px;border-radius:1px}
h3{font-size:16px;font-weight:600;color:var(--slate);margin:36px 0 10px;scroll-margin-top:24px}
h4{font-size:15px;font-weight:600;color:var(--slate);margin:24px 0 8px}
p{margin-bottom:14px;max-width:720px}
ul,ol{padding-left:22px;margin-bottom:14px;max-width:720px}
li{margin-bottom:7px}
li::marker{color:var(--clay)}
strong{color:var(--slate);font-weight:600}
a{color:var(--link);text-decoration:none;border-bottom:1px dotted var(--link)}
a:hover{color:var(--slate);border-bottom-color:var(--slate)}
.meta{color:var(--gray-500);font-size:14px;margin-bottom:28px}

code{font-family:var(--mono);font-size:13px;background:var(--gray-100);color:var(--slate);padding:2px 6px;
border-radius:4px;overflow-wrap:anywhere;-webkit-box-decoration-break:clone;box-decoration-break:clone}
pre{background:var(--white);border:var(--border);border-radius:var(--radius);padding:18px 22px;margin:16px 0;
overflow-x:auto;font:13px/1.65 var(--mono)}
pre code{background:none;padding:0;border-radius:0;overflow-wrap:normal}

.table{background:var(--white);border:var(--border);border-radius:var(--radius);overflow-x:auto;margin:18px 0}
table{width:100%;border-collapse:collapse;font-size:14px;line-height:1.6}
th,td{text-align:left;vertical-align:top;padding:12px 16px;border-bottom:1px solid var(--gray-100)}
th{background:var(--gray-100);color:var(--gray-500);font-size:11px;font-weight:600;text-transform:uppercase;
letter-spacing:.06em;white-space:nowrap;border-bottom:1px solid var(--gray-300)}
td{overflow-wrap:anywhere;min-width:8ch}
td:first-child{color:var(--slate);font-weight:500}
td code{font-size:12.5px}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--ivory)}

details{margin:14px 0}
summary{cursor:pointer;color:var(--link);font-weight:500;font-size:14px;width:fit-content}
summary:hover{color:var(--slate)}
summary::marker{color:var(--clay)}
td details{margin:0}
td details[open]>summary{margin-bottom:6px}

.lanes{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;margin-bottom:22px}
.lane{background:var(--white);border:var(--border);border-left:4px solid var(--c);border-radius:var(--radius);
padding:20px 22px 18px}
.lane span{color:var(--gray-500);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.lane b{display:block;font:500 26px/1.25 var(--serif);color:var(--slate);margin:6px 0 8px}
.lane p{margin:0;font-size:14px}
.lane p span{font:12px var(--mono);text-transform:none;letter-spacing:0;display:block;margin-top:10px}
.stop{--c:var(--rust)}.act{--c:var(--clay)}.ok{--c:var(--olive)}.info{--c:var(--gray-500)}
.note{background:var(--white);border:var(--border);border-left:4px solid var(--c);border-radius:var(--radius);
padding:18px 22px;margin:18px 0}
.note>:first-child{margin-top:0}.note>:last-child{margin-bottom:0}
.note .table{margin:12px 0}

:focus-visible{outline:2px solid var(--clay);outline-offset:3px;border-radius:2px}
@media (max-width:920px){body{padding:32px 16px 72px}.page{grid-template-columns:minmax(0,1fr)}nav{display:none}h1{font-size:29px}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
@media print{body{padding:0;background:none}.page{display:block}nav{display:none}pre{white-space:pre-wrap}}
"""


CLASS_L2 = ' class="l2"'


def page(title, body):
    """The contents list comes from the headings that have an anchor."""
    links = "".join(f'<a href="#{anchor}"{CLASS_L2 if level == "3" else ""}>{text}</a>'
                    for level, anchor, text in re.findall(r'<h([23]) id="([^"]+)">(.*?)</h', body))
    return (f'<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">\n'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">\n'
            f'<title>{esc(title)}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<div class="page">\n'
            f'<nav aria-label="Contents"><div class="label">Contents</div>{links}</nav>\n<main>\n{body}</main>\n</div>\n</body>\n</html>\n')
