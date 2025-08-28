from html import escape

def to_html(data: dict) -> str:
    # Simple, dependency-free HTML
    md = __import__("src.reporting.markdown_report".replace("/", ".").replace("\\\\","."), fromlist=["to_markdown"])
    md_text = md.to_markdown(data)
    # very naive md->html (headers, lists, bold, italics)
    lines = []
    for ln in md_text.splitlines():
        if ln.startswith("### "):
            lines.append(f"<h3>{escape(ln[4:])}</h3>")
        elif ln.startswith("## "):
            lines.append(f"<h2>{escape(ln[3:])}</h2>")
        elif ln.startswith("# "):
            lines.append(f"<h1>{escape(ln[2:])}</h1>")
        elif ln.startswith("- "):
            lines.append(f"<li>{escape(ln[2:])}</li>")
        elif ln.strip() == "":
            lines.append("<br/>")
        else:
            lines.append(f"<p>{escape(ln)}</p>")
    body = "\\n".join(lines).replace("</li><br/>", "</li>")
    return f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebSec Scanner Report</title>
<style>
body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; line-height: 1.5; }}
h1, h2, h3 {{ margin-top: 1.2em; }}
li {{ margin-left: 1em; }}
code, pre {{ background: #f6f8fa; padding: .2em .4em; border-radius: .3em; }}
.container {{ max-width: 900px; margin: auto; }}
.card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 1rem 1.2rem; box-shadow: 0 1px 2px rgba(0,0,0,.03);}}
</style>
<body>
<div class="container card">
{body}
</div>
</body>
</html>"""
