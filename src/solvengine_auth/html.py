"""Server-gerenderte Seiten ohne Framework. Jeder variable Wert läuft durch esc()."""

from html import escape

CSS = """
body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#f6f7f9;color:#1d2329}
main{max-width:30rem;margin:4rem auto;padding:2rem;background:#fff;border-radius:10px;
box-shadow:0 1px 4px rgba(0,0,0,.08)}
main.wide{max-width:64rem}
h1{font-size:1.35rem;margin:0 0 1rem}h2{font-size:1.1rem;margin:1.8rem 0 .6rem}
label{display:block;margin:.8rem 0 .2rem;font-weight:600}
input,select,textarea{font:inherit;padding:.5rem;border:1px solid #c8ced6;border-radius:6px;width:100%;box-sizing:border-box}
button,.btn{font:inherit;padding:.55rem 1rem;border:0;border-radius:6px;background:#1e3d52;color:#fff;cursor:pointer;
margin-top:.8rem;display:inline-block;text-decoration:none}
button.link{background:none;color:#1e3d52;padding:0;margin:0;text-decoration:underline}
button.small{padding:.25rem .6rem;margin:.1rem;font-size:.85rem}
.err{background:#fdecea;color:#8a1c12;padding:.6rem .8rem;border-radius:6px}
.ok{background:#e8f5ec;color:#16502a;padding:.6rem .8rem;border-radius:6px}
.muted{color:#5c6670;font-size:.9rem}.code{font-size:2rem;letter-spacing:.3rem;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:.92rem}td,th{text-align:left;padding:.35rem;border-bottom:1px solid #e3e6ea;
vertical-align:top}form.inline{display:inline}.or{margin:1.2rem 0;color:#5c6670;text-align:center}
nav.top{margin:-.5rem 0 1.2rem;padding-bottom:.6rem;border-bottom:1px solid #e3e6ea;font-size:.95rem}
nav.top .right{float:right}details{margin-top:1.2rem}summary{cursor:pointer}
"""


def esc(value) -> str:
    return escape("" if value is None else str(value), quote=True)


def page(title: str, body: str, app_name: str, nonce: str = "", wide: bool = False, script: str = "") -> str:
    js = f'<script nonce="{esc(nonce)}">{script}</script>' if script else ""
    cls = ' class="wide"' if wide else ""
    return (f'<!doctype html><html lang="de"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{esc(title)} – {esc(app_name)}</title><style>{CSS}</style></head>"
            f"<body><main{cls}>{body}</main>{js}</body></html>")


def hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{esc(name)}" value="{esc(value)}">'


def message(text: str, kind: str = "err") -> str:
    return f'<p class="{kind}">{esc(text)}</p>' if text else ""
