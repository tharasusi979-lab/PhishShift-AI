import re
P = "app/app.py"
s = open(P, encoding="utf-8-sig").read()

ICONS = '''format_func=lambda x: ":material/" + {"Dashboard": "bar_chart", "URL Scanner": "search",
            "QR Scanner": "qr_code_2", "Email Scanner": "mail", "Domain Checker": "language",
            "Threat Intelligence": "security", "Batch Scanner": "folder", "Model Comparison": "settings",
            "Scan History": "history", "PDF Reports": "description"}[x] + ": " + x,
        label_visibility="collapsed"'''

LOGO = ('<div style="width:56px;height:62px;margin:0 auto 6px;background:linear-gradient(135deg,#0877ff,#00d8f4);'
        'clip-path:polygon(50% 0,100% 16%,94% 68%,50% 100%,6% 68%,0 16%);display:flex;align-items:center;'
        'justify-content:center;font-size:30px;font-weight:900;color:#fff;">P</div>')

a = b = 0
if ":material/" not in s:
    s, a = re.subn(r'label_visibility="collapsed"(?=\s*\)\s*st\.markdown\("---"\))', lambda m: ICONS, s, count=1)
    s, b = re.subn(r'<div style="font-size:42px;">[^<]*</div>', lambda m: LOGO, s, count=1)
open(P, "w", encoding="utf-8").write(s)
print("menu icons:", a, " logo:", b)
