import re, shutil
P = "app/app.py"
s = open(P, encoding="utf-8-sig").read()

CSS = '''st.markdown("""
<style>
.stApp { background:#eef3fc; color:#102144; }
[data-testid="stHeader"] { background:transparent; }
[data-testid="stMain"] :is(h1,h2,h3,p,label,li) { color:#102144; }
[data-testid="stSidebar"] { background:linear-gradient(180deg,#071d42,#092956); }
[data-testid="stSidebar"] * { color:#fff !important; }
.hero { background:linear-gradient(110deg,#061b3d,#075c91); border-radius:16px; padding:12px 22px; }
.hero div { color:#fff; font-size:13px; }
.hero div:nth-child(2) { font-size:26px !important; }
.card { background:#fff; border-radius:14px; padding:8px 14px; box-shadow:0 5px 16px #1b396614; }
.card div[style*="30px"] { font-size:22px !important; }
.card div[style*="120px"] { width:86px !important; height:86px !important; }
div.stButton > button { background:linear-gradient(100deg,#075bea,#08b8e9); border:0; border-radius:10px; }
div.stButton > button p, div.stDownloadButton > button p { color:#fff; }
div.stDownloadButton > button { background:#075bea; }
input, textarea { background:#fff !important; color:#102144 !important; }
[data-testid="stMetric"] { background:#fff; border-radius:12px; padding:4px 12px; }
[data-testid="stMetric"] * { color:#102144; }
[data-testid="stMetricValue"] { font-size:22px !important; }
[data-testid="stSidebar"] [role="radiogroup"] label > div:not(:has(p)),
[data-testid="stSidebar"] [role="radiogroup"] label > div > div:not(:has(p)):not([data-testid="stMarkdownContainer"]) { display:none !important; }
[data-testid="stSidebar"] .stElementContainer:has(.stRadio), [data-testid="stSidebar"] .stRadio,
[data-testid="stSidebar"] [role="radiogroup"], [data-testid="stSidebar"] [role="radiogroup"] div:has(> label),
[data-testid="stSidebar"] [role="radiogroup"] label { width:100% !important; }
[data-testid="stSidebar"] [role="radiogroup"] { gap:3px !important; align-items:stretch; }
[data-testid="stSidebar"] [role="radiogroup"] label { margin:0 !important; padding:5px 12px !important; border-radius:10px; background:rgba(255,255,255,0.08) !important; }
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) { background:#dbe9ff !important; }
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) p { color:#0b2b58 !important; font-weight:700; }
.block-container { padding:2.6rem 2rem 0.5rem !important; max-width:100% !important; }
[data-testid="stMain"] [data-testid="stVerticalBlock"] { gap:0.85rem !important; }
[data-testid="stMarkdownContainer"] { margin-bottom:0 !important; }
[data-testid="stMain"] h3 { font-size:18px !important; padding:4px 0 !important; }
[data-testid="stAlert"] > div { padding:8px 12px !important; }
[data-testid="stElementContainer"]:has(small), [data-testid="stMain"] [data-testid="stElementContainer"]:has(hr) { display:none; }
[data-testid="stSidebarHeader"] { height:1.5rem !important; min-height:0 !important; padding:4px !important; margin:0 !important; }
[data-testid="stSidebar"] [data-testid="stVerticalBlock"] { gap:0.55rem !important; }
[data-testid="stSidebar"] div[style*="padding:20px"] { padding:0 !important; }
[data-testid="stSidebar"] h2 { color:#fff !important; font-size:20px !important; padding:0 !important; }
[data-testid="stSidebar"] hr { margin:4px 0 !important; }
[data-testid="stSidebar"] h3 { font-size:14px !important; padding:0 !important; }
</style>
""", unsafe_allow_html=True)'''

ICONS = '''format_func=lambda x: ":material/" + {"Dashboard": "bar_chart", "URL Scanner": "search",
            "QR Scanner": "qr_code_2", "Email Scanner": "mail", "Domain Checker": "language",
            "Threat Intelligence": "security", "Batch Scanner": "folder", "Model Comparison": "settings",
            "Scan History": "history", "PDF Reports": "description"}[x] + ": " + x,
        label_visibility="collapsed"'''

LOGO = ('<div style="width:56px;height:62px;margin:0 auto 6px;background:linear-gradient(135deg,#0877ff,#00d8f4);'
        'clip-path:polygon(50% 0,100% 16%,94% 68%,50% 100%,6% 68%,0 16%);display:flex;align-items:center;'
        'justify-content:center;font-size:30px;font-weight:900;color:#fff;">P</div>')

DASH = '''if page == "Dashboard":

    st.markdown('<div class="hero"><div style="color:#12d9f4;font-weight:800;letter-spacing:2px;">ADVANCED CYBER DEFENSE</div>'
                '<div style="font-size:44px;font-weight:850;line-height:1.1;">Protect Your<br>Digital World</div>'
                '<div>Intelligent phishing detection and AI-powered cybersecurity monitoring.</div></div>',
                unsafe_allow_html=True)
    cards = st.container()
    left, right = st.columns(2)

    with left:
        st.subheader("Quick URL Scan")
        quick_url = st.text_input("Enter website URL", placeholder="https://example.com")
        if st.button("Scan URL", key="dashboard_scan"):
            if quick_url.strip():
                result, risk, features = scan_url(quick_url)
                if "Phishing" in result:
                    st.error(result)
                elif "Legitimate" in result:
                    st.success(result)
                else:
                    st.warning(result)
                st.metric("Risk Score", f"{risk}%")
            else:
                st.warning("Enter a URL.")

    history = get_history()
    total = len(history)
    phishing = int(history["result"].str.contains("Phishing", na=False).sum()) if total else 0
    legitimate = int(history["result"].str.contains("Legitimate", na=False).sum()) if total else 0
    average_risk = round(float(history["risk"].mean()), 2) if total else 0

    with left:
        if total:
            st.subheader("Risk Distribution")
            st.line_chart(history["risk"].iloc[::-1].reset_index(drop=True), height=130)

    with cards:
        items = [("Total Scans", total, "#1666e8"), ("Phishing Detected", phishing, "#f04d57"),
                 ("Legitimate", legitimate, "#0bbd91"), ("Average Risk", f"{average_risk}%", "#8b4de8")]
        for col, (label, value, color) in zip(st.columns(4), items):
            col.markdown(f'<div class="card" style="border-left:6px solid {color};">{label}'
                         f'<div style="font-size:30px;font-weight:850;">{value}</div></div>',
                         unsafe_allow_html=True)

    with right:
        st.subheader("Threat Overview")
        bad = round(phishing / total * 100) if total else 0
        good = round(legitimate / total * 100) if total else 0
        st.markdown(f'<div class="card" style="display:flex;gap:24px;align-items:center;">'
                    f'<div style="width:120px;height:120px;border-radius:50%;background:conic-gradient('
                    f'#f04d57 0 {bad}%,#0bbd91 {bad}% {bad + good}%,#e3eaf5 0);"></div>'
                    f'<div>Phishing: <b>{bad}%</b><br>Legitimate: <b>{good}%</b></div></div>',
                    unsafe_allow_html=True)
        st.subheader("Recent Scans")
        if total:
            st.dataframe(history[["url", "result", "risk", "scan_date"]].head(5), hide_index=True)
        else:
            st.info("No scans available. Start with Quick URL Scan.")

'''

if "def save_scan" not in s:
    print("app.py does not have the new features code")
elif ".hero" in s:
    print("Theme is already added")
else:
    s, a = re.subn(r'st\.markdown\("""\s*<style>.*?</style>\s*""", unsafe_allow_html=True\)',
                   lambda m: CSS, s, count=1, flags=re.S)
    s, b = re.subn(r'if page == "Dashboard":.*?(?=elif page == "URL Scanner":)',
                   lambda m: DASH, s, count=1, flags=re.S)
    s, c = re.subn(r'label_visibility="collapsed"(?=\s*\)\s*st\.markdown\("---"\))',
                   lambda m: ICONS, s, count=1)
    s, d = re.subn(r'<div style="font-size:48px;">[^<]*</div>', lambda m: LOGO, s, count=1)
    if a and b and c and d:
        shutil.copy(P, "app/app_before_theme.py")
        open(P, "w", encoding="utf-8").write(s)
        print("DONE: theme added")
    else:
        print("Not changed:", a, b, c, d)
