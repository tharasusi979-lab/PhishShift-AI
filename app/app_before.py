
import streamlit as st
import pandas as pd
import joblib
import os
import sys
import re
import socket
import io
import ipaddress
from datetime import datetime
from urllib.parse import urlparse

# ==========================================
# PATH CONFIGURATION
# ==========================================

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(ROOT, "models", "phishing_model.pkl")

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="PhishShift AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# CUSTOM CSS
# ==========================================

st.markdown("""
<style>
.stApp {
    background: #07111f;
    color: #ffffff;
}
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #101d32, #07111f);
    border-right: 1px solid #263b56;
}
[data-testid="stSidebar"] * {
    color: #ffffff !important;
}
.main-title {
    font-size: 38px;
    font-weight: 800;
    color: #48c6ef;
}
.subtitle {
    color: #a9bdd2;
    font-size: 16px;
}
.section-title {
    color: #48c6ef;
    font-size: 23px;
    font-weight: 700;
}
div[data-testid="stMetric"] {
    background: #14253a;
    border: 1px solid #29435f;
    padding: 16px;
    border-radius: 12px;
}
div.stButton > button {
    background: #087eae;
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: bold;
}
div.stButton > button:hover {
    background: #0ca6d8;
    color: white;
}
.result-box {
    background: #14253a;
    border: 1px solid #34516d;
    border-radius: 12px;
    padding: 18px;
    margin-top: 12px;
}
.small-note {
    color: #a9bdd2;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)

# ==========================================
# MODEL LOADING
# ==========================================

@st.cache_resource
def load_model():
    if os.path.exists(MODEL_PATH):
        try:
            return joblib.load(MODEL_PATH)
        except Exception:
            return None
    return None

model = load_model()

# ==========================================
# SESSION STATE
# ==========================================

if "history" not in st.session_state:
    st.session_state.history = []

if "scan_count" not in st.session_state:
    st.session_state.scan_count = 0

# ==========================================
# FEATURE EXTRACTION
# ==========================================

SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "update",
    "banking", "password", "confirm", "signin",
    "wallet", "free", "bonus", "gift", "payment"
]

def extract_url_features(url):
    url = str(url).strip()
    parsed = urlparse(url if "://" in url else "http://" + url)

    hostname = parsed.netloc.lower().split("@")[-1]
    hostname = hostname.split(":")[0]

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    features = {
        "url_length": len(url),
        "https_present": int(parsed.scheme.lower() == "https"),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "special_characters": sum(
            not char.isalnum() for char in url
        ),
        "has_ip": has_ip,
        "subdomain_count": max(0, hostname.count(".") - 1),
        "suspicious_keyword_count": sum(
            word in url.lower() for word in SUSPICIOUS_WORDS
        ),
        "https": int(parsed.scheme.lower() == "https"),
        "dots": url.count("."),
        "hyphens": url.count("-")
    }

    return features

# ==========================================
# URL PREDICTION
# ==========================================

def predict_url(url):
    features = extract_url_features(url)

    if model is None:
        return "Model Not Found", 0, features

    try:
        # Keep the original four feature positions first
        feature_order = [
            "url_length",
            "https_present",
            "dot_count",
            "hyphen_count",
            "special_characters",
            "has_ip",
            "subdomain_count",
            "suspicious_keyword_count",
            "https",
            "dots",
            "hyphens"
        ]

        count = model.n_features_in_
        selected = feature_order[:count]

        values = [[features[name] for name in selected]]

        prediction = model.predict(values)[0]

        probability = None
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(values)[0]
            classes = list(model.classes_)

            # Supports common label formats: 1 = phishing
            phishing_indices = [
                i for i, label in enumerate(classes)
                if str(label).lower() in
                ["1", "phishing", "malicious", "bad"]
            ]

            if phishing_indices:
                probability = float(probabilities[phishing_indices[0]])
            else:
                probability = float(max(probabilities))

        is_phishing = str(prediction).lower() in [
            "1", "phishing", "malicious", "bad"
        ]

        if is_phishing:
            risk = round((probability or 1.0) * 100, 2)
            return "Potential Phishing Website", risk, features

        risk = round((probability or 0.0) * 100, 2)
        return "Likely Legitimate Website", risk, features

    except Exception as error:
        return "Prediction Error: " + str(error), 0, features

# ==========================================
# SCAN HISTORY
# ==========================================

def scan_website(url):
    result, risk, features = predict_url(url)

    record = {
        "Date": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "URL": url,
        "Result": result,
        "Risk Score": risk
    }

    st.session_state.history.append(record)
    st.session_state.scan_count += 1

    return result, risk, features

# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:
    st.markdown("""
    <div style="text-align:center;padding:18px 0;">
        <div style="font-size:42px;">🛡️</div>
        <h2 style="color:#48c6ef;margin:0;">PhishShift AI</h2>
        <p style="font-size:12px;color:#a9bdd2;">
        AI CYBERSECURITY PLATFORM
        </p>
    </div>
    <hr style="border-color:#34516d;">
    """, unsafe_allow_html=True)

    page = st.radio(
        "NAVIGATION",
        [
            "Dashboard",
            "URL Scanner",
            "QR Scanner",
            "Email Scanner",
            "Domain Checker",
            "Threat Intelligence",
            "Batch Scanner",
            "Model Comparison",
            "Scan History",
            "PDF Reports"
        ],
        label_visibility="collapsed"
    )

    st.markdown("---")
    st.markdown("### 🟢 System Status")
    st.caption("Phishing Detection: Active")
    st.caption("Machine Learning: " +
               ("Model Loaded" if model is not None else "Model Missing"))

# ==========================================
# DASHBOARD
# ==========================================

if page == "Dashboard":

    st.markdown(
        '<div class="main-title">🛡️ PhishShift AI</div>',
        unsafe_allow_html=True
    )
    st.markdown(
        '<div class="subtitle">AI-Powered Phishing Detection and Cyber Threat Analysis</div>',
        unsafe_allow_html=True
    )

    st.markdown("---")

    total = len(st.session_state.history)
    phishing = sum(
        "Phishing" in item["Result"]
        for item in st.session_state.history
    )
    legitimate = total - phishing

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", total)
    col2.metric("Phishing Detected", phishing)
    col3.metric("Legitimate URLs", legitimate)
    col4.metric("Model Status", "Active" if model is not None else "Missing")

    st.markdown("---")
    st.markdown(
        '<div class="section-title">⚡ Quick URL Scan</div>',
        unsafe_allow_html=True
    )

    quick_url = st.text_input(
        "Enter a website URL",
        placeholder="https://example.com"
    )

    if st.button("🔍 Analyze Website", key="quick_scan"):
        if quick_url.strip():
            result, risk, features = scan_website(quick_url.strip())

            if "Phishing" in result:
                st.error(result)
            elif "Legitimate" in result:
                st.success(result)
            else:
                st.warning(result)

            st.metric("Risk Score", f"{risk}%")
        else:
            st.warning("Please enter a URL.")

    st.markdown("---")
    st.markdown("### 📊 Recent Scan Activity")

    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df.tail(10), use_container_width=True)
    else:
        st.info("No scans yet. Start by scanning a URL.")

# ==========================================
# URL SCANNER
# ==========================================

elif page == "URL Scanner":

    st.title("🔎 URL Scanner")
    st.write("Analyze website URLs using the trained machine learning model.")

    url = st.text_input(
        "Enter URL",
        placeholder="https://example.com"
    )

    if st.button("Scan URL"):
        if url.strip():
            result, risk, features = scan_website(url.strip())

            if "Phishing" in result:
                st.error("⚠️ " + result)
            elif "Legitimate" in result:
                st.success("✅ " + result)
            else:
                st.warning(result)

            st.metric("Phishing Risk Score", f"{risk}%")

            st.markdown("### Extracted URL Features")
            st.dataframe(
                pd.DataFrame(
                    features.items(),
                    columns=["Feature", "Value"]
                ),
                use_container_width=True
            )
        else:
            st.warning("Enter a URL first.")

# ==========================================
# QR SCANNER
# ==========================================

elif page == "QR Scanner":

    st.title("📷 QR Code Scanner")
    st.write("Upload a QR code image to extract its URL and analyze it.")

    uploaded = st.file_uploader(
        "Upload QR Code Image",
        type=["png", "jpg", "jpeg", "webp"]
    )

    if uploaded:
        st.image(uploaded, caption="Uploaded QR Code", width=250)

        if st.button("Decode QR Code"):
            try:
                import cv2
                import numpy as np

                image_bytes = np.asarray(
                    bytearray(uploaded.read()),
                    dtype=np.uint8
                )
                image = cv2.imdecode(
                    image_bytes,
                    cv2.IMREAD_COLOR
                )

                detector = cv2.QRCodeDetector()
                decoded, points, _ = detector.detectAndDecode(image)

                if decoded:
                    st.success("QR Code decoded successfully!")
                    st.code(decoded)

                    if decoded.startswith(("http://", "https://")):
                        result, risk, features = scan_website(decoded)

                        if "Phishing" in result:
                            st.error(result)
                        elif "Legitimate" in result:
                            st.success(result)
                        else:
                            st.warning(result)

                        st.metric("Risk Score", f"{risk}%")
                    else:
                        st.info("The QR code does not contain a website URL.")
                else:
                    st.error("Unable to decode QR code.")

            except ImportError:
                st.error("Install OpenCV: python -m pip install opencv-python-headless")
            except Exception as error:
                st.error(f"QR scanning error: {error}")

# ==========================================
# EMAIL SCANNER
# ==========================================

elif page == "Email Scanner":

    st.title("📧 Email Threat Analyzer")
    st.write("Check email content for suspicious links and phishing indicators.")

    email_text = st.text_area(
        "Paste email content",
        height=220,
        placeholder="Paste the email message here..."
    )

    if st.button("Analyze Email"):
        if email_text.strip():

            suspicious_words = [
                "urgent", "verify", "password", "bank",
                "account suspended", "click here",
                "winner", "free gift", "confirm account",
                "limited time", "login immediately"
            ]

            text_lower = email_text.lower()

            found_words = [
                word for word in suspicious_words
                if word in text_lower
            ]

            links = re.findall(
                r'https?://[^\s<>"\']+',
                email_text
            )

            st.markdown("### Email Analysis")

            if found_words or links:
                st.warning("⚠️ Suspicious indicators found.")

                if found_words:
                    st.write("**Suspicious words:**")
                    st.write(", ".join(found_words))

                if links:
                    st.write("**Links Found:**")
                    for link in links:
                        st.code(link)

                st.info("Do not open suspicious links or share personal information.")
            else:
                st.success("No obvious phishing indicators found.")

            st.caption(
                "This is a rule-based screening result, not proof that an email is safe."
            )
        else:
            st.warning("Paste an email before analyzing.")

# ==========================================
# DOMAIN CHECKER
# ==========================================

elif page == "Domain Checker":

    st.title("🌐 Domain Checker")
    st.write("Check whether a domain can be resolved through DNS.")

    domain = st.text_input(
        "Enter domain",
        placeholder="google.com"
    )

    if st.button("Check Domain"):

        if domain.strip():

            clean_domain = domain.strip().lower()
            clean_domain = re.sub(r"^https?://", "", clean_domain)
            clean_domain = clean_domain.split("/")[0]

            try:
                ip = socket.gethostbyname(clean_domain)

                st.success("Domain DNS resolution successful.")
                st.write("**Domain:**", clean_domain)
                st.write("**IP Address:**", ip)

            except socket.gaierror:
                st.error("Domain could not be resolved.")

        else:
            st.warning("Enter a domain name.")

# ==========================================
# THREAT INTELLIGENCE
# ==========================================

elif page == "Threat Intelligence":

    st.title("🧠 Threat Intelligence")
    st.write("Learn about common phishing threats and security practices.")

    threats = {
        "Phishing Attacks": (
            "Fraudulent messages and websites designed to steal "
            "credentials or personal information."
        ),
        "Credential Theft": (
            "Attackers attempt to obtain usernames, passwords, "
            "and authentication information."
        ),
        "URL Spoofing": (
            "Fake URLs imitate trusted websites to mislead visitors."
        ),
        "QR Phishing": (
            "Malicious QR codes redirect users to fraudulent websites."
        ),
        "Email Spoofing": (
            "An attacker disguises the sender identity of an email."
        ),
        "Malicious Redirects": (
            "Users are redirected from a seemingly safe page "
            "to an unsafe destination."
        )
    }

    for name, description in threats.items():
        with st.expander(name):
            st.write(description)

    st.markdown("---")
    st.markdown("### 🛡️ Security Recommendations")

    recommendations = [
        "Verify the website address before entering credentials.",
        "Avoid clicking unknown email links.",
        "Enable multi-factor authentication.",
        "Do not scan QR codes from untrusted sources.",
        "Never share passwords or OTPs.",
        "Use updated browsers and security software."
    ]

    for item in recommendations:
        st.markdown("- " + item)

# ==========================================
# BATCH SCANNER
# ==========================================

elif page == "Batch Scanner":

    st.title("📂 Batch URL Scanner")
    st.write("Upload a CSV file containing a column named `url`.")

    file = st.file_uploader(
        "Upload CSV",
        type=["csv"]
    )

    if file:
        try:
            df = pd.read_csv(file)
            st.write("Uploaded Dataset")
            st.dataframe(df.head(), use_container_width=True)

            if "url" not in df.columns:
                st.error("CSV must contain a column named 'url'.")
            elif st.button("Scan All URLs"):

                results = []

                for value in df["url"].dropna():
                    result, risk, features = predict_url(str(value))

                    results.append({
                        "URL": str(value),
                        "Result": result,
                        "Risk Score": risk
                    })

                result_df = pd.DataFrame(results)

                st.markdown("### Batch Scan Results")
                st.dataframe(result_df, use_container_width=True)

                st.download_button(
                    "Download Results CSV",
                    result_df.to_csv(index=False).encode("utf-8"),
                    "phishshift_batch_results.csv",
                    "text/csv"
                )

        except Exception as error:
            st.error(f"Unable to process CSV: {error}")

# ==========================================
# MODEL COMPARISON
# ==========================================

elif page == "Model Comparison":

    st.title("🤖 Model Information")

    if model is not None:

        st.success("Machine learning model loaded successfully.")

        st.write("**Model Type:**", type(model).__name__)

        if hasattr(model, "n_features_in_"):
            st.write("**Input Features:**", model.n_features_in_)

        if hasattr(model, "n_estimators"):
            st.write("**Number of Trees:**", model.n_estimators)

        if hasattr(model, "classes_"):
            st.write("**Model Classes:**", str(model.classes_))

        st.info(
            "The application uses the saved trained model "
            "for URL classification."
        )

    else:
        st.error("Model file not found.")
        st.code("models/phishing_model.pkl")

# ==========================================
# SCAN HISTORY
# ==========================================

elif page == "Scan History":

    st.title("📜 Scan History")

    if st.session_state.history:

        history_df = pd.DataFrame(st.session_state.history)

        st.dataframe(
            history_df,
            use_container_width=True
        )

        st.download_button(
            "Download Scan History",
            history_df.to_csv(index=False).encode("utf-8"),
            "phishshift_scan_history.csv",
            "text/csv"
        )

        if st.button("Clear Scan History"):
            st.session_state.history = []
            st.session_state.scan_count = 0
            st.rerun()

    else:
        st.info("No scan history available.")

# ==========================================
# PDF REPORTS
# ==========================================

elif page == "PDF Reports":

    st.title("📑 PDF Reports")
    st.write("Generate a report from the current session's scan history.")

    if st.session_state.history:

        report_df = pd.DataFrame(st.session_state.history)

        st.dataframe(report_df, use_container_width=True)

        if st.button("Generate PDF Report"):

            try:
                from reportlab.lib.pagesizes import A4
                from reportlab.platypus import (
                    SimpleDocTemplate,
                    Paragraph,
                    Spacer,
                    Table,
                    TableStyle
                )
                from reportlab.lib import colors
                from reportlab.lib.styles import getSampleStyleSheet

                buffer = io.BytesIO()

                doc = SimpleDocTemplate(
                    buffer,
                    pagesize=A4
                )

                styles = getSampleStyleSheet()
                elements = []

                elements.append(
                    Paragraph("PhishShift AI - Scan Report", styles["Title"])
                )

                elements.append(Spacer(1, 15))

                elements.append(
                    Paragraph(
                        "Generated: " + datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                        styles["Normal"]
                    )
                )

                elements.append(Spacer(1, 15))

                table_data = [
                    ["Date", "URL", "Result", "Risk"]
                ]

                for item in st.session_state.history:
                    table_data.append([
                        str(item["Date"]),
                        str(item["URL"])[:45],
                        str(item["Result"]),
                        str(item["Risk Score"]) + "%"
                    ])

                table = Table(
                    table_data,
                    repeatRows=1
                )

                table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                        colors.white,
                        colors.HexColor("#EAF2F8")
                    ])
                ]))

                elements.append(table)
                doc.build(elements)

                st.download_button(
                    "⬇️ Download PDF Report",
                    buffer.getvalue(),
                    "PhishShift_AI_Report.pdf",
                    "application/pdf"
                )

            except ImportError:
                st.error("Install ReportLab: python -m pip install reportlab")

            except Exception as error:
                st.error(f"PDF generation failed: {error}")

    else:
        st.info("Scan some URLs before generating a report.")

# ==========================================
# FOOTER
# ==========================================

st.markdown("---")

st.markdown("""
<div style="text-align:center;color:#8ca4bd;padding:10px;">
    🛡️ <b>PhishShift AI</b><br>
    AI-Powered Phishing Detection System<br>
    <small>Machine Learning • Cybersecurity • Threat Analysis</small>
</div>
""", unsafe_allow_html=True)
