
import joblib
from feature_extraction import extract_features

# Load trained model
model = joblib.load("models/phishing_model.pkl")

print("🛡️ PhishShift AI URL Scanner")

url = input("Enter Website URL: ").strip()

if not url.startswith(("http://", "https://")):
    print("Please enter a valid URL with http:// or https://")
else:
    features = extract_features(url)

    # Maintain training feature order
    feature_values = [[
        features["url_length"],
        features["https"],
        features["dots"],
        features["hyphens"],
        features["special_characters"],
        features["has_ip"],
        features["subdomain_count"],
        features["suspicious_keyword_count"]
    ]]

    prediction = model.predict(feature_values)[0]
    probabilities = model.predict_proba(feature_values)[0]

    risk_score = probabilities[
        list(model.classes_).index("phishing")
    ] * 100

    print("\n--- PhishShift AI Result ---")

    if prediction == "phishing":
        print("⚠️ Potential Phishing Website!")
    else:
        print("✅ Likely Legitimate Website")

    print(f"Phishing Risk Score: {risk_score:.2f}%")
    print("\nExtracted Features:")
    for key, value in features.items():
        print(f"{key}: {value}")
