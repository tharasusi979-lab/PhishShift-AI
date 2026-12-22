import pandas as pd
from pathlib import Path
from urllib.parse import urlparse
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.feature_extraction import extract_features


def prepare_features(url, model):
    features = extract_features(url)

    if hasattr(model, "feature_names_in_"):
        columns = list(model.feature_names_in_)

    elif getattr(model, "n_features_in_", None) == 4:
        columns = [
            "url_length",
            "https_present",
            "dot_count",
            "hyphen_count"
        ]

    else:
        columns = list(features.keys())

    missing = [col for col in columns if col not in features]

    if missing:
        raise ValueError(
            f"Model requires unavailable features: {missing}. "
            "Please retrain the model."
        )

    return pd.DataFrame(
        [[features[col] for col in columns]],
        columns=columns
    )


def scan_urls(urls, model):
    results = []

    for item in urls:
        url = str(item).strip()

        try:
            parsed = urlparse(url)

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                results.append({
                    "URL": url,
                    "Result": "Invalid URL",
                    "Risk Score": 0
                })
                continue

            feature_data = prepare_features(url, model)
            prediction = model.predict(feature_data)[0]

            if hasattr(model, "predict_proba"):
                probabilities = model.predict_proba(feature_data)[0]
                classes = [str(c).lower() for c in model.classes_]

                phishing_index = next(
                    (i for i, c in enumerate(classes)
                     if c in ("phishing", "1", "true")),
                    None
                )

                risk = (
                    float(probabilities[phishing_index]) * 100
                    if phishing_index is not None else 0
                )
            else:
                risk = 100 if str(prediction).lower() in (
                    "phishing", "1", "true"
                ) else 0

            results.append({
                "URL": url,
                "Result": str(prediction),
                "Risk Score": round(risk, 2)
            })

        except Exception as exc:
            results.append({
                "URL": url,
                "Result": f"Scan Error: {exc}",
                "Risk Score": 0
            })

    return pd.DataFrame(results)
