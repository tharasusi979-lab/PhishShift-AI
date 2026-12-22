
from urllib.parse import urlparse
import re
import ipaddress


def extract_features(url):

    url = str(url).strip()
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_words = [
        "login", "verify", "secure", "update",
        "bank", "password", "free", "prize"
    ]

    keyword_count = sum(
        word in url.lower()
        for word in suspicious_words
    )

    subdomain_count = max(
        0, len(hostname.split(".")) - 2
    )

    return {
        "url_length": len(url),
        "https": int(parsed.scheme == "https"),
        "dots": url.count("."),
        "hyphens": url.count("-"),
        "special_characters": len(
            re.findall(r"[^a-zA-Z0-9]", url)
        ),
        "has_ip": has_ip,
        "subdomain_count": subdomain_count,
        "suspicious_keyword_count": keyword_count,

        # Compatibility with older four-feature models
        "https_present": int(parsed.scheme == "https"),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-")
    }
