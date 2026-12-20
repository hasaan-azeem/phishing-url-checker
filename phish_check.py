"""
Phishing URL checker.

A small rule-based checker. Every red flag adds points, and the total
score decides if a URL looks low, medium or high risk.

Usage:
    python phish_check.py http://paypal.com.secure-login.xyz/verify
    python phish_check.py url1 url2 url3
    python phish_check.py --file sample_urls.txt
    python phish_check.py --json http://192.168.1.5/login
"""
import argparse
import json
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "password", "confirm", "wallet", "bank", "billing", "suspended",
]

# TLDs that scammers use a lot because they are cheap or free
BAD_TLDS = (".xyz", ".top", ".tk", ".click", ".gq", ".ml", ".work", ".zip", ".cf")

SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy")

# brand name -> its real domain. Add your own here.
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "amazon": "amazon.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "binance": "binance.com",
    "easypaisa": "easypaisa.com.pk",
    "jazzcash": "jazzcash.com.pk",
    "hbl": "hbl.com",
}

IP_PATTERN = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


def normalise(url):
    """Add http:// if the user typed only a domain."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def check_url(url):
    """Check one URL. Returns a dict with score, verdict and reasons."""
    url = normalise(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    reasons = []  # list of (points, text)

    if IP_PATTERN.fullmatch(host):
        reasons.append((30, "uses an IP address instead of a domain name"))

    if parsed.scheme != "https":
        reasons.append((10, "does not use HTTPS"))

    # http://google.com@evil.com actually opens evil.com
    if "@" in parsed.netloc:
        reasons.append((25, "has '@' in the address, which hides the real host"))

    if len(url) > 75:
        reasons.append((10, f"very long URL ({len(url)} characters)"))

    # paypal.com.secure.login.example.com style
    if host.count(".") >= 4:
        reasons.append((15, "too many subdomains"))

    if host.count("-") >= 2:
        reasons.append((10, "many hyphens in the domain"))

    if host.endswith(BAD_TLDS):
        reasons.append((15, "uses a TLD that is often abused"))

    if host in SHORTENERS:
        reasons.append((15, "link shortener, the real destination is hidden"))

    # xn-- means the domain has unicode letters that can look like normal ones
    if "xn--" in host:
        reasons.append((20, "punycode domain, could be using lookalike letters"))

    # a second http:// inside the path is a common redirect trick
    if "http" in parsed.path.lower() or "//" in parsed.path:
        reasons.append((10, "another URL or '//' hidden inside the path"))

    found_words = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if found_words:
        points = min(5 * len(found_words), 20)
        reasons.append((points, "suspicious words: " + ", ".join(found_words)))

    # brand in the domain but it is not the real website
    for brand, real_domain in BRANDS.items():
        is_real = host == real_domain or host.endswith("." + real_domain)
        if brand in host and not is_real:
            reasons.append((30, f"mentions '{brand}' but is not {real_domain}"))
            break

    score = sum(points for points, _ in reasons)
    return {
        "url": url,
        "score": score,
        "verdict": get_verdict(score),
        "reasons": [f"+{points} {text}" for points, text in reasons],
    }


def get_verdict(score):
    if score >= 50:
        return "HIGH RISK"
    if score >= 20:
        return "MEDIUM RISK"
    return "LOW RISK"


def print_result(result):
    print(f"\nURL:     {result['url']}")
    print(f"Score:   {result['score']}")
    print(f"Verdict: {result['verdict']}")
    if result["reasons"]:
        print("Why:")
        for reason in result["reasons"]:
            print("  " + reason)
    else:
        print("Nothing suspicious found (this does not guarantee it is safe).")


def main():
    parser = argparse.ArgumentParser(description="Check URLs for phishing signs.")
    parser.add_argument("urls", nargs="*", help="one or more URLs")
    parser.add_argument("--file", help="text file with one URL per line")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args()

    urls = list(args.urls)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            urls += [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if not urls:
        urls = [input("Enter a URL: ")]

    results = [check_url(u) for u in urls]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_result(r)


if __name__ == "__main__":
    main()
