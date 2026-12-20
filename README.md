# Phishing URL Checker

A small Python tool that looks at a link and tells you if it has common phishing signs.
It is rule based, so there is no model and no API key. Every red flag adds points, and the
total score gives a LOW, MEDIUM or HIGH risk verdict along with the reasons.

I built it because most people cannot tell `paypal.com.secure-login.xyz` from the real
PayPal site, and the reasons it prints help explain why a link looks fake.

## What it checks

| Check | Points |
|---|---|
| IP address instead of a domain | 30 |
| Brand name in the domain but not the real site (PayPal, Google, Easypaisa, JazzCash, ...) | 30 |
| `@` in the address (hides the real host) | 25 |
| Punycode domain (lookalike letters) | 20 |
| Suspicious words like `login`, `verify`, `secure` | 5 each, max 20 |
| Frequently abused TLD (`.xyz`, `.tk`, `.top`, ...) | 15 |
| Link shortener | 15 |
| Too many subdomains | 15 |
| No HTTPS | 10 |
| Very long URL | 10 |
| Many hyphens in the domain | 10 |
| Another URL or `//` hidden in the path | 10 |

Verdict: under 20 is LOW, 20 to 49 is MEDIUM, 50 and above is HIGH.

## Run it

Needs Python 3.8 or newer. The checker itself has no dependencies.

```bash
git clone https://github.com/<your-username>/phishing-url-checker.git
cd phishing-url-checker

python phish_check.py http://paypal.com.secure-login.xyz/verify/account
```

Example output:

```
URL:     http://paypal.com.secure-login.xyz/verify/account
Score:   75
Verdict: HIGH RISK
Why:
  +10 does not use HTTPS
  +15 uses a TLD that is often abused
  +20 suspicious words: login, verify, secure, account
  +30 mentions 'paypal' but is not paypal.com
```

More ways to use it:

```bash
python phish_check.py url1 url2 url3        # several URLs
python phish_check.py --file sample_urls.txt # one URL per line
python phish_check.py --json http://192.168.1.5/login  # JSON output
```

## Web app (optional)

```bash
pip install streamlit
streamlit run app.py
```

## Tests

```bash
pip install pytest
pytest
```

## Limits

This is a heuristic checker, so it can be wrong. A new phishing site on a clean looking
domain can score 0, and a harmless link can sometimes score high. Treat it as a quick first
look and not as a security guarantee. It also does not open the page, check domain age or
use any blocklist.

## Ideas for next versions

- Domain age check with WHOIS (new domains are riskier)
- Check against a public blocklist like OpenPhish
- Browser extension version

## License

MIT
