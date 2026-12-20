<div align="center">

# 🛡️ Phishing URL Checker

**Paste a link. Find out if it looks like phishing, and why.**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Web_App-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Pytest](https://img.shields.io/badge/Tested_with-Pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

<img src="https://skillicons.dev/icons?i=py,github,githubactions,git,vscode,linux&theme=dark" alt="Tech stack" />

</div>

---

## 📌 Overview

Most people cannot tell `paypal.com.secure-login.xyz` from the real PayPal site. This tool
analyses a URL, adds up the red flags it finds, and returns a **LOW, MEDIUM or HIGH** risk
verdict along with the exact reasons behind it.

**Highlights**

- ⚡ Zero dependencies for the core checker, no API keys and no model
- 🔍 Fully explainable: every point in the score has a stated reason
- 🇵🇰 Covers local brands such as Easypaisa, JazzCash and HBL
- 🖥️ Use it as a CLI tool, get JSON output, or run the Streamlit web app
- ✅ Covered by automated tests that run on every push

---

## 🚦 Detection rules

| | Check | Points |
|---|---|:---:|
| 🔢 | IP address used instead of a domain | 30 |
| 🎭 | Brand name in the domain but not the real site (PayPal, Google, Easypaisa, ...) | 30 |
| 📧 | `@` in the address (hides the real host) | 25 |
| 🔤 | Punycode domain (lookalike letters) | 20 |
| ⚠️ | Suspicious words such as `login`, `verify`, `secure` | 5 each, max 20 |
| 🌐 | Frequently abused TLD (`.xyz`, `.tk`, `.top`, ...) | 15 |
| 🔗 | Link shortener | 15 |
| 🪜 | Too many subdomains | 15 |
| 🔓 | No HTTPS | 10 |
| 📏 | Very long URL | 10 |
| ➖ | Many hyphens in the domain | 10 |
| ↪️ | Another URL or `//` hidden in the path | 10 |

**Verdict scale:** below 20 is 🟢 LOW, 20 to 49 is 🟡 MEDIUM, 50 and above is 🔴 HIGH.

---

## 🚀 Getting started

Requires Python 3.8 or newer. The core checker needs no extra packages.

```bash
# 1. Get the project (clone the repo or download the ZIP), then open the folder
cd phishing-url-checker

# 2. Check a URL
python phish_check.py http://paypal.com.secure-login.xyz/verify/account
```

### Example output

```text
URL:     http://paypal.com.secure-login.xyz/verify/account
Score:   75
Verdict: HIGH RISK
Why:
  +10 does not use HTTPS
  +15 uses a TLD that is often abused
  +20 suspicious words: login, verify, secure, account
  +30 mentions 'paypal' but is not paypal.com
```

---

## 🧰 Usage

```bash
python phish_check.py url1 url2 url3                    # check several URLs
python phish_check.py --file sample_urls.txt            # one URL per line
python phish_check.py --json http://192.168.1.5/login   # JSON output
```

### 🖥️ Web app

```bash
pip install streamlit
streamlit run app.py
```

### 🧪 Tests

```bash
pip install pytest
pytest
```

---

## 📁 Project structure

```text
phishing-url-checker/
├── phish_check.py        # checker logic and CLI
├── app.py                # Streamlit web app
├── test_phish_check.py   # pytest test suite
├── sample_urls.txt       # example URLs to try
├── requirements.txt
└── .github/workflows/    # CI: runs tests on every push
```

---

## ⚠️ Limitations

This is a heuristic checker, so it can be wrong. A new phishing site on a clean looking
domain may score 0, and a harmless link may occasionally score high. Use it as a quick first
check, not as a security guarantee. It does not open the page, check domain age or compare
against any blocklist.

## 🗺️ Roadmap

- [ ] Domain age check using WHOIS (newly registered domains are riskier)
- [ ] Blocklist lookup (for example OpenPhish)
- [ ] Browser extension version

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center">

---

Built by · 🌐 [**ME**](https://hasaanazeem.vercel.app)

⭐ If you found this useful, consider starring the repo.

</div>
