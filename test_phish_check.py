from phish_check import check_url, get_verdict


def reason_text(result):
    return " ".join(result["reasons"])


def test_safe_url_scores_low():
    r = check_url("https://github.com/anthropics")
    assert r["score"] == 0
    assert r["verdict"] == "LOW RISK"


def test_fake_paypal_is_high_risk():
    r = check_url("http://paypal.com.secure-login.xyz/verify/account")
    assert r["verdict"] == "HIGH RISK"
    assert "paypal" in reason_text(r)


def test_real_paypal_is_not_flagged_as_fake():
    r = check_url("https://www.paypal.com/signin")
    assert "mentions 'paypal'" not in reason_text(r)


def test_ip_address_is_flagged():
    r = check_url("http://192.168.1.5/login")
    assert "IP address" in reason_text(r)


def test_at_sign_trick():
    r = check_url("http://google.com@evil-site.top")
    assert "'@'" in reason_text(r)


def test_shortener_is_flagged():
    r = check_url("https://bit.ly/3abcxyz")
    assert "shortener" in reason_text(r)


def test_punycode_is_flagged():
    r = check_url("https://xn--pypal-4ve.com")
    assert "punycode" in reason_text(r)


def test_missing_scheme_is_handled():
    r = check_url("example.com")
    assert r["url"] == "http://example.com"


def test_pakistani_brand_is_flagged():
    r = check_url("http://easypaisa-bonus.xyz/claim")
    assert "easypaisa" in reason_text(r)


def test_verdict_levels():
    assert get_verdict(0) == "LOW RISK"
    assert get_verdict(20) == "MEDIUM RISK"
    assert get_verdict(50) == "HIGH RISK"
