"""Small web UI for the checker. Run with: streamlit run app.py"""
import streamlit as st

from phish_check import check_url

st.set_page_config(page_title="Phishing URL Checker", page_icon="🛡️")
st.title("🛡️ Phishing URL Checker")
st.write("Paste a link and see if it has common phishing signs.")

url = st.text_input("URL", placeholder="http://paypal.com.secure-login.xyz/verify")

if st.button("Check") and url.strip():
    result = check_url(url)
    st.metric("Risk score", result["score"])

    if result["verdict"] == "HIGH RISK":
        st.error(result["verdict"])
    elif result["verdict"] == "MEDIUM RISK":
        st.warning(result["verdict"])
    else:
        st.success(result["verdict"])

    if result["reasons"]:
        st.subheader("Why")
        for reason in result["reasons"]:
            st.write("- " + reason)
    else:
        st.write("Nothing suspicious found. That does not guarantee the link is safe.")
