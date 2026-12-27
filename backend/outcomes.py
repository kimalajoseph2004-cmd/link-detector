def build_outcome(result):
    verdict = result.get("verdict", "Suspicious")
    score = result.get("risk_score", 0)
    domain = result.get("domain") or "this site"
    reasons = result.get("reasons") or []
    joined = " ".join(reasons).lower()
    if verdict == "Safe":
        what = f"This link points to {domain} and passed our safety checks with a low risk score of {score}."
        could = "Opening it is expected to behave like normal browsing. No scan can guarantee a site is 100% safe, so still check the address bar before entering passwords or payment details."
        action = "You can open it, but stay alert if it asks for sensitive information."
    elif verdict == "High Risk":
        what = f"This link points to {domain} and shows strong danger signs, with a risk score of {score}."
        could = "Clicking it could lead to a fake login page that steals your password, a malware download, or a scam. Do not enter personal, banking, or payment information."
        action = "Do not open it. Delete the message or report it to whoever sent it, and go to the real website by typing its address yourself."
    else:
        what = f"This link points to {domain} and shows some warning signs, with a risk score of {score}."
        could = "It might be legitimate, but clicking it could expose you to phishing, tracking, or an unsafe download. Treat anything it asks for with suspicion."
        action = "Open with caution only if you expected this link. Do not enter passwords or payment details; go to the real website directly instead."
    signals = []
    if "password input field" in joined:
        signals.append("The page asks for a password, which is how credential-stealing pages collect logins.")
    if "impersonation" in joined or "mimics" in joined or "typosquatting" in joined or "punycode" in joined:
        signals.append("The domain looks like it is imitating a known brand.")
    if "google safe browsing" in joined or "virustotal" in joined:
        signals.append("Security threat feeds have flagged this link as dangerous.")
    if "registered" in joined and "days" in joined:
        signals.append("The domain was registered very recently, which is common for short-lived scam sites.")
    if "redirect" in joined:
        signals.append("The link redirects, so the final destination is different from where it starts.")
    if "does not use https" in joined or "invalid or untrusted ssl" in joined or "ssl certificate has expired" in joined or "could not verify https/ssl" in joined:
        signals.append("The secure connection could not be fully verified, so information you send may not be protected.")
    return {"what_it_is": what, "what_could_happen": could, "recommended_action": action, "key_signals": signals}

