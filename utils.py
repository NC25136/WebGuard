def assess_website_risk(reputation):
    """
    Assess website risk using available reputation results.
    """

    if not isinstance(reputation, dict):
        return "Unknown"

    if "error" in reputation:
        return "Unknown"

    if "malicious" not in reputation:
        return "Unknown"

    malicious = reputation.get("malicious", 0)
    suspicious = reputation.get("suspicious", 0)

    if malicious > 0:
        return "High Risk"

    if suspicious > 0:
        return "Suspicious"

    return "No known threats detected"


def format_website_report(info, reputation):
    """
    Create a formatted website safety report.
    """

    report = {
        "Domain": info.get("domain", "Unknown"),
        "IP Addresses": info.get("ip_addresses", []),
        "Website Status": info.get("status", "Unknown"),
        "HTTPS": (
            "Enabled" if info.get("https") else "Not verified"
        ),
        "VirusTotal": reputation,
        "Risk Assessment": assess_website_risk(reputation)
    }

    return report
