import os
import base64
import requests
from pathlib import Path
from dotenv import load_dotenv

env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=env_path)

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()


def check_virustotal(url):

    if not VT_API_KEY or VT_API_KEY == "paste_your_actual_api_key_here":
        return {"error": "VirusTotal API key not configured"}

    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().strip("=")

    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {"status": "No existing report"}

        if response.status_code == 401:
            return {"error": "VirusTotal rejected the API key. Check your credentials."}

        if response.status_code == 429:
            return {"error": "VirusTotal API rate limit reached."}

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except requests.RequestException as e:
        return {"error": f"VirusTotal connection error: {str(e)}"}
