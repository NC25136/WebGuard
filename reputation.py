
import os
import base64
import requests
import streamlit as st
from dotenv import load_dotenv

load_dotenv()


def check_virustotal(url):

    try:
        api_key = st.secrets["VT_API_KEY"]
    except (KeyError, FileNotFoundError):
        api_key = os.getenv("VT_API_KEY", "")

    api_key = api_key.strip()

    if not api_key:
        return {"error": "VirusTotal API key not configured"}

    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().strip("=")

    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {"status": "No existing report"}

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except requests.RequestException as error:
        return {"error": f"VirusTotal request failed: {error}"}
