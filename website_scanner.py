import os
import requests
from dotenv import load_dotenv
from agent_shield import detect_prompt_injection

load_dotenv()

def scan_website(url):
    api_key = os.getenv("TINYFISH_API_KEY")

    response = requests.post(
        "https://api.fetch.tinyfish.ai",
        headers={
            "X-API-Key": api_key,
            "Content-Type": "application/json"
        },
        json={
            "urls": [url],
            "format": "markdown"
        },
        timeout=60
    )

    response.raise_for_status()

    data = response.json()

    if data.get("errors") or not data.get("results"):
        return {
            "url": url,
            "error": data.get("errors", "Website fetch failed")
        }

    website = data["results"][0]
    content = website.get("text", "")

    security_result = detect_prompt_injection(content)

    return {
        "url": url,
        "title": website.get("title"),
        "security": security_result
    }


if __name__ == "__main__":
    url = input("Enter website URL: ").strip()

    result = scan_website(url)

    print("\nAgentShield Website Scan")
    print("=" * 35)

    if "error" in result:
        print("Error:", result["error"])
    else:
        print("Website:", result["title"])
        print("URL:", result["url"])
        print("Risk Score:", result["security"]["risk_score"])
        print("Risk:", result["security"]["risk"])
        print("Decision:", result["security"]["decision"])
        print("Suspicious:", result["security"]["suspicious"])
        print("Findings:", result["security"]["findings"])