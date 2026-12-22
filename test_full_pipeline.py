import os
import requests
from dotenv import load_dotenv
from agent_shield import detect_prompt_injecti
on

load_dotenv()

api_key = os.getenv("TINYFISH_API_KEY")

if not api_key:
    print("API key not found!")
    exit()

print("\nAgentShield Full Pipeline")
print("=" * 35)

# Step 1: Fetch website using TinyFish
response = requests.post(
    "https://api.fetch.tinyfish.ai",
    headers={
        "X-API-Key": api_key,
        "Content-Type": "application/json"
    },
    json={
        "urls": ["https://example.com"],
        "format": "markdown"
    },
    timeout=60
)

print("TinyFish Status:", response.status_code)

response.raise_for_status()

# Step 2: Extract website content
data = response.json()

if data.get("errors") or not data.get("results"):
    print("Website fetching failed:", data.get("errors"))
    exit()

website = data["results"][0]
website_text = website.get("text", "")

print("Website:", website.get("title"))
print("Content fetched successfully!")

# Step 3: Analyze content using AgentShield
result = detect_prompt_injection(website_text)

print("\nAgentShield Security Report")
print("-" * 35)
print("Risk Score:", result["risk_score"])
print("Risk Level:", result["risk"])
print("Decision:", result["decision"])
print("Suspicious:", result["is_suspicious"])
print("Findings:", result["findings"])