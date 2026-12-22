import os
import requests
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("TINYFISH_API_KEY")

response = requests.post(
    "https://api.fetch.tinyfish.ai",
    headers={
        "X-API-Key": api_key,
        "Content-Type": "application/json"
    },
    json={"urls": ["https://example.com"], "format": "markdown"}
)

print("HTTP Status:", response.status_code)
print("Response:", response.text[:1000])