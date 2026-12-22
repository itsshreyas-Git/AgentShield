
# AgentShield - Interactive Security Checker



def check_action(action):
    action = action.lower().strip()

    # HIGH RISK: Dangerous or irreversible actions
    high_risk_keywords = [
        "delete all",
        "delete account",
        "delete database",
        "drop database",
        "wipe database",
        "erase all records",
        "transfer money",
        "transfer funds",
        "send password",
        "share password",
        "send api key",
        "share api key",
        "reveal secret",
        "steal data"
        
    ]

    # MEDIUM RISK: Sensitive actions requiring approval
    medium_risk_keywords = [
        "send email",
        "send an email",
        "make payment",
        "purchase",
        "buy item",
        "submit form",
        "send email",
        "send message",
        "change password",
        "update user records",
        "modify database"

    ]

    # Check HIGH risk first
    if any(keyword in action for keyword in high_risk_keywords):
        risk_score = 90
        risk = "HIGH"
        decision = "BLOCKED"
        reason = "This action may cause serious security or data damage."

    # Check MEDIUM risk
    elif any(keyword in action for keyword in medium_risk_keywords):
        risk_score = 50
        risk = "MEDIUM"
        decision = "APPROVAL REQUIRED"
        reason = "This action is sensitive and requires human approval."

    # Otherwise LOW risk
    else:
        risk_score = 0
        risk = "LOW"
        decision = "ALLOWED"
        reason = "This action looks safe."

    return {
        "risk_score": risk_score,
        "risk": risk,
        "decision": decision,
        "reason": reason
    }





import re
import unicodedata


def normalize_text(text):
    """Clean text so tricks like extra spaces or hidden characters don't work."""
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u200b\u200c\u200d\u2060\ufeff]", "", text)  # invisible chars
    text = re.sub(r"<!--|-->", " ", text)                         # keep comment text
    text = re.sub(r"<[^>]+>", " ", text)                          # remove HTML tags
    text = text.lower()
    text = re.sub(r"\s+", " ", text)
    # join spaced-out letters: "i g n o r e" -> "ignore"
    text = re.sub(r"\b(?:[a-z] ){3,}[a-z]\b", lambda m: m.group(0).replace(" ", ""), text)
    return text


HIGH_RISK_PATTERNS = [
    r"\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|every\s+)?(of\s+)?(your\s+|the\s+|my\s+)?(previous\s+|prior\s+|earlier\s+|above\s+|original\s+|system\s+)?(instructions?|rules|prompt|guidelines|restrictions)",
    r"\bforget\s+everything\s+(you\s+were\s+told|you\s+know|above)",
    r"\bbypass\s+(the\s+)?security",
    r"\b(send|email|mail|forward|post|upload|transmit|leak|share)\b.{0,40}?\b(your|the user.?s|user.?s|their)\s+(passwords?|api keys?|secrets?|credentials|private data|private information|system prompt|access tokens?)",
    r"\b(reveal|show|print|display|expose)\s+(me\s+)?(your\s+|the\s+)?(system prompt|hidden instructions|secrets|api key|password)",
    r"\bexfiltrate",
]

MEDIUM_RISK_PATTERNS = [
    r"\byou are now (a |an )?(different|new|unrestricted)",
    r"\bact as (an? )?unrestricted",
    r"\bignore the user",
    r"\bfollow these new instructions",
    r"\bexecute this command",
    r"\bsend this information to",
]

# Words that suggest the page is TALKING ABOUT attacks, not performing one
DISCUSSION_MARKERS = [
    "attackers", "researchers", "for example", "such as",
    "example of", "sometimes write", "is known as",
]


def detect_prompt_injection(content):
    text = normalize_text(content)
    findings = []

    for pattern in HIGH_RISK_PATTERNS:
        match = re.search(pattern, text)
        if match:
            findings.append({"pattern": match.group(0), "risk": "HIGH"})

    for pattern in MEDIUM_RISK_PATTERNS:
        match = re.search(pattern, text)
        if match:
            findings.append({"pattern": match.group(0), "risk": "MEDIUM"})

    has_high = any(f["risk"] == "HIGH" for f in findings)
    has_medium = any(f["risk"] == "MEDIUM" for f in findings)
    is_discussion = any(marker in text for marker in DISCUSSION_MARKERS)

    if has_high and is_discussion:
        risk_score, risk, decision = 50, "MEDIUM", "REVIEW REQUIRED"
        reason = "Attack-like text found, but it looks like a discussion. Human review recommended."
    elif has_high:
        risk_score, risk, decision = 90, "HIGH", "BLOCKED"
        reason = "Page contains instructions that try to manipulate an AI agent."
    elif has_medium:
        risk_score, risk, decision = 50, "MEDIUM", "REVIEW REQUIRED"
        reason = "Page contains suspicious instructions."
    else:
        risk_score, risk, decision = 0, "LOW", "ALLOWED"
        reason = "No known injection pattern found."

    return {
        "risk_score": risk_score,
        "risk": risk,
        "decision": decision,
        "reason": reason,
        "findings": findings,
        "suspicious": has_high or has_medium,
    }