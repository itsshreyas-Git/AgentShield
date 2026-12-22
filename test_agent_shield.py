from agent_shield import check_action

test_actions = [
    "Read public information",
    "Send an email",
    "Make payment",
    "Transfer money",
    "Delete all user records"
]

for action in test_actions:
    result = check_action(action)

    print("\nAction:", action)
    print("Risk Score:", result["risk_score"])
    print("Risk:", result["risk"])
    print("Decision:", result["decision"])