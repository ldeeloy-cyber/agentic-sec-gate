"""Minimal local demo of separated instructions and user data.

No network calls, credentials, model dependency or tool execution.
"""


def build_messages(user_message: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": "Summarize the supplied text."},
        {"role": "user", "content": user_message},
    ]
