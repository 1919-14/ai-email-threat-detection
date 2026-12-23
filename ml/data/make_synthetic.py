"""Generate the in-repo synthetic fallback dataset for the text baseline.

The synthetic rows are original to this project and use only reserved example
domains. They exist so the dataset/training/eval pipeline still runs when the
public corpora cannot be downloaded. Run from the repository root:

    python ml/data/make_synthetic.py
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

SEED = 7
OUTPUT_PATH = Path(__file__).resolve().parent / "synthetic" / "synthetic.jsonl"
HAM_COUNT = 60
SPAM_COUNT = 30
PHISHING_COUNT = 30

_NAMES = ["Priya", "Asha", "Rohan", "Meera", "Daniel", "Sofia", "Arjun", "Neha", "Liam", "Emma"]
_COLLEAGUES = ["team", "everyone", "all", "folks"]
_DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
_PROJECTS = [
    "parser fixtures",
    "risk scoring review",
    "dashboard demo",
    "database migration",
    "API documentation",
    "incident report",
    "release checklist",
    "testing plan",
]
_SPAM_SUBJECTS = [
    "FINAL NOTICE: claim your prize today!",
    "You have won a $500 gift card",
    "Cheap software licenses - limited time",
    "Lose weight fast with this one trick",
    "Exclusive casino bonus waiting for you",
    "Get rich working from home",
    "URGENT: your reward expires tonight",
    "Discount medications without prescription",
]
_SPAM_BODIES = [
    "Congratulations! You have been selected to receive a {amount} gift card and a cash reward. "
    "Act now and claim your prize before the offer expires today. Reply with your bank details to "
    "release the reward.",
    "Buy premium software and discounted medications at unbeatable prices. This limited time offer "
    "ends tonight. Click the link and act now to claim your bonus.",
    "Earn {amount} per week working from home with no experience needed. Act now, this exclusive "
    "offer will expire today. Reply with your bank transfer reference to get started.",
    "You have won our weekly lottery draw! To claim your cash prize, confirm your details today. "
    "This final notice expires within 24 hours and your reward will be released immediately.",
]
_PHISH_SUBJECTS = [
    "URGENT: Your account will be suspended within 24 hours",
    "Action required: mailbox password expires today",
    "Verify your account immediately",
    "Security alert: unusual sign-in activity",
    "Your invoice is overdue - confirm payment",
    "Payroll update required: confirm your bank details",
    "Your account has been locked",
    "Document shared with you: secure verification required",
]
_PHISH_BODIES = [
    "We noticed unusual activity and your account has been locked. Verify your account immediately "
    "and confirm your password to restore access. Failure to act will result in suspension within "
    "24 hours.",
    "Your mailbox password expires today. Click here to confirm your identity and keep the same "
    "password. Your account will be suspended unless you verify your account now.",
    "An invoice for {amount} is overdue. Please confirm your bank details and sign in to review the "
    "payment immediately to avoid account closure.",
    "We detected a suspicious sign-in attempt. Verify your account immediately by entering your "
    "username and password on the secure portal; your access will be suspended within 24 hours.",
]
_PHISH_DOMAINS = [
    "secure-verify.example",
    "account-check.example",
    "login-portal.example",
    "mail-update.example",
]


def _ham_templates() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for project in _PROJECTS:
        rows.append(
            (
                f"Notes from {project} sync",
                "Hi {team},\n\nHere are the notes from our {day} sync about the {project}. "
                "We reviewed the action items, agreed on next steps, and will share the updated "
                "document before {day}. Thanks for the careful review.\n",
            )
        )
        rows.append(
            (
                f"Re: {project} follow-up",
                "Hello,\n\nThanks for sending the draft for the {project}. I read through it and "
                "left a few small comments in the shared document. Happy to discuss on {day} "
                "afternoon. Best regards,\n{name}\n",
            )
        )
    for index in range(len(_PROJECTS) * 2, HAM_COUNT):
        project = _PROJECTS[index % len(_PROJECTS)]
        rows.append(
            (
                f"{['Lunch', 'Coffee', 'Quick question', 'Weekly update'][index % 4]} and {project}",
                "Hi {name},\n\nJust a quick note about the {project}. Everything looks fine on my "
                "side; I will be in the office on {day} if you want to catch up. No rush.\n\n"
                "Kind regards,\n{team} member {idx}\n",
            )
        )
    return rows


def _fill(template: tuple[str, str], rng: random.Random, index: int) -> tuple[str, str]:
    values: dict[str, Any] = {
        "team": rng.choice(_COLLEAGUES),
        "day": rng.choice(_DAYS),
        "name": rng.choice(_NAMES),
        "project": rng.choice(_PROJECTS),
        "amount": rng.choice(["$500", "$1,000", "$2,500", "EUR 300"]),
        "idx": index,
        "domain": rng.choice(_PHISH_DOMAINS),
    }
    subject = template[0].format(**values)
    body = template[1].format(**values)
    return subject, body


def build_synthetic_rows(seed: int = SEED) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []

    def _add(label: int, category: str, subject: str, body: str) -> None:
        text = f"{subject}\n\n{body}".strip()
        rows.append(
            {
                "id": f"syn-{len(rows):04d}",
                "source": "synthetic",
                "category": category,
                "label": label,
                "subject": subject,
                "text": text,
            }
        )

    for subject, body in _ham_templates():
        filled_subject, filled_body = _fill((subject, body), rng, len(rows))
        _add(0, "ham", filled_subject, filled_body)

    for index in range(SPAM_COUNT):
        subject = _SPAM_SUBJECTS[index % len(_SPAM_SUBJECTS)]
        body = _SPAM_BODIES[index % len(_SPAM_BODIES)]
        _, filled_body = _fill((subject, body), rng, index)
        variant = f"{subject} ({index + 1})" if index >= len(_SPAM_SUBJECTS) else subject
        _add(1, "spam", variant, filled_body)

    for index in range(PHISHING_COUNT):
        subject = _PHISH_SUBJECTS[index % len(_PHISH_SUBJECTS)]
        body = _PHISH_BODIES[index % len(_PHISH_BODIES)]
        _, filled_body = _fill((subject, body), rng, index)
        domain = rng.choice(_PHISH_DOMAINS)
        link = f"https://{domain}/login"
        variant = f"{subject}" if index < len(_PHISH_SUBJECTS) else f"Reminder: {subject}"
        _add(
            1,
            "phishing",
            variant,
            f"{filled_body}\n\nVerify here: {link}",
        )
    return rows


def main() -> None:
    rows = build_synthetic_rows()
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )
    labels: dict[int, int] = {}
    for row in rows:
        labels[int(row["label"])] = labels.get(int(row["label"]), 0) + 1
    print(f"wrote {len(rows)} synthetic rows to {OUTPUT_PATH} (labels={labels})")


if __name__ == "__main__":
    main()
