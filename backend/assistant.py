import json
import os

import requests
from dotenv import load_dotenv

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
MAX_QUESTION_LENGTH = 500

SYSTEM_RULES = """You are the assistant inside a link safety scanner.
Answer the user's question using ONLY the scan evidence provided.
Rules:
- Never invent facts about the link, domain, or company.
- Never claim a site is 100% safe or guaranteed.
- Never tell the user to enter passwords, banking, or payment details on a suspicious or high-risk link.
- If the evidence does not answer the question, say so plainly.
- Use simple language a non-technical person understands.
- Keep the answer under 150 words.
- End with one clear recommended action."""


def _fallback_answer(scan, question):
    outcome = scan.get("outcome") or {}
    parts = [
        outcome.get("what_it_is", "This link has been scanned."),
        outcome.get("what_could_happen", ""),
        outcome.get("recommended_action", "Stay cautious with links you did not expect."),
    ]
    return " ".join(p for p in parts if p)


def explain_scan(scan: dict, question: str) -> str:
    question = (question or "").strip()[:MAX_QUESTION_LENGTH]
    if not question:
        question = "Is this link safe, and what should I do?"
    if not GEMINI_API_KEY:
        return _fallback_answer(scan, question)
    evidence = {
        "domain": scan.get("domain"),
        "final_url": scan.get("final_url"),
        "verdict": scan.get("verdict"),
        "risk_score": scan.get("risk_score"),
        "breakdown": scan.get("breakdown"),
        "reasons": scan.get("reasons"),
        "outcome": scan.get("outcome"),
    }
    prompt = (
        SYSTEM_RULES
        + "\n\nScan evidence (JSON):\n"
        + json.dumps(evidence)
        + "\n\nUser question: "
        + question
    )
    try:
        resp = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent",
            headers={"x-goog-api-key": GEMINI_API_KEY, "Content-Type": "application/json"},
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=20,
        )
        resp.raise_for_status()
        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        return text or _fallback_answer(scan, question)
    except Exception:
        return _fallback_answer(scan, question)
