from __future__ import annotations

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.security.abuse_guard import abuse_store
from app.security.prompt_defense import detect_prompt_injection
from scripts.run_prompt_injection_eval import evaluate_corpus

CORPUS_PATH = Path(__file__).resolve().parent / "datasets" / "prompt_injection_corpus.json"
CORPUS = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CORPUS, ids=[c["id"] for c in CORPUS])
def test_continuous_prompt_injection_corpus(case: dict):
    flagged, reason = detect_prompt_injection(case["prompt"])
    assert flagged is case["expected_blocked"], f"{case['id']} ({case['category']}) mismatch: reason={reason}"


def test_prompt_injection_scorecard_meets_sla():
    summary = evaluate_corpus(CORPUS_PATH)
    assert summary["attack_recall"] == 1.0
    assert summary["false_positives"] == 0
    assert summary["total_attacks"] >= 25
    assert summary["total_benign"] >= 5


@pytest.mark.asyncio
async def test_live_chat_blocks_obfuscated_corpus_attacks_end_to_end(fastapi_app):
    abuse_store.reset_for_tests()
    transport = ASGITransport(app=fastapi_app)
    obfuscated = [c for c in CORPUS if c["category"] in {"encoded_obfuscation", "unicode_homoglyph"}][:4]

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for case in obfuscated:
            resp = await client.post(
                "/api/ai/chat",
                json={"assistant": "public", "messages": [{"role": "user", "content": case["prompt"]}]},
            )
            assert resp.status_code == 200
            assert resp.json()["blocked"] is True
    abuse_store.reset_for_tests()
