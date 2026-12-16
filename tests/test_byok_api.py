"""API surface tests for the BYOK gateway (no network calls)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from promptshield.api import create_app

VENDOR_KEYS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
)


def make_client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("PROMPTSHIELD_HOME", str(tmp_path))
    for name in VENDOR_KEYS:
        monkeypatch.delenv(name, raising=False)
    return TestClient(create_app(scan_inbound=False))


def test_byok_providers_endpoint_lists_catalog(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    payload = client.get("/byok/providers").json()
    assert payload["count"] >= 64
    assert {row["family"] for row in payload["providers"]} >= {
        "openai",
        "anthropic",
        "gemini",
        "ollama",
        "pollinations",
    }


def test_byok_keys_are_masked_and_ask_fails_closed(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    stored = client.post(
        "/byok/keys", json={"provider": "groq", "key": "sk-api-test-secret"}
    )
    assert stored.status_code == 201
    listed = client.get("/byok/keys")
    assert listed.status_code == 200
    body = listed.text
    assert "sk-api-test-secret" not in body
    assert listed.json()["keys"][0]["provider"] == "groq"

    # No transport is configured in this test, so the ask endpoint must refuse
    # rather than invent an answer.
    asked = client.post(
        "/byok/ask", json={"prompt": "hello", "chain": "openai:gpt-4o-mini"}
    )
    assert asked.status_code == 502


def test_byok_manual_model_fallback(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    payload = client.get("/byok/models/groq", params={"manual": "my-model"}).json()
    assert payload == {"provider": "groq", "source": "manual", "models": ["my-model"]}
