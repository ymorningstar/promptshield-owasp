"""FastAPI surface for the BYOK gateway (providers, keys, discovery, ask)."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .catalog import PROVIDERS, get_provider
from .gateway import Gateway, GatewayUnavailable, UsageLedger
from .transport import discover_models
from .vault import Vault, VaultError

router = APIRouter(prefix="/byok", tags=["byok"])


class KeyRequest(BaseModel):
    provider: str
    key: str = Field(min_length=1)
    base_url: str | None = None
    label: str = ""


class AskRequest(BaseModel):
    prompt: str
    chain: str | None = None
    max_tokens: int = Field(default=512, ge=1, le=32768)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)


def _configured(provider_id: str, vault: Vault) -> bool:
    provider = get_provider(provider_id)
    if any(os.environ.get(name) for name in provider.env):
        return True
    try:
        return vault.configured(provider_id)
    except VaultError:
        return False


@router.get("/providers")
def list_providers() -> dict[str, Any]:
    vault = Vault()
    rows = [
        {
            "id": provider.id,
            "label": provider.label,
            "family": provider.family,
            "free": provider.free,
            "configured": _configured(provider.id, vault),
            "base_url": provider.base_url,
        }
        for provider in PROVIDERS
    ]
    return {"count": len(rows), "providers": rows}


@router.get("/keys")
def list_keys() -> dict[str, Any]:
    try:
        return {"keys": Vault().entries()}
    except VaultError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/keys", status_code=201)
def add_key(payload: KeyRequest) -> dict[str, Any]:
    try:
        provider = get_provider(payload.provider)
        stored = Vault().put(
            provider.id, payload.key, base_url=payload.base_url, label=payload.label
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except VaultError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"provider": provider.id, "id": stored["id"], "duplicate": stored["duplicate"]}


@router.delete("/keys/{provider}")
def remove_key(provider: str, key_id: str | None = None) -> dict[str, Any]:
    try:
        removed = Vault().remove(provider, key_id)
    except VaultError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"provider": provider, "removed": removed}


@router.get("/models/{provider}")
def list_models(provider: str, manual: str | None = None) -> dict[str, Any]:
    try:
        entry = get_provider(provider)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if manual:
        return {"provider": provider, "source": "manual", "models": [manual]}
    vault = Vault()
    keys = vault.secrets_for(provider)
    key = keys[0] if keys else next(
        (os.environ[name] for name in entry.env if os.environ.get(name)), ""
    )
    found = discover_models(entry, key, vault.base_url_for(provider))
    return {
        "provider": provider,
        "source": found.source,
        "models": list(found.models),
        "error": found.error,
    }


@router.post("/ask")
def ask(payload: AskRequest) -> dict[str, Any]:
    vault = Vault()
    chain = payload.chain
    if not chain:
        chain = next(
            (
                f"{provider.id}:{provider.models[0]}"
                for provider in PROVIDERS
                if provider.models and _configured(provider.id, vault)
            ),
            "openai:gpt-4o-mini",
        )
    gateway = Gateway(vault=vault, ledger=UsageLedger())
    try:
        result = gateway.generate(
            payload.prompt,
            chain,
            max_tokens=payload.max_tokens,
            temperature=payload.temperature,
            offline_fallback=False,
        )
    except GatewayUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {**result.as_dict(), "chain": chain}
