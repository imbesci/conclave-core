"""The models an admin has enabled for each provider, and the rules a change to them must keep."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

MAX_MODELS_PER_PROVIDER = 10
PROVIDER_NAMES = {"openrouter": "OpenRouter", "bedrock": "Amazon Bedrock"}
# Taken as the lead model when an admin switches provider without naming one.
_PREFERRED_LEAD = {
    "openrouter": "anthropic/claude-sonnet-4.5",
    "bedrock": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
}
SCRIPTED_POOL = [
    {
        "id": "planner",
        "name": "Offline Demo Planner",
        "note": "Scripted demo that needs no model. It is the only choice while the demo provider is on.",
    }
]
_OPENROUTER_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._:/+-]{1,180}$")
# Bedrock takes a model ID, or the ARN of something its Converse call can run. The agents service (bedrock-models.ts) and
# the admin page (bedrock.ts) check the same shapes.
_BEDROCK_ID = r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[a-z0-9]+)*"
_BEDROCK_ID_RE = re.compile(_BEDROCK_ID)
_BEDROCK_ARN_RE = re.compile(
    r"arn:aws(?:-[a-z]+)*:bedrock:[a-z]{2,4}(?:-[a-z]+)+-[0-9]{1,2}:"
    rf"(?::foundation-model/{_BEDROCK_ID}"
    r"|[0-9]{12}:(?:inference-profile/[A-Za-z0-9.:-]+"
    r"|(?P<opaque>application-inference-profile/[A-Za-z0-9.:-]+|(?:provisioned-model|custom-model-deployment)/[a-z0-9]{12})))"
)

_OPUS = "Hardest reasoning and long documents. Slower, and among the most expensive."
_SONNET = "Strong all-rounder for analysis, writing and tool use. Medium speed and cost."
_HAIKU = "Quick lookups, summaries and simple steps. Fast and cheap."


def _pool(*rows: tuple[str, str, str]) -> list[dict[str, str]]:
    return [{"id": i, "name": n, "note": t} for i, n, t in rows]


# What a new install starts with. Migration 0042 sets the same lists as the column's default; a test keeps them equal.
DEFAULT_MODEL_POOLS: dict[str, list[dict[str, str]]] = {
    "openrouter": _pool(
        ("anthropic/claude-opus-4.6", "Claude Opus 4.6", _OPUS),
        ("anthropic/claude-sonnet-4.6", "Claude Sonnet 4.6", _SONNET),
        ("anthropic/claude-sonnet-4.5", "Claude Sonnet 4.5", _SONNET),
        ("anthropic/claude-haiku-4.5", "Claude Haiku 4.5", _HAIKU),
        ("openai/gpt-5.4", "GPT-5.4", "Hard reasoning, code and calculations. Slower and more expensive."),
        ("openai/gpt-5-mini", "GPT-5 Mini", "Routine steps that still need some reasoning. Fast and cheap."),
        ("openai/gpt-4.1", "GPT-4.1", "Following instructions closely without a thinking step. Medium speed and cost."),
        ("google/gemini-3.1-pro-preview", "Gemini 3.1 Pro", "Long documents, charts and images. Medium speed, higher cost."),
        ("google/gemini-3.5-flash", "Gemini 3.5 Flash", "Reading a lot of material quickly. Fast, lower cost."),
        ("deepseek/deepseek-r1-0528", "DeepSeek R1", "Step-by-step reasoning on a budget. Slow, but cheap."),
    ),
    "bedrock": _pool(
        ("us.anthropic.claude-opus-4-6-v1", "Claude Opus 4.6", _OPUS),
        ("us.anthropic.claude-sonnet-4-6", "Claude Sonnet 4.6", _SONNET),
        ("us.anthropic.claude-sonnet-4-5-20250929-v1:0", "Claude Sonnet 4.5", _SONNET),
        ("us.anthropic.claude-opus-4-5-20251101-v1:0", "Claude Opus 4.5", _OPUS),
        ("us.anthropic.claude-haiku-4-5-20251001-v1:0", "Claude Haiku 4.5", _HAIKU),
        ("amazon.nova-pro-v1:0", "Amazon Nova Pro", "General work on text and images. Medium speed, lower cost."),
        ("amazon.nova-2-lite-v1:0", "Amazon Nova 2 Lite", "Simple, high-volume steps. Fast and cheap."),
    ),
}


class EnabledModelIn(BaseModel):
    id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=80)
    note: str = Field(default="", max_length=200)
    # The model behind a Bedrock ARN that doesn't say it, so agents know its limits and its price.
    base_model: str = Field(default="", max_length=200)

    @field_validator("id", "name", "note", "base_model", mode="before")
    @classmethod
    def _one_line(cls, value: Any) -> Any:
        return " ".join(value.split()) if isinstance(value, str) else value

    def row(self) -> dict[str, str]:
        return self.model_dump(exclude=None if self.base_model else {"base_model"})


def _id_problem(provider: str, m: EnabledModelIn) -> str | None:
    if provider == "openrouter":
        if not _OPENROUTER_MODEL_ID_RE.fullmatch(m.id):
            return f"invalid OpenRouter model ID {m.id!r}: use 'provider/model' (e.g. 'anthropic/claude-sonnet-4.5')"
        return "a base model is only for Amazon Bedrock ARNs" if m.base_model else None
    arn = _BEDROCK_ARN_RE.fullmatch(m.id)
    if not arn and m.id.startswith("arn:"):
        return (
            f"invalid Amazon Bedrock ARN {m.id!r}: use the full ARN of a foundation model, inference profile, application "
            "inference profile, provisioned model or custom model deployment"
        )
    if not arn and not _BEDROCK_ID_RE.fullmatch(m.id):
        return f"invalid Amazon Bedrock model ID {m.id!r}: use a model ID (e.g. 'us.anthropic.claude-sonnet-4-6') or an ARN"
    if m.base_model and not (arn and arn["opaque"]):
        return f"{m.id} already says which model it is: leave its base model blank"
    if arn and arn["opaque"] and not m.base_model:
        return f"{m.id} doesn't say which model it runs: give its base model (e.g. 'anthropic.claude-sonnet-4-6')"
    if m.base_model and not _BEDROCK_ID_RE.fullmatch(m.base_model):
        return f"invalid base model {m.base_model!r}: use a Bedrock model ID (e.g. 'anthropic.claude-sonnet-4-6')"
    return None


def _ids(pool: Iterable[dict[str, str]]) -> set[str]:
    return {m["id"] for m in pool}


def merge_pools(current: dict[str, Any], change: dict[str, list[EnabledModelIn]] | None) -> dict[str, Any]:
    """The pools after a change that may name only some providers. Refuses a list that breaks the rules."""
    pools = {p: list(current.get(p) or []) for p in PROVIDER_NAMES}
    for provider, models in (change or {}).items():
        name = PROVIDER_NAMES[provider]
        if len(models) > MAX_MODELS_PER_PROVIDER:
            raise HTTPException(400, f"{name} can have at most {MAX_MODELS_PER_PROVIDER} enabled models")
        seen: set[str] = set()
        for m in models:
            if problem := _id_problem(provider, m):
                raise HTTPException(400, problem)
            if m.id in seen:
                raise HTTPException(400, f"{m.id} is listed twice for {name}")
            seen.add(m.id)
        pools[provider] = [m.row() for m in models]
    return pools


def carried_defaults(provider: str, pools: dict[str, Any], lead: str, specialist: str) -> tuple[str, str]:
    """Defaults for a provider just switched to, when the admin named none: the old ones belong to the old provider."""
    if provider not in PROVIDER_NAMES or not pools[provider]:
        return lead, specialist
    ids = _ids(pools[provider])
    if lead not in ids:
        lead = _PREFERRED_LEAD[provider] if _PREFERRED_LEAD[provider] in ids else pools[provider][0]["id"]
    return lead, specialist if specialist in ids else ""


def check_defaults(provider: str, pools: dict[str, Any], lead: str, specialist: str) -> None:
    """Both defaults must be enabled for the provider in use. A blank specialist means the lead model.

    With no provider chosen here the agents service's own settings choose it, and core can't see them. Either
    provider's list will do then, and a blank lead leaves the model to those settings too.
    """
    if provider == "scripted":
        return
    for p in [provider] if provider else PROVIDER_NAMES:
        if not pools[p]:
            raise HTTPException(400, f"{PROVIDER_NAMES[p]} needs at least one enabled model")
    if provider and not lead:
        raise HTTPException(400, f"choose a lead model from the models enabled for {PROVIDER_NAMES[provider]}")
    allowed = _ids(m for p in ([provider] if provider else PROVIDER_NAMES) for m in pools[p])
    where = f"for {PROVIDER_NAMES[provider]}" if provider else "for any provider"
    for label, model in (("lead", lead), ("specialist", specialist)):
        if model and model not in allowed:
            raise HTTPException(400, f"the {label} model {model!r} is not enabled {where}: enable it, or choose another")


def runtime_models(pc: dict[str, Any]) -> list[dict[str, str]]:
    """The enabled models of the provider in use, for the agents service."""
    provider = pc.get("model_provider") or os.environ.get("CONCLAVE_MODEL_PROVIDER", "").strip()
    if provider not in PROVIDER_NAMES:
        provider = "scripted"
    pool = SCRIPTED_POOL if provider == "scripted" else pc["model_pools"].get(provider) or []
    return [{"provider": provider, **m} for m in pool]


def require_enabled_model(pc: dict[str, Any], model_id: str | None) -> None:
    """Refuse to save or queue work on a model no admin has enabled. Blank means the default."""
    wanted = (model_id or "").strip()
    if not wanted:
        return
    provider = pc.get("model_provider") or ""
    if provider == "scripted":
        allowed = _ids(SCRIPTED_POOL)
    else:
        allowed = _ids(m for p in ([provider] if provider else PROVIDER_NAMES) for m in pc["model_pools"].get(p) or [])
    if wanted not in allowed:
        raise HTTPException(400, f"the model {wanted!r} is not enabled: choose one of the enabled models, or the default")
