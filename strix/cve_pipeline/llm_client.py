from __future__ import annotations

import json
import re
from typing import Any

import litellm

from strix.config.config import resolve_llm_config
from strix.llm.utils import resolve_strix_model


def complete(
    system: str,
    user: str,
    *,
    json_mode: bool = False,
    temperature: float = 0.2,
) -> str:
    model_name, api_key, api_base = resolve_llm_config()
    if not model_name:
        raise RuntimeError("STRIX_LLM is not configured")

    litellm_model, _ = resolve_strix_model(model_name)
    litellm_model = litellm_model or model_name

    kwargs: dict[str, Any] = {
        "model": litellm_model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": temperature,
    }
    if api_key:
        kwargs["api_key"] = api_key
    if api_base:
        kwargs["api_base"] = api_base
    if json_mode:
        kwargs["response_format"] = {"type": "json_object"}

    response = litellm.completion(**kwargs)
    content = response.choices[0].message.content
    if not content:
        raise RuntimeError("Empty LLM response")
    return str(content).strip()


def complete_json(system: str, user: str) -> dict[str, Any]:
    text = complete(system, user, json_mode=True)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            return json.loads(match.group(0))
        raise
