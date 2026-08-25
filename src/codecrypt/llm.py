"""talks to the llm (via openrouter) to find owasp top 10 vulns in a code chunk."""

import json
import os
import re
import time

import openai
from dotenv import load_dotenv

from .chunker import Chunk, render_chunk_code

load_dotenv()

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "stealth/ox-alpha")

_client = openai.OpenAI(
    api_key=OPENROUTER_API_KEY,
    base_url="https://openrouter.ai/api/v1",
)

VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}

SYSTEM_PROMPT = """You are an expert security auditor. Analyze the given code line-by-line \
and find vulnerabilities according to the OWASP Top 10. Respond with ONLY a valid JSON object, \
no markdown formatting, no explanation outside the JSON.

Return this exact structure:
{
  "vulnerabilities": [
    {
      "line_number": <int, the exact line number from the code as given>,
      "vulnerable_code": "<short snippet of the vulnerable line(s)>",
      "owasp_category": "<e.g. A03:2021 - Injection>",
      "vulnerability_type": "<e.g. SQL Injection>",
      "severity": "<Critical | High | Medium | Low>",
      "exploitability": "<Yes | No | Conditional - plus a 1-line reason>",
      "attack_scenario": "<1-2 line technical explanation of how this could be exploited>",
      "business_impact": "<1 line, plain language - what happens to the business/customers>",
      "fix_suggestion": "<short fix, 2-4 lines of code max, not a full rewrite>",
      "fix_time_estimate": "<5 min | 30 min | 2 hrs | 1 day>"
    }
  ]
}

If there are no vulnerabilities in the given code, return {"vulnerabilities": []}. \
Only flag real, specific issues - don't pad the list with generic best-practice nitpicks."""

STRICT_RETRY_SUFFIX = (
    "\n\nIMPORTANT: your last response could not be parsed as JSON. "
    "Respond with ONLY the raw JSON object, no markdown code fences, no commentary."
)


def _build_user_prompt(chunk: Chunk) -> str:
    return (
        f"File: {chunk.file_path}\n"
        f"Language: {chunk.language}\n"
        f"Lines {chunk.start_line}-{chunk.end_line}:\n\n"
        f"{render_chunk_code(chunk)}"
    )


def _strip_code_fences(text: str) -> str:
    """models love wrapping json in ```json ... ``` even when told not to."""
    text = text.strip()
    match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL)
    return match.group(1) if match else text


def _call_model(messages, use_json_mode: bool = True) -> str:
    """calls openrouter with basic backoff on rate limit / server errors."""
    params = {"model": OPENROUTER_MODEL, "messages": messages, "temperature": 0.1}
    if use_json_mode:
        params["response_format"] = {"type": "json_object"}

    max_attempts = 3
    for attempt in range(max_attempts):
        try:
            resp = _client.chat.completions.create(**params)
            return resp.choices[0].message.content or ""
        except openai.BadRequestError:
            # model probably doesn't support response_format - drop it and try once more, plain
            if use_json_mode:
                return _call_model(messages, use_json_mode=False)
            raise
        except (openai.RateLimitError, openai.APIStatusError, openai.APIConnectionError) as e:
            if attempt == max_attempts - 1:
                raise
            time.sleep(2 ** attempt)  # 1s, 2s, then give up


def _parse_vulnerabilities(raw_text: str):
    """returns a list of vuln dicts, or None if the response isn't parseable json."""
    cleaned = _strip_code_fences(raw_text)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        return None

    vulns = data.get("vulnerabilities") if isinstance(data, dict) else data
    if not isinstance(vulns, list):
        return None

    return vulns


def _normalize_severity(value) -> str:
    if isinstance(value, str):
        for s in VALID_SEVERITIES:
            if value.strip().lower() == s.lower():
                return s
    # model gave something weird, don't crash scoring later - just default it
    return "Medium"


def analyze_chunk(chunk: Chunk) -> list:
    """runs the llm on one chunk, returns a list of vuln dicts (each tagged with file path).

    empty list is a valid outcome (no vulns found). on unrecoverable failure,
    also returns an empty list but the caller should check `errors` separately
    via analyze_chunk_safe if it needs to know that happened.
    """
    user_prompt = _build_user_prompt(chunk)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    raw = _call_model(messages)
    vulns = _parse_vulnerabilities(raw)

    if vulns is None:
        # retry once with a stricter instruction, same chunk
        messages.append({"role": "assistant", "content": raw})
        messages.append({"role": "user", "content": STRICT_RETRY_SUFFIX})
        raw = _call_model(messages, use_json_mode=False)
        vulns = _parse_vulnerabilities(raw)

    if vulns is None:
        raise ValueError(f"could not parse llm response for {chunk.file_path} "
                          f"lines {chunk.start_line}-{chunk.end_line}")

    results = []
    for v in vulns:
        if not isinstance(v, dict) or "line_number" not in v:
            continue  # malformed entry, skip it rather than crash the whole chunk
        v["severity"] = _normalize_severity(v.get("severity"))
        v["file"] = chunk.file_path
        results.append(v)

    return results
