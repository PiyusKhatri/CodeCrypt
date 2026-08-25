# CodeCrypt
Static Application Security Testing (SAST) Tool powered by LLM reasoning

## Quick start

Run a scan:

```bash
python /home/runner/work/CodeCrypt/CodeCrypt/codecrypt_sast.py /path/to/source
```

Optional JSON output:

```bash
python /home/runner/work/CodeCrypt/CodeCrypt/codecrypt_sast.py /path/to/source --json
```

## LLM reasoning mode

By default, findings include local heuristic reasoning.
If you configure an OpenAI-compatible endpoint, CodeCrypt will ask the model for reasoning:

- `CODECRYPT_LLM_API_URL` (for example `https://api.openai.com/v1/chat/completions`)
- `CODECRYPT_LLM_API_KEY`
- `CODECRYPT_LLM_MODEL` (defaults to `gpt-4o-mini`)
