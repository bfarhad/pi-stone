# 08 LLM providers

AI runs and the pi gateway need one LLM provider on the server. Pi-Stone talks to any OpenAI-compatible endpoint. The provider key is **write-only**: it is stored in `<data_dir>/llm-provider.key` (mode 0600), never returned by the API, never audited, and never sent to a host. Hosts reach the model only through the server's gateway with a per-run key.

## Presets
| Preset | For | Key |
|---|---|---|
| `openrouter` | OpenRouter (<https://openrouter.ai/api/v1>) | needed |
| `custom` | Any OpenAI-compatible endpoint. `https`, or `http` to localhost. | needed |
| `ollama` | A local or LAN [Ollama](https://ollama.com). The URL defaults to `http://localhost:11434` and `/v1` is added. `http` is allowed to localhost or a private IP address only, because Ollama has no TLS. | none: a stored key is dropped and never sent |

## Set it
Dashboard: **LLM provider**. Or the CLI (the key is read from a file or stdin, never an argument):

```sh
# OpenRouter or another hosted endpoint
pi-stonectl llm set --preset openrouter --models vendor/model --key-file ./key.txt
printf '%s' "$KEY" | pi-stonectl llm set --preset custom --base-url https://api.example.com/v1 --models my-model --key-file -

# Ollama on your LAN
pi-stonectl llm set --preset ollama --base-url http://192.168.1.10:11434 --models qwen3.5:4b

pi-stonectl llm test      # asks the provider whether it accepts the key; Ollama: lists pulled models and names missing ones
pi-stonectl llm show
pi-stonectl llm remove
```

Options: `--max-output-tokens N` (output cap per request), `--daily-tokens N` (daily token cap per host). Changes apply at once. You can also name a display name for each model on the dashboard page.

## Limits
- `llm.daily_tokens_per_host`: daily cap per host. `llm.daily_tokens_per_pi_user`: default 100000 per Unix account per UTC day for interactive pi on hosts, then `429`.
- `llm.probe_minutes`: how often the server tests the models (negative turns it off).
- `GET /v1/usage` shows token totals per host, model and pi user.

## Security notes
- The server sends your key only to the base URL you entered it for. Changing the base URL needs the key again.
- Cloud providers see prompts: host facts, recipe names and recipe output can be in them. Use Ollama or another local model when that is not acceptable.
- A small local model may answer badly or time out. Use `llm test` first, then try an AI run on a lab host.
- Prompts and model output are model and host text: treat them as untrusted.
