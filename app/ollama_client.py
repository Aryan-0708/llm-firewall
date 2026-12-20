"""Thin async client for Ollama's /api/chat endpoint (non-streaming only)."""
import httpx


class OllamaError(Exception):
    """Ollama was unreachable, timed out, or returned something unusable."""


class OllamaTimeout(OllamaError):
    pass


async def chat(client: httpx.AsyncClient, model: str, user_message: str) -> str:
    """Send one user message to Ollama and return the assistant's text.

    stream=False is deliberate: the output guard (Phase 3) needs the full
    text before anything is returned to the user.
    """
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": user_message}],
        "stream": False,
    }
    try:
        resp = await client.post("/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()
        return data["message"]["content"]
    except httpx.TimeoutException as exc:
        raise OllamaTimeout("Ollama timed out") from exc
    except httpx.HTTPStatusError as exc:
        raise OllamaError(f"Ollama returned HTTP {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:  # connection refused, DNS, etc.
        raise OllamaError("Could not reach Ollama") from exc
    except (ValueError, KeyError, TypeError) as exc:  # bad JSON / unexpected shape
        raise OllamaError("Unexpected response format from Ollama") from exc


async def is_up(client: httpx.AsyncClient) -> bool:
    """Cheap reachability check used by /health (GET /api/tags lists models)."""
    try:
        resp = await client.get("/api/tags", timeout=3.0)
        return resp.status_code == 200
    except httpx.HTTPError:
        return False