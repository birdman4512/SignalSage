"""Google Gemini backend (free tier available via Google AI Studio)."""

import asyncio
import functools
import logging
import re
import time
from collections import deque
from pathlib import Path

import httpx

from .base import BaseLLM, LLMRateLimitError

logger = logging.getLogger(__name__)

API_BASE = "https://generativelanguage.googleapis.com/v1beta"
UPLOAD_URL = "https://generativelanguage.googleapis.com/upload/v1beta/files"

# JSON Schema keywords Gemini's responseJsonSchema is known to accept. Anything
# else (e.g. minLength/maxLength) is dropped rather than risking a 400; the
# summarizer validates the parsed output itself, so nothing is lost.
_SCHEMA_KEYS = {
    "type",
    "properties",
    "required",
    "items",
    "enum",
    "description",
    "title",
    "additionalProperties",
    "anyOf",
    "minItems",
    "maxItems",
    "minimum",
    "maximum",
    "format",
}

# A per-minute 429 is worth waiting out; a per-day one (retryDelay of hours, or
# none at all) is surfaced immediately as LLMRateLimitError.
_MAX_RETRY_WAIT = 65.0
_TRANSCRIBE_PROMPT = (
    "Transcribe this podcast episode as plain text, as close to verbatim as possible. "
    "No timestamps and no commentary. Use speaker names only where they are clear. "
    "Leave out advertisements and sponsor reads."
)
_MAX_RETRIES = 2
# The embedding free tier allows 100 texts per rolling minute (each text in a
# batch counts as a request); stay under it with some margin.
_EMBED_TEXTS_PER_MINUTE = 80


def _clean_schema(schema):
    if isinstance(schema, dict):
        out = {}
        for key, value in schema.items():
            if key not in _SCHEMA_KEYS:
                continue
            if key == "properties" and isinstance(value, dict):
                out[key] = {name: _clean_schema(sub) for name, sub in value.items()}
            else:
                out[key] = _clean_schema(value)
        return out
    if isinstance(schema, list):
        return [_clean_schema(item) for item in schema]
    return schema


def _retry_delay(body: dict) -> float | None:
    """Seconds from a google.rpc.RetryInfo detail (e.g. "37s"), if present."""
    for detail in (body.get("error") or {}).get("details") or []:
        delay = detail.get("retryDelay") if isinstance(detail, dict) else None
        if delay:
            match = re.fullmatch(r"([\d.]+)s", str(delay))
            if match:
                return float(match.group(1))
    return None


class GeminiLLM(BaseLLM):
    """
    Calls Google's Gemini API (generateContent) directly over HTTPS.

    Get a free API key: https://aistudio.google.com/apikey
    Free-tier quotas are per model and change often — check
    https://ai.google.dev/gemini-api/docs/rate-limits. Note that Google may use
    free-tier prompts and responses to improve its products.
    """

    def __init__(
        self,
        api_key: str,
        model: str = "gemini-flash-lite-latest",
        timeout: int = 120,
        temperature: float = 0,
        min_interval: float = 6.0,
        thinking_budget: int | None = None,
        http_client: httpx.AsyncClient | None = None,
        embedding_model: str = "gemini-embedding-001",
        fallback_models: list[str] | None = None,
    ) -> None:
        self.api_key = api_key
        self.model = model.removeprefix("models/")
        self.fallback_models = [
            m.strip().removeprefix("models/")
            for m in (fallback_models or [])
            if isinstance(m, str) and m.strip()
        ]
        self.timeout = timeout
        self.temperature = temperature
        self.min_interval = float(min_interval)
        self.thinking_budget = thinking_budget
        self._client = http_client
        # Serialise calls and space them out so a burst of digest topics stays
        # under the free tier's requests-per-minute cap instead of tripping 429s.
        self._lock = asyncio.Lock()
        self._last_call = 0.0
        # Per-model quota cooldown when a non-retryable 429 hits.
        self._quota_until: dict[str, float] = {}
        # Embedding models have their own quota, so their calls don't queue
        # behind (or count against the spacing of) generateContent calls.
        self.embedding_model = embedding_model.removeprefix("models/")
        self._embed_lock = asyncio.Lock()
        self._embed_sent: deque[tuple[float, int]] = deque()
        logger.info("Gemini LLM: model=%s min_interval=%.1fs", self.model, self.min_interval)

    def _payload(self, system: str, user: str, max_tokens: int, json_mode: bool, json_schema):
        config: dict = {"maxOutputTokens": max_tokens, "temperature": self.temperature}
        if self.thinking_budget is not None:
            # Only sent when configured: gemini-2.5 models accept a budget (0 =
            # off), but gemini-3.x rejects thinkingBudget with a 400. Flash-Lite
            # models don't think by default, so omitting it is the safe default.
            config["thinkingConfig"] = {"thinkingBudget": int(self.thinking_budget)}
        if json_mode:
            config["responseMimeType"] = "application/json"
            if json_schema:
                config["responseJsonSchema"] = _clean_schema(json_schema)
        return {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": config,
        }

    async def _wait_turn(self) -> None:
        wait = self._last_call + self.min_interval - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_call = time.monotonic()

    async def _post(
        self,
        client: httpx.AsyncClient,
        payload: dict,
        timeout: float | None = None,
        url: str | None = None,
        wait=None,
    ) -> dict:
        url = url or f"{API_BASE}/models/{self.model}:generateContent"
        headers = {"x-goog-api-key": self.api_key}
        for attempt in range(_MAX_RETRIES + 1):
            await (wait or self._wait_turn)()
            resp = await client.post(
                url, json=payload, headers=headers, timeout=timeout or self.timeout
            )
            if resp.status_code != 429:
                break
            try:
                body = resp.json()
            except ValueError:
                body = {}
            delay = _retry_delay(body)
            message = (body.get("error") or {}).get("message") or resp.text
            if delay is None or delay > _MAX_RETRY_WAIT or attempt == _MAX_RETRIES:
                hint = f" (retry in ~{int(delay)}s)" if delay else ""
                raise LLMRateLimitError(f"Gemini free-tier quota exhausted{hint}: {message}")
            logger.warning("Gemini 429; retrying in %.0fs", delay)
            await asyncio.sleep(delay)
        if resp.status_code in (400, 403) and "API key" in resp.text:
            raise RuntimeError("Invalid Gemini API key — check GEMINI_API_KEY in .env")
        if resp.status_code >= 400:
            raise RuntimeError(f"Gemini API error {resp.status_code}: {resp.text[:500]}")
        return resp.json()

    async def complete(
        self,
        system: str,
        user: str,
        max_tokens: int = 1024,
        json_mode: bool = False,
        json_schema: dict | None = None,
    ) -> str:
        payload = self._payload(system, user, max_tokens, json_mode, json_schema)
        models = list(dict.fromkeys([self.model, *self.fallback_models]))
        now = time.monotonic()
        active_models = [m for m in models if now >= self._quota_until.get(m, 0.0)]
        if not active_models:
            wait_s = int(min(self._quota_until.get(m, now) for m in models) - now)
            raise LLMRateLimitError(
                f"Gemini free-tier quota cooldown active across configured models (~{max(1, wait_s)}s remaining)"
            )
        last_rate_limit: LLMRateLimitError | None = None
        data: dict | None = None
        async with self._lock:
            for idx, model_name in enumerate(active_models):
                url = f"{API_BASE}/models/{model_name}:generateContent"
                try:
                    if self._client is not None:
                        data = await self._post(self._client, payload, url=url)
                    else:
                        async with httpx.AsyncClient() as client:
                            data = await self._post(client, payload, url=url)
                    break
                except LLMRateLimitError as exc:
                    self._quota_until[model_name] = time.monotonic() + 900.0
                    last_rate_limit = exc
                    if idx + 1 < len(active_models):
                        logger.warning(
                            "Gemini model %s rate-limited; falling back to %s",
                            model_name,
                            active_models[idx + 1],
                        )
                        continue
                    raise
                except httpx.TimeoutException:
                    raise RuntimeError(f"Gemini request timed out after {self.timeout}s")
                except httpx.TransportError as exc:
                    raise RuntimeError(f"Cannot reach the Gemini API: {exc}")
        if data is None:
            raise last_rate_limit or LLMRateLimitError("Gemini quota exhausted")

        blocked = (data.get("promptFeedback") or {}).get("blockReason")
        if blocked:
            raise RuntimeError(f"Gemini blocked the prompt: {blocked}")
        candidates = data.get("candidates") or []
        if not candidates:
            raise RuntimeError(f"Unexpected Gemini response format: {data}")
        candidate = candidates[0]
        reason = candidate.get("finishReason")
        if reason == "MAX_TOKENS":
            raise ValueError("Gemini output reached its token limit; response is incomplete")
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        if not text and reason not in (None, "STOP"):
            raise RuntimeError(f"Gemini returned no text (finishReason={reason})")
        return text

    async def _wait_embed_turn(self, count: int) -> None:
        """Wait until *count* more texts fit in the rolling one-minute window."""
        count = min(count, _EMBED_TEXTS_PER_MINUTE)
        while True:
            now = time.monotonic()
            while self._embed_sent and self._embed_sent[0][0] <= now - 60:
                self._embed_sent.popleft()
            if sum(n for _, n in self._embed_sent) + count <= _EMBED_TEXTS_PER_MINUTE:
                self._embed_sent.append((now, count))
                return
            await asyncio.sleep(self._embed_sent[0][0] + 60 - now + 0.1)

    async def embed(self, texts: list[str], dimensions: int = 256) -> list[list[float]]:
        """One embedding per text, in order, from a single batchEmbedContents call.

        Up to 100 texts per call (the API's batch limit). Vectors are returned
        as the API gives them; callers normalise before comparing.
        """
        if not texts:
            return []
        if len(texts) > 100:
            raise ValueError("embed() takes at most 100 texts per call")
        model = f"models/{self.embedding_model}"
        payload = {
            "requests": [
                {
                    "model": model,
                    "content": {"parts": [{"text": text[:2000]}]},
                    "taskType": "SEMANTIC_SIMILARITY",
                    "outputDimensionality": int(dimensions),
                }
                for text in texts
            ]
        }
        url = f"{API_BASE}/{model}:batchEmbedContents"
        async with self._embed_lock:
            wait = functools.partial(self._wait_embed_turn, len(texts))
            try:
                if self._client is not None:
                    data = await self._post(self._client, payload, url=url, wait=wait)
                else:
                    async with httpx.AsyncClient() as client:
                        data = await self._post(client, payload, url=url, wait=wait)
            except httpx.TimeoutException:
                raise RuntimeError(f"Gemini embedding request timed out after {self.timeout}s")
            except httpx.TransportError as exc:
                raise RuntimeError(f"Cannot reach the Gemini API: {exc}")
        vectors: list[list[float]] = []
        for entry in data.get("embeddings") or []:
            values = entry.get("values") if isinstance(entry, dict) else None
            if not isinstance(values, list) or not values:
                raise ValueError("Gemini returned an unexpected embedding response")
            if not all(isinstance(x, (int, float)) for x in values):
                raise ValueError("Gemini returned an unexpected embedding response")
            vectors.append([float(x) for x in values])
        if len(vectors) != len(texts):
            raise ValueError("Gemini returned an unexpected embedding response")
        return vectors

    # ------------------------------------------------------------------ #
    # Audio transcription (podcast episodes) via the Files API            #
    # ------------------------------------------------------------------ #
    async def transcribe(self, path: str, mime_type: str, timeout: float = 600) -> str | None:
        """Transcribe a local audio file; returns plain text, or None if nothing came back.

        Uploads the file (Files API, kept by Google for at most 48 h, deleted
        here as soon as the transcript is back), waits for it to be processed,
        then asks the model for a plain transcript. A transcript cut short by
        the output limit is still returned: the summary step only needs the
        passages relevant to the episode.
        """
        headers = {"x-goog-api-key": self.api_key}
        data = await asyncio.to_thread(Path(path).read_bytes)
        async with httpx.AsyncClient(timeout=timeout) as client:
            start = await client.post(
                UPLOAD_URL,
                headers={
                    **headers,
                    "X-Goog-Upload-Protocol": "resumable",
                    "X-Goog-Upload-Command": "start",
                    "X-Goog-Upload-Header-Content-Length": str(len(data)),
                    "X-Goog-Upload-Header-Content-Type": mime_type,
                },
                json={"file": {"display_name": Path(path).name}},
            )
            start.raise_for_status()
            upload_url = start.headers.get("x-goog-upload-url")
            if not upload_url:
                raise RuntimeError("Gemini upload did not return an upload URL")
            done = await client.post(
                upload_url,
                headers={"X-Goog-Upload-Offset": "0", "X-Goog-Upload-Command": "upload, finalize"},
                content=data,
            )
            done.raise_for_status()
            del data
            file = done.json().get("file") or {}
            name, uri = file.get("name"), file.get("uri")
            if not name or not uri:
                raise RuntimeError(f"Unexpected Gemini upload response: {file}")
            try:
                state = file.get("state")
                for _ in range(60):  # processing is usually a few seconds
                    if state != "PROCESSING":
                        break
                    await asyncio.sleep(5)
                    poll = await client.get(f"{API_BASE}/{name}", headers=headers)
                    poll.raise_for_status()
                    state = poll.json().get("state")
                if state != "ACTIVE":
                    raise RuntimeError(f"Gemini could not process the audio (state={state})")
                payload = {
                    "contents": [
                        {
                            "role": "user",
                            "parts": [
                                {"fileData": {"mimeType": mime_type, "fileUri": uri}},
                                {"text": _TRANSCRIBE_PROMPT},
                            ],
                        }
                    ],
                    "generationConfig": {"maxOutputTokens": 30000, "temperature": 0},
                }
                async with self._lock:
                    result = await self._post(client, payload, timeout=timeout)
            finally:
                try:
                    await client.delete(f"{API_BASE}/{name}", headers=headers)
                except httpx.HTTPError:
                    pass  # the Files API deletes it after 48 h anyway
        candidates = result.get("candidates") or []
        parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought")).strip()
        return text or None
