# CLAUDE.md

Guidance for Claude Code when working in this repository. User-facing docs: [README.md](README.md) (features, config, operations) and [docs/setup.md](docs/setup.md) (Slack/Discord/API key setup). Deployment: [deploy/README.md](deploy/README.md).

## What it is

An async Python 3.14 bot for Slack (and optionally Discord) that:

1. **Enriches IOCs** posted in channels (IPs, domains, URLs, hashes, emails, CVEs, ASNs) by querying threat-intel providers in parallel, then adds a short Gemini assessment. `!osint` runs deeper lookups.
2. **Posts personalized news digests**: collects feeds into SQLite every 15 minutes, scores articles against an interest profile, and summarizes the selected ones with Google Gemini (the only LLM backend).

Runs as one Docker container. Production is a GCP e2-micro (1 GB RAM) that auto-deploys `main`.

## Commands

```bash
pip install --require-hashes -r requirements.lock && pip install -r requirements-dev.txt
pytest                                   # all tests; no live network calls (respx mocks)
ruff check signalsage tests && ruff format --check signalsage tests
mypy signalsage --ignore-missing-imports
python -m signalsage.main                # run locally (needs .env)
docker compose up -d --build             # run in Docker
```

CI (`.github/workflows/ci.yml`, job **`Lint & Test`**) runs ruff, format check, mypy, pytest with a 55% coverage floor, and validates the shipped config; a separate job runs `pip-audit`. `docker.yml` builds the image and scans it. **Auto-deploy only ships commits whose `Lint & Test` check passed**, so keep that job name.

## Layout

```
signalsage/
  main.py          process wiring: config → providers → LLM → bots → scheduler → health server
  bootstrap.py     PROVIDERS registry + build_providers() + build_llm() (Gemini, or None without a key)
  config.py        YAML load with ${ENV:-default} substitution, *.local.yaml merge, validation
  scheduler.py     APScheduler: cron topics, watch-mode polling, collection, active-hours gate
  observability.py /health/live, /health/ready, /metrics on :8080; logging setup
  ioc/             extractor.py (regex + defang), processor.py (parallel lookups + TTL cache)
  intel/           base.py (BaseProvider, IntelResult) + one file per provider
  llm/             base.py (BaseLLM, LLMRateLimitError), gemini.py (REST via httpx, no SDK)
  digest/
    collection.py  feed/page/Reddit collection, article text fetch (SSRF-checked redirects)
    fetcher.py     feed parsing, HTML extraction, podcast audio download for transcription
    store.py       SQLite store (articles, decisions, outbox, deliveries, feedback); migrations.py
    ranking.py     score_article(), canonical URLs, near-duplicate detection
    routing.py     routing settings, keyword/embedding decision helpers, daily call budgets
    pipeline.py    DigestPipeline: collect, route, prepare (fetch + enrichers), publish (sets up a Run), flush
    stages.py      publish stages (dedupe→filter→score→alert→cluster→select→summarize→headlines→enqueue), facts_match
    themes.py      developing stories: bursting-term shortlist, theme settings, link items (pipeline.publish_themes posts them)
    adapters.py    source `kind` parsers (leak-site trackers) → stories with `facts` and `identity_key`
    enrichers.py   ENRICHERS (cves, hibp_domain) and facts summaries (no model call)
    summarizer.py  prompts + validation; single and batched (judge_relevance_batch, summarize_batch)
    transcripts.py published show transcripts; watch.py runtime keyword store; reddit.py API client
  bots/            slack.py, discord_bot.py, commands.py (shared !digest/!osint/!breach), formatter.py, auth.py
config/config.yaml            committed defaults;  config/config.local.yaml  install-private (gitignored)
config/sources.yaml           central source list (topics: pins, share: false); sources.local.yaml private
config/digests/*.yaml         one topic per file;  *.local.yaml              private topics (gitignored)
deploy/autodeploy.sh          cron pull-deploy gated on CI
```

## How the digest works

- **Collection** runs every `collection_minutes`, independent of posting schedules. Each source's checkpoint commits with its articles. A fresh store imports only `bootstrap_days` of history.
- **Routing** (`pipeline.route`, after each collection): recent stories from every source are offered to each topic with a `description`. Headline keyword matches link straight away (when `keywords: on`; shadow by default, since generic keywords over-match). Every `interval_minutes`, the rest are embedded (newest first, `embed_batch_size` per call paced to the free tier's 100 texts/minute, `max_embed_per_pass`, rolling `max_embed_stories_per_day`) via `GeminiLLM.embed` → `batchEmbedContents`; 256-dim unit vectors are stored in `embeddings`, keyed by model/size, pruned after 14 days unless voted; and compared with each topic's profile (`routing.TopicProfile`: the mean of its own, non-routed stories from `example_days`, with a 10th-percentile floor; needs `min_examples`). A candidate routes when the story is above that floor and closer to it than to every other topic, its home topics included, by `margin_route`; near misses (`margin_uncertain`) and topics without a profile go to the model. The uncertain middle goes to Gemini in batches (`summarizer.route_batch`, topic names as a JSON-schema enum), within a rolling `max_ai_calls_per_day`. Each stage is `off`/`shadow`/`on`. A routed link sets `topic_articles.routed`, which makes `publish` skip the relevance check; `routes` records each story's decision so it's routed once. Shadow stages (the default for all three) record their decisions in `routes.topics` and log them side by side, but don't link. Sources pinned to no topic are collected under the `_shared` checkpoint name.
- **Stages**: `publish` builds a `stages.Run` and runs the topic's stages (`topic.stages` or `DEFAULT_STAGES`). Topic options `filter` (facts criteria), `enrich`, `summarize` (auto/llm/facts) and `repost_window_hours` configure them; register new stages/enrichers/adapters with their decorators. Stories with `facts` (from an adapter) are never fetched and default to a facts card. A source's `share_when` limits which of its stories routing sees. The urgent pass (`pipeline.publish_urgent`) runs every topic's stages up to `summarize` with `defer_preparation`, ranks the results together with `rank_key`, and spends the remaining 24 h cap on the best. Watch topics join only through `urgent_keywords`; each poll runs the pass for that topic (`_urgent_pass(only=topic)`) before its own alerts, whose reservations include the urgent channel's, so a listing goes to one channel. Without a Gemini key, only facts stories are scored and posted; `alert_min_affected` (`ranking.affected_count`) makes a stated count of people/records an alert criterion. `dedupe` and `cluster` run in a thread, and `similar_story` caches per-story features (`_story_key`): a 1,400-candidate topic took 7–15 min on the e2-micro, blocking the loop.
- **Selection** (`select` stage): candidates not yet reserved for a destination are scored (`ranking.score_article`) and ranked by score less `age_penalty_per_day` (0.5) per day of age, so stories that miss a run stay candidates (up to `max_article_age_days`) but fade against fresh ones. Headline matches score full weight, excerpt matches half. A topic with no keywords is "open" (base score 3). At most `top_n * 2` distinct stories form the window; those below `minimum_score` go to Gemini in **one batched relevance call**. A story judged relevant but past the cut gets state `relevant` (per profile), so later runs take it without asking again. Headline-only links are `deliveries.headline=1`: `store.reservations` leaves them out unless `include_headlines` (used only to stop a second headline link), and a later full delivery replaces the row. `stages.earlier_label` sets the card's `earlier` marker ("earlier headline", "N days old").
- **Summaries**: selected articles get full text (`prepare`), then **one batched summary call** (`summarizer.batch_size`, default 8). Every summary must return its exact `art_id` and a **verbatim evidence quote** from its own source text (`_check_summary`); failures get one batched retry, then fall back to a quoted excerpt (`excerpt_summary`). On `LLMRateLimitError` (daily quota gone) stories post as quoted excerpts, uncached.
- **Dedupe** (`ranking.similar_story`): same link; close headline *and* content; same CVE within 48 h with the same development category (`_DEVELOPMENTS`: exploited/patched/poc/ransomware/emergency), so follow-ups stay separate; or embedding cosine ≥ `_SAME_STORY_SIMILARITY` (0.88) **plus** headline overlap ≥ 0.3. Different CVEs never merge. Embeddings alone are not enough: unrelated stories sit at p50 0.77, p99 0.88. `max_per_source` caps one source per run. A new version of a URL already delivered to a destination waits `repost_window_hours` (24) from that delivery (`store.reservations` adds recent identities to the reserved keys); live blogs otherwise re-post on every headline edit.
- **Themes** (`digest.themes`, `pipeline.publish_themes`): per channel in `themes.channels`, after collection every `interval_minutes` and before each of that channel's topic digests (`scheduler._theme_pass`, `max_age=600`). The pool is the latest versions from the channel's topics in `window_hours`, not rejected everywhere, without `facts`. Terms (words + word pairs, `headline_terms`) burst against a cached `baseline_days` count; bursting is scored over the whole pool, but stories already in a theme (`theme_stories`, keyed by destination + identity) aren't offered again. The shortlist takes turns across each story's strongest term (`PER_TERM`): ranking by strength alone let one 150-story event fill all 180 places. One `summarizer.group_themes` call (story numbers and `A1` refs as an enum, mapped back in Python) assigns stories to active themes or forms new ones; Python enforces `min_stories`/`min_outlets`/`max_new_per_day`. An unchanged shortlist isn't re-sent. A new theme gets `summarize_theme` (verbatim quotes per article, checked like summaries; on failure it posts without an overview), from up to six outlets with direct links first: Google News links can't be fetched, and a briefing from excerpts drifted off topic. `theme_stories` identities are in `store.reservations`, so topic digests skip them. Replies carry `meta.theme="reply"`; `flush` resolves the parent (`theme_messages`, recorded by `_record_message`) into `meta._thread`, and Slack posts in the thread and `chat_update`s the parent's counts from `body.parent`. Without a recorded parent, a reply posts on its own. Measured on production: about 1 s for detection; grouping took 2–3 s and found the same 5–6 themes in 3 runs.
- **Feedback bonus** (`semantic_feedback_bonus`) ramps from 0.84 to 0.92 similarity to liked stories (top-3 mean); below that it adds nothing, since most story pairs score 0.72+.
- **Delivery**: one combined message per topic per destination is persisted in the outbox before sending and acknowledged per message; delivery is at-least-once.
- A source failing for `source_retry_hours` (6) straight (`sources.failing_since`, cleared by one success) is tried once per that window (`store.source_backoff`); skipped sources keep their checkpoint. Collection uses conditional GET (`sources.etag`/`last_modified`); a shared httpx client comes from `fetcher.set_http_client`. Page extraction drops boilerplate blocks (`_BOILERPLATE_RE`) except those that hold the content (`_holds_content`: article/main, or 3+ long paragraphs).
- `store.prune` (at most every 6 h, `scheduler.PRUNE_INTERVAL_SECONDS`) deletes articles past `retention_days` unless pending for a topic, in the outbox, or voted on. Superseded versions go after 2 days. Call budgets persist in `kv_state`.
- Replies to tracked digest posts are answered by `summarizer.answer_followup` from that post's articles (`store.message_articles_for_post`).
- Bulk scans (`candidates`, `route_candidates`, `theme_pool`) leave out the cached article text (`_SCAN_COLUMNS`); `prepare` loads it (`store.content`) for the stories a run posts. The urgent pass loads the urgent channel's reservations and the feedback once (`DigestPipeline._shared`), queries only `urgent.max_age_hours` of candidates and runs `alert` first (`stages.urgent_stages`).
- Store methods are called by name through `store.acall("method", ...)` (thread offload), so static dead-code tools report them as unused. They aren't.
- Keywords in topic YAML seed `data/watch_keywords.json` **once**; afterwards `!digest keywords ...` edits the runtime store. Editing YAML keywords on a running install has no effect.

## Gemini specifics

- `gemini.py` posts to `generateContent` with `x-goog-api-key`. JSON mode uses `responseMimeType` + `responseJsonSchema`; `minLength`/`maxLength` are stripped from schemas before sending.
- Calls are serialized and spaced `gemini_min_interval` (6 s). A 429 with a short `retryDelay` is retried; otherwise the model is benched for 900 s and the next of `digest.gemini_fallback_models` is tried, then `LLMRateLimitError`.
- Do **not** send `thinkingConfig.thinkingBudget` by default: Gemini 3 models reject it (400). Thinking tokens also count against `maxOutputTokens`. Measured: thinking adds no quality for this workload.
- The free key must come from a project **without billing**; a billed project's key returns 402 (prepay).
- `GeminiLLM.transcribe(path, mime)` transcribes shortlisted podcast audio: resumable Files API upload → poll until `ACTIVE` → `generateContent` with `fileData` → delete the file. Audio costs ~32 tokens/s, so `fetcher._MAX_AUDIO_BYTES` (64 MB ≈ 1 h) keeps one episode under the free per-minute token limit.

## Conventions

- Dependencies: pin in `requirements.txt` (also feeds `pyproject.toml`), then regenerate the hash lock:
  `uv pip compile requirements.txt --universal --python-version 3.14 --generate-hashes --output-file requirements.lock`.
  Dependabot pip PRs don't update the lock; regenerate it on those branches.
- New intel provider: subclass `BaseProvider` in `signalsage/intel/` (`name`, `supported_types`, `requires_key`, `async lookup(ioc) -> IntelResult`), add it to `PROVIDERS` in `bootstrap.py`, add its key under `intel.providers` in `config.yaml` and to `.env.example`.
- New topic: copy `config/digests/template.yaml.example`; restart to load. Cron weekdays: use names (`mon-fri`); APScheduler numbers Monday as 0.
- Never take URLs, IDs or titles from model output; Python owns them.
- Tests mock HTTP with `respx`; pipeline tests use a `SimpleNamespace` summarizer, and batch mode is only used when `batch_size > 1`.
