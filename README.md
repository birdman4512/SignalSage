# SignalSage

A self-hosted Slack and Discord bot for **automatic IOC enrichment** and **personalized news digests**, summarized with Google's free Gemini API. It fits on a 1 GB VM, so it can run at no cost on Google Cloud's free e2-micro: see [Run it for free](#run-it-for-free-google-cloud--gemini).

## IOC checks

Post an IP, domain, URL, file hash, email, CVE or ASN in a monitored channel. SignalSage extracts indicators, queries the applicable intelligence providers in parallel, caches results and posts an enriched report, followed by a short Gemini assessment. `!osint` commands do deeper lookups on demand.

The news pipeline reuses the same processor to enrich CVEs mentioned in shortlisted articles.

Set `intel.auto_enrich: false` to stop scanning chat automatically (`!osint` and CVE enrichment in digests still work), or list channels under `slack.ioc_channels` / `discord.ioc_channels` to scan only those (empty means every monitored channel).

## News pipeline

```text
Collect feeds every 15 minutes, including overnight
  → persist individual articles and content revisions in SQLite
  → route stories from any source to other topics they match (keywords, then batched Gemini)
  → drop articles already queued/delivered to each destination
  → score against interests, products, geography and exclusions
  → ask Gemini about borderline relevance only (one batched call)
  → fetch shortlisted article text / transcribe shortlisted podcast episodes
  → enrich explicit CVEs using the IOC providers
  → summarize the selected articles (one batched call), validating each
  → persist exact outgoing messages, deliver on schedule, retry failures

Every 30 minutes, per themed channel:
  → spot stories many outlets suddenly cover at once (no model call)
  → group them into developing stories (one Gemini call)
  → post each new theme once; add later coverage to its thread
```

Each run posts **one message** per topic: numbered stories with a headline link, source and a short summary, then an *Also* list of up to `headline_count` (default 3) extra approved matches as headline-only links (no extra model cost). A story shown only as a headline link isn't used up: a later run can still give it a full summary, but it's never a headline link twice. It competes with the new stories like any other, so the older it gets the less likely it is to win, and if it does its summary is marked _🕒 earlier headline_. A story posted a day or more after it appeared is marked _🕒 N days old_. Stories that miss a run stay candidates for later runs, for up to `max_article_age_days` (default 8 globally; 1.5 days on the two-hourly news topics): ranking subtracts `age_penalty_per_day` (0.5) per day of age, so fresh news wins close calls. The busy news topics post every two hours through the working day, up to 3 stories and up to 3 headline links each (with `digest.selective: true`, Gemini applies a strict editorial cut to every candidate in the window and quiet runs post fewer or nothing at all rather than padding; set `selective: false` on a topic like `Solar & Propagation` to keep a fixed slate). Set `post_mode: individual` (globally under `digest`, or per topic) to post each story as its own message instead, with the *Also* list on the last one; the default is `combined`. React with a story's number (1️⃣–🔟) to rate it useful; that adjusts source rankings. Slack needs the `reactions:read`/`reactions:write` scopes and `reaction_added`/`reaction_removed` events; Discord needs Add Reactions. `SEED_VOTE_REACTIONS=false` stops the bot pre-adding the number reactions.

A source that has failed for `source_retry_hours` (6) in a row, such as a feed that blocks cloud servers, is tried once every 6 hours instead of every collection, until it works again.

Every summary must quote its own article verbatim as evidence, or it is replaced by a quoted excerpt. If the free daily quota runs out, stories post as quoted excerpts rather than being held back.

## Start

1. Copy `.env.example` to `.env`: Slack/Discord tokens, a free [Gemini API key](https://aistudio.google.com/apikey) (create it in a project **without billing**), and any intel provider keys. See the [setup guide](docs/setup.md).
2. Edit `config/config.yaml` and the topics in `config/digests/`.
3. Start it:

```bash
docker compose up -d --build
docker compose logs -f
```

Without `GEMINI_API_KEY` the bot still enriches IOCs, collects feeds, and posts alerts that can be built from source facts. `digest.gemini_fallback_models` lists models to try when the primary model's daily quota runs out; a model that hits its quota is skipped for 15 minutes. Gemini calls are batched (8 articles per call) and spaced `gemini_min_interval` seconds apart (default 6) to stay inside the free tier's per-minute and per-day quotas. Free-tier quotas change often, and Google may use free-tier prompts to improve its products. For unattended hosting see [deploy/README.md](deploy/README.md).

## Run it for free (Google Cloud + Gemini)

The whole bot runs at no cost on two free Google offerings:

| | What's free | Limits that matter here |
|---|---|---|
| **Compute Engine e2-micro** (Google's counterpart to an AWS EC2 micro instance) | One e2-micro VM, all month, in `us-west1`, `us-central1` or `us-east1`; 30 GB standard disk | 1 GB RAM (enough, with swap), 1 GB/month outbound data (outbound to China and Australia isn't covered, but the bot's outbound traffic is only small requests and Slack posts) |
| **Gemini API free tier** | Summaries, relevance checks, themes, podcast transcription, embeddings | Requests per minute and per day, per model; they change often. The bot batches and spaces its calls to fit |

Google's free tier needs a billing account on the VM's project, but charges nothing within the limits ([free tier terms](https://docs.cloud.google.com/free/docs/free-cloud-features)). The Gemini key is different: it must come from a project **without** billing, or it is on the paid tier (calls fail with `402 ... prepayment credits are depleted`).

1. **Slack app.** Create it and collect the tokens: [docs/setup.md](docs/setup.md#2-slack-setup).
2. **Gemini key.** Open [aistudio.google.com/apikey](https://aistudio.google.com/apikey), choose *Create API key in new project*, and leave that project without billing. Limits apply per project ([rate limits](https://ai.google.dev/gemini-api/docs/rate-limits)); AI Studio shows your current quota.
3. **The VM.** In a Google Cloud project with billing enabled, set a budget alert (e.g. $1), open Cloud Shell and run:

   ```sh
   gcloud compute instances create signalsage --zone=us-central1-a \
     --machine-type=e2-micro --image-family=debian-12 --image-project=debian-cloud \
     --boot-disk-size=30GB --boot-disk-type=pd-standard   # "balanced" disks are billed
   gcloud compute ssh signalsage --zone=us-central1-a
   ```

4. **On the VM:** add swap (the image build needs it), install Docker, and start the bot.

   ```sh
   sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
   sudo mkswap /swapfile && sudo swapon /swapfile
   echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
   sudo apt-get update && sudo apt-get install -y git curl
   curl -fsSL https://get.docker.com | sudo sh
   sudo git clone https://github.com/birdman4512/SignalSage.git /opt/SignalSage
   cd /opt/SignalSage
   sudo cp .env.example .env && sudo chmod 600 .env
   sudo nano .env          # Slack tokens, GEMINI_API_KEY, any intel keys
   sudo mkdir -p data && sudo chown -R 10001:10001 data
   sudo docker compose up -d --build
   sudo docker compose logs -f
   ```

5. **Make it yours** without touching tracked files: your interests in `config/config.local.yaml`, private topics in `config/digests/*.local.yaml` (see [Personalize](#personalize)).
6. **Optional: auto-deploy.** A cron job pulls `main` and redeploys once CI passes ([deploy/README.md](deploy/README.md#auto-deploy)).

The VM needs no inbound ports: Slack connects over Socket Mode. Some sites block cloud IP ranges (cyber.gov.au does), so a few feeds that work from home fail from the VM; `!digest sources` lists them.

## Personalize

Put install-private settings, such as your interest profile, in `config/config.local.yaml`, and private topics in `config/digests/*.local.yaml`. Both are gitignored and merged over the committed config, so `git pull` and auto-deploy never conflict with them.

```yaml
digest:
  profile:
    minimum_score: 2.5
    topics: {ransomware: 3, "amateur radio": 3, "space weather": 3}
    products: ["Linux"]          # products you use (weight 4)
    geography: ["Springfield"]   # optional (weight 2)
    sources: {"abc.net.au": 0.5}
    exclude: ["sponsored"]
```

A headline match scores a term's full weight and an excerpt-only match half. With `digest.selective: true` (the default), every candidate in the topic's selection window—including routed and high-scoring matches—goes through a single batched Gemini editorial check so off-topic or routine items are dropped, and only Gemini-approved overflow becomes *Also* headlines; with `selective: false`, stories at or above `minimum_score` qualify on their own and lower-scoring matches go to Gemini. Source trust and feedback adjust relevance but cannot promote an unrelated story. Topic `keywords` add weight-3 interests; topics can override profile fields with their own `profile` block. A topic with no keywords takes every story from its own sources (routed stories still have to be picked by routing).

Reply to a digest post (mention the bot in its Slack thread, or reply on Discord) to ask a question about its stories; Gemini answers from those articles only.

YAML keywords seed the persistent keyword store once; later edits use commands:

```text
!digest                         run all topics now
!digest news                    run a topic by tag or name
!digest list                    show topic schedules
!digest top 3                   override story count for this session
!digest status                  article count, pending deliveries, source errors
!digest keywords news           show include/exclude keywords
!digest keywords news add "local LLM"
!digest keywords news exclude sponsored
!digest feedback <article-id> useful|less
!digest useful news 2           rate story 2 of the topic's latest post (or: less)
!digest sources                 failing sources and sources with no new items in 14+ days
!digest routing 7               routing decisions over N days, embedding vs AI agreement
!digest themes                  look for developing stories now
!osint ip 8.8.8.8
!osint domain example.com
!osint email user@example.com
!osint asn AS13335
!version                        version, commit and uptime of the running bot
```

### Sources and routing

Every site is listed once in [config/sources.yaml](config/sources.yaml) (private ones in `config/sources.local.yaml`). A source's `topics` always get its stories; a topic file's own `sources:` list still works too.

```yaml
  - name: "BleepingComputer"
    url: "https://www.bleepingcomputer.com/feed/"
    topics: ["Cybersecurity News"]
  - name: "BoM Queensland Warnings"
    url: "http://www.bom.gov.au/fwo/IDZ00056.warnings_qld.xml"
    topics: ["SEQ Weather Alerts"]
    share: false          # never routed to other topics
```

A topic with a `description` is **routed**: it also gets matching stories from every other source. After each collection, stories from the last `max_age_hours` (24) are offered to each routed topic:

1. **Keywords:** a topic keyword in the headline (or two in the excerpt) routes the story straight away, at no model cost. Generic keywords (`cve`) match far too much for this, so the stage starts in shadow.
2. **Embeddings:** every `interval_minutes` (60), stories are compared by meaning (`gemini_embedding_model`, on its own quota) with what each topic actually carries: the average of its own sources' stories from the last `example_days` (7). A story routes to a topic when it's as close as that topic's typical story **and** closer to it than to any other topic, including the one it came from, by `margin_route` (0.03). Near misses (within `margin_uncertain`, 0.02) go to stage 3; the rest are ruled out. A topic needs `min_examples` (20) embedded stories before this stage judges it; until then its stories go to stage 3.
3. **Gemini:** only the uncertain middle goes to the chat model, `ai_batch_size` (40) headlines per call, within `max_ai_calls_per_day` (24, rolling). It can only pick from the routed topics' names; it never sets a channel.

A story is routed to at most `max_topics_per_story` (1) extra topics, and once posted in a channel it isn't posted there again. Topics without a description (Ham Radio, Solar, Government Advisories, SEQ Weather) only see their own sources. Whole-page sources and warnings set `share: false`.

All three stages start in `shadow` mode (`digest.routing.keywords`, `embeddings` and `ai`): they decide and record, but only log, side by side:

```text
Routing (shadow) 'Home router flaw lets attackers in': AI → Vulnerability Alerts; embeddings → none (best 0.74); unsure: Vulnerability Alerts
Routing embeddings: 180 stories; 9/12 topics have enough examples (...); best lead p50 -0.04, p90 +0.02, max +0.09
```

Watch those for a few days (`docker compose logs | grep Routing`), adjust the margins to the lead spread you see, then set `embeddings: on` and `ai: on` (in `config/config.local.yaml`). `off` disables a stage; `routing: false` turns routing off.

### Urgent stories

`digest.urgent` routes urgent stories from **every** topic to one channel (default `#general`) as soon as they're collected, while the rest wait for their digests. A story qualifies if it's from the last `max_age_hours` (12; by publish time, or when first collected if the feed gives none), so a day-old story is never urgent, passes its topic's relevance selection, and contains an alert keyword: the global `digest.urgent.alert_keywords` plus the topic's own `alert_keywords` (e.g. Solar & Propagation adds severe geomagnetic storms and X-class flares). A topic can also set `alert_min_affected`: a story stating at least that many affected people or records qualifies too ("1.2 million customers", "5m users", "273,905,108 breached accounts"; money doesn't count). Qualifying stories compete across topics before the urgent cap is spent. Digests skip stories already queued for the urgent channel. `max_per_day` (default 10, rolling 24 hours) caps the volume; beyond it, stories wait for their digest. A topic opts out with `urgent: false`. Quiet hours apply.

For a separate alert topic with its own feeds and poll interval, set `watch_mode: true` and `alert_keywords`; quiet hours apply unless `ignore_active_hours: true` (SEQ Weather Alerts posts around the clock). See [the topic template](config/digests/template.yaml.example).

### Developing stories (themes)

When many outlets cover one story at once (a wave of cyber-attacks, a zero-day under exploitation, a big product launch), topic digests would post it again and again from different outlets. A **theme** posts it once instead, in each channel listed in `digest.themes.channels` (`#news` by default):

```text
🧵  Wave of cyber-attacks hits Australian businesses and agencies
Developing story · 87 reports from 62 outlets · since Wed 11:20
A wave of cyber-attacks has hit Australian businesses, government agencies and retailers…
• Bunnings hit by cyber attack, 70,000 customers affected · RNZ
• Australia Post discloses cyber attack, employee and customer data compromised · Cyber Daily
…
+79 more reports · New coverage is added in this thread
```

How it works ([themes.py](signalsage/digest/themes.py)):

1. **Spot.** Every `interval_minutes` (30), and just before a digest for that channel, headline words and word pairs from the channel's topics over the last `window_hours` (36) are compared with the `baseline_days` (14) before. A term *bursts* when far more outlets use it than usual. "Bunnings" bursts during an attack on Bunnings; "Microsoft" on a normal day doesn't. Stories carrying bursting terms are shortlisted, taking turns between events so a huge one can't crowd out the rest. This step makes no model calls.
2. **Group.** One Gemini call sorts the shortlist into the channel's active themes or new ones. A new theme needs `min_stories` (4) stories from `min_outlets` (3) different outlets, and at most `max_new_per_day` (6) start in a day. The model only names themes and picks story numbers: links, headlines and outlets come from the stored articles.
3. **Post.** A new theme gets a 2–3 sentence overview written from up to six outlets' full text. Like story summaries, it must quote its sources verbatim or it's dropped, and the theme posts with its links alone. Later coverage is added as a reply in the theme's thread, at most every `update_minutes` (120), with a *What's new* summary once `update_summary_min` (4) new reports have come in. The parent's counts update. A theme closes after `active_hours` (48) without new coverage.

A story in a theme belongs to its thread: the channel's topic digests don't post it separately. Ask a question in a theme's thread (mention the bot) and Gemini answers from its coverage. `!digest themes` runs a pass now. Set `channels: []` to turn themes off.

## Breaches and ransomware leak sites

Two topics cover breaches:

- **Breaches & Leaks** ([topic](config/digests/breaches.yaml)) is a normal digest, posted to #news; only leak-site listings go to `BREACHES_CHANNEL`. Its sources are Have I Been Pwned's latest verified breaches, DataBreaches.net, DataBreachToday, iTnews Security, Troy Hunt, and Google News searches for Australian breaches and the OAIC (whose own feed blocks cloud IPs). It has a `description`, so routing can also offer it breach stories from every other source. Breaches of 1 million people or records or more (`alert_min_affected: 1000000`), and stories naming `alert_keywords` such as "patient data" or "Medicare", go to the urgent channel at once instead.
- **Ransomware Leak Sites** ([topic](config/digests/leak-sites.yaml)) is a watch topic. It covers victim listings from [ransomware.live](https://www.ransomware.live), [RansomFeed](https://ransomfeed.it) and [RansomLook](https://www.ransomlook.io), which republish what extortion groups post on their leak sites. It polls every 10 minutes and posts each Australian victim once, as a card built from the listing's facts with no model call. The card shows the group, the country, the domain, and any breaches Have I Been Pwned holds for that domain. A tracker's stated country is trusted. RansomLook states none, so its listings match on the victim's name and domain (`Australia`, `Pty Ltd`, `.au`). Quiet hours hold alerts until morning; set `ignore_active_hours: true` to post overnight. Victims whose name or domain contains an `urgent_keywords` word go to the urgent channel when it queues them. Otherwise they go to the watch channel, including when they exceed the configured urgent age limit or the daily cap is full. The topic lists banking, finance and government words (`Bank`, `Credit Union`, `Superannuation`, `Insurance`, `Government`, `Gov`, `Council`, `Department`...); `Gov` matches `health.gov.au`. So do critical infrastructure words: energy, water, ports, airports, rail, telecommunications, data centres, health, defence and universities. Australian listings are offered to routing (`share_when`), so another topic can pick one up; the rest stay out of routing. Leak-site descriptions can quote stolen data, so they are never stored, fetched or sent to the model.

Domains posted in chat (and `!osint domain`) also show any breaches Have I Been Pwned holds for them. This needs no key; `HIBP_API_KEY` is only needed for email lookups.

```
!breach recent              # latest leak-site listings posted
!breach repco               # search every collected listing by victim name
!breach repco.com.au        # the same, plus breaches Have I Been Pwned holds for the domain
!breach status              # listings collected, latest from each tracker
```

Search covers listings collected within `retention_days` (90). Leak-site claims are unverified, and groups sometimes list victims falsely or repeat old data.

## How a digest is built

Collection and publishing are separate. Sources are collected into the store every `collection_minutes`; a source's `kind` picks a parser from `signalsage/digest/adapters.py` (the leak trackers are adapters). Without a `kind`, the source is handled as RSS/Atom, JSON or a web page. An adapter can attach structured `facts` to each story (country, group, domain, ...).

Each publish runs the topic through named stages ([stages.py](signalsage/digest/stages.py)):

`dedupe → filter → score → alert → cluster → select → summarize → headlines → enqueue`

A topic configures them with:

- `filter:` criteria on facts, e.g. `{country: [AU], hints: [regex, ...]}`. A stated fact is trusted; when it's missing, a hint must match the headline or domain.
- `enrich:` enrichers for selected stories: `cves` (the default) and `hibp_domain`.
- `summarize:` `auto` (the default: facts when a story has them, otherwise the model), `llm`, or `facts`.
- `repost_window_hours:` this topic's same-URL/same-story repost window.
- `stages:` an explicit stage list. New stages, enrichers, adapters and facts summaries register with a decorator.

A source can set `share_when:` (same criteria as `filter`) to offer only matching stories to routing.

## Podcasts

When a podcast episode is shortlisted, the bot downloads its audio and Gemini transcribes it (Files API upload, deleted straight after); a 30-minute episode takes about 15 seconds and no local RAM. Only shortlisted episodes are transcribed, and transcripts are cached. Episodes over 64 MB (about an hour, the free tier's per-minute token limit) use their feed description. Transcripts are condensed to `article_chars` (opening plus the passages that best match the title and topic keywords) before summarizing. Set `digest.transcribe_podcasts: false` to turn it off.

A source can instead point at a show's published transcript with `transcript_url` (`{episode}` filled from `episode_pattern`). Security Now uses GRC's transcripts this way; the episode is held up to `digest.transcript_wait_days` (default 4) for it.

## Sites without RSS

A source that points at an ordinary page is read as one story (its text), which suits status pages like the solar reports. For a page that *lists* reports, add `link_pattern`, a regex: each link on the page whose URL matches becomes its own story, titled with its link text. A date in the URL or link text (`20240415`, `2024-04-15`) becomes its publish date, so the first import skips old ones. Undated links are all imported once.

```yaml
  - name: "CVERC reports"
    url: "https://www.cverc.org.cn/"
    link_pattern: "/head/zhaiyao/news\\d{8}"
```

## Optional Reddit API

Subreddit sources work without credentials through RSS, fetched a minute apart and refreshed hourly. With an approved Reddit API app (type *script*; Reddit requires explicit approval under its Responsible Builder Policy), set `REDDIT_CLIENT_ID`, `REDDIT_CLIENT_SECRET` and `REDDIT_USERNAME` in `.env`. Existing `/r/<name>/.rss` URLs map to API listings automatically.

## Persistence and delivery

Back up `data/` (stop the bot first, or use SQLite's backup API). It must be writable by the container user (UID 10001).

Collection and each source's checkpoint commit together. Exact rendered messages, article reservations and per-message acknowledgements survive restarts; retries use exponential backoff and Slack's `Retry-After`. Canonical URLs strip tracking parameters, content hashes distinguish revisions, and title/content comparison reduces syndication duplicates before model calls. Delivery is **at least once**: a crash between Slack accepting a message and the local acknowledgement can still duplicate it.

Feeds are fetched with conditional GET (`ETag` / `Last-Modified`), so unchanged feeds cost one small request. Two stories count as the same when they share a link, have closely matching headlines and content, mention the same CVE within 48 hours with no new development (a story that adds "exploited", "patched", "proof of concept", "ransomware" or "emergency" stays separate), or have near-identical embeddings (≥ 0.88) and largely shared headlines. Stories naming different CVEs never merge. Each run takes at most `max_per_source` (default 2, `0` for no limit; global or per topic) stories from one source while others have candidates.

A fresh store imports up to `bootstrap_days` (7) of feed history; a topic's `lookback` only bounds that first import. Stories older than `max_article_age_days` (8) are never posted. A revised version of a page already posted to a channel (same URL, new headline or summary) is held back for `repost_window_hours` (24) after that post, so live blogs and rolling stories post at most once a day; `0` re-posts every revision. After `retention_days`, articles are deleted unless they are still waiting for a topic, sitting in the outbox, or have feedback; this includes stories that were collected but never posted. Superseded versions of a page go after 2 days. No poller can recover entries a publisher has already removed from its feed.

## Operations

A private HTTP endpoint on port `8080` inside the container (not published to the host):

```text
GET /health/live   process liveness and uptime
GET /health/ready  readiness after configuration and components start
GET /metrics       article, outbox, source-error and latest-run metrics as JSON
```

Set `LOG_FORMAT=json` for structured logs and `LOG_LEVEL` for verbosity. Platform connections restart with bounded exponential backoff. Configuration (time zones, cron expressions, limits, source URLs, duplicate topics, platform credentials) is validated before any connection opens. SQLite migrations are transactional; an older binary refuses a newer database.

## Development

```bash
pip install --require-hashes -r requirements.lock && pip install -r requirements-dev.txt
pytest
ruff check signalsage tests && ruff format --check signalsage tests
mypy signalsage --ignore-missing-imports
```

`requirements.txt` holds the pinned dependencies (and feeds `pyproject.toml`); `requirements.lock` is the hash-locked install set. After changing `requirements.txt`:

```bash
uv pip compile requirements.txt --universal --python-version 3.14 \
  --generate-hashes --output-file requirements.lock
```
