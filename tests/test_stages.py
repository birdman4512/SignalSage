"""The staged publish pipeline: source adapters, facts filter/summary, enrichers, plug-ins."""

import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from signalsage.bots.commands import handle_breach_command
from signalsage.bots.formatter import format_digest_slack_message
from signalsage.config import ConfigError, validate_digests
from signalsage.digest import stages
from signalsage.digest.adapters import (
    parse_ransomfeed,
    parse_ransomlook,
    parse_ransomware_live,
    victim_key,
)
from signalsage.digest.pipeline import DigestPipeline
from signalsage.digest.stages import facts_match
from signalsage.digest.store import ArticleStore
from signalsage.digest.watch import WatchKeywords
from signalsage.intel.base import IntelResult
from signalsage.ioc.models import IOCType
from signalsage.scheduler import DigestScheduler

NOW = time.time()
HINTS = [r"\bAustralian?\b", r"\bPty\.? Ltd\b", r"\.au\b"]
SHARE = {"country": ["AU"], "hints": HINTS}
RL = {"name": "ransomware.live", "url": "https://rl.test/rss.xml", "kind": "ransomware_live"}
RF = {"name": "RansomFeed", "url": "https://rf.test/rss.php", "kind": "ransomfeed"}
LOOK = {"name": "RansomLook", "url": "https://look.test/api/recent", "kind": "ransomlook"}
LEAKS = {
    "name": "Leaks",
    "watch_mode": True,
    "filter": {"country": ["AU"], "hints": HINTS},
    "summarize": "facts",
    "enrich": ["hibp_domain"],
    "repost_window_hours": 336,
    "post_mode": "individual",
    "icon": "🏴‍☠️",
    "digest_channel": "#breaches",
    "sources": [RL, RF, LOOK],
}


def _rfc822(ts: float) -> str:
    return time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(ts))


def rl_feed(*items) -> str:
    body = "".join(
        f"""<item><title>🏴‍☠️ {group} has just published a new victim : {victim}</title>
        <link>https://www.ransomware.live/id/{abs(hash(victim))}</link>
        <description>Records of {victim}: jane@example.com 0400 000 000</description>
        <guid>rl-{abs(hash(victim))}</guid><category>{country}</category>
        <pubDate>{_rfc822(ts)}</pubDate></item>"""
        for group, victim, country, ts in items
    )
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{body}</channel></rss>'


def rf_feed(*items) -> str:
    body = "".join(
        f"""<item><title>{victim}</title>
        <link>https://ransomfeed.it/index.php?page=post_details&amp;id_post={i}</link>
        <guid>rf-{i}</guid><category>{group}</category><pubDate>{_rfc822(ts)}</pubDate>
        <description>Ransomware group called &lt;b&gt;{group}&lt;/b&gt; claims attack for
        &lt;b&gt;{victim}&lt;/b&gt;. The target comes from &lt;b&gt;{country}&lt;/b&gt;.</description>
        </item>"""
        for i, (group, victim, country, ts) in enumerate(items)
    )
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{body}</channel></rss>'


def look_json(*items) -> str:
    return json.dumps(
        [
            {
                "post_title": victim,
                "group_name": group,
                "description": description,
                "discovered": time.strftime("%Y-%m-%d %H:%M:%S.000000", time.gmtime(ts)),
            }
            for group, victim, description, ts in items
        ]
    )


# ---------------------------------------------------------------- adapters


def test_adapters_keep_facts_and_never_the_description():
    rl = parse_ransomware_live(
        rl_feed(("akira", "Acme Logistics", "AU", NOW), ("akira", "No Country Co", "N/A", NOW)),
        RL,
    )
    assert rl[0]["facts"] == {
        "kind": "leak_listing",
        "victim": "Acme Logistics",
        "group": "akira",
        "country": "AU",
        "domain": "",
        "tracker": "ransomware.live",
    }
    assert rl[0]["title"] == "Acme Logistics listed by akira"
    assert rl[1]["facts"]["country"] is None
    assert "jane@example.com" not in json.dumps(rl)
    rf = parse_ransomfeed(rf_feed(("n0n", "Widget Parts Pty Ltd", "Australia", NOW)), RF)
    assert (rf[0]["facts"]["country"], rf[0]["facts"]["group"]) == ("AU", "n0n")
    look = parse_ransomlook(
        look_json(("play", "Harbour Health", "harbourhealth.com.au", NOW)), LOOK
    )
    assert look[0]["facts"]["domain"] == "harbourhealth.com.au"
    assert look[0]["link"] == "https://www.ransomlook.io/group/play"
    # One victim from different trackers is one story.
    assert rl[0]["identity_key"] == f"leak:{victim_key('Acme Logistics Pty Ltd')}"


def test_ransomfeed_mislabelled_encoding_is_repaired():
    raw = rf_feed(("spacebears", "Tarumã Bebidas", "Brazil", NOW))
    as_fetched = raw.encode("utf-8").decode("latin-1")  # header said iso-8859-1
    assert parse_ransomfeed(as_fetched, RF)[0]["facts"]["victim"] == "Tarumã Bebidas"


def test_victim_key_joins_tracker_spellings():
    assert victim_key("Repco Pty Ltd") == victim_key("REPCO") == victim_key("repco.com.au")
    assert victim_key("Cabrini Health Australia") == victim_key("Cabrini Health")
    assert victim_key("Repco") != victim_key("Repco Racing")


def test_facts_match_trusts_stated_country_and_falls_back_to_hints():
    criteria = {"country": ["AU"], "hints": HINTS}

    def listing(victim, country=None, domain=""):
        return {"title": victim, "facts": {"victim": victim, "country": country, "domain": domain}}

    assert facts_match(listing("Acme", "AU"), criteria)
    assert not facts_match(listing("Acme", "US"), criteria)
    assert not facts_match(listing("Rand Mining Pty Ltd", "ZA"), criteria)
    assert facts_match(listing("Rand Mining Pty Ltd"), criteria)
    assert facts_match(listing("Acme", domain="acme.com.au"), criteria)
    assert not facts_match(listing("Austrian Bank AG"), criteria)
    assert not facts_match(listing("Acme"), {"country": ["AU"]})  # unknown, no hints
    assert facts_match({"title": "Mind Australia"}, {"hints": HINTS})
    assert facts_match({"title": "anything"}, None)


# ---------------------------------------------------------------- pipeline


class FakeHIBP:
    name = "HIBP"
    enabled = True

    def supports(self, ioc_type):
        return ioc_type == IOCType.DOMAIN

    async def lookup(self, ioc):
        return IntelResult(
            provider="HIBP",
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            summary="Domain breached 1 time: Harbour (2026-12-01, 1,234 accounts)",
            details={"breaches": [{"name": "Harbour", "date": "2026-12-01", "accounts": 1234}]},
        )


def make(tmp_path, settings=None):
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    keywords.seed_defaults("Leaks", [], [])
    sent: list[tuple[str, dict, dict]] = []

    async def send(topic, summary, channel=None, meta=None):
        sent.append((channel, json.loads(summary), meta))
        meta["_ack"](1)

    send.__self__ = SimpleNamespace(  # type: ignore[attr-defined]
        platform_name="slack",
        digest_destination=lambda channel=None: ("slack", channel),
    )
    summarizer = SimpleNamespace(
        cache_key="k",
        batch_size=8,
        summarize_batch=AsyncMock(side_effect=AssertionError("facts need no model")),
        judge_relevance_batch=AsyncMock(side_effect=AssertionError("open topic needs no judge")),
    )
    processor = SimpleNamespace(providers=[FakeHIBP()])
    pipeline = DigestPipeline(
        summarizer,
        [send],
        store,
        keywords,
        processor=processor,
        settings={"fetch_article_text": True, **(settings or {})},
    )
    return pipeline, store, sent


def ingest_trackers(store, rl=(), rf=(), look=()):
    if rl:
        store.ingest("Leaks", RL, parse_ransomware_live(rl_feed(*rl), RL))
    if rf:
        store.ingest("Leaks", RF, parse_ransomfeed(rf_feed(*rf), RF))
    if look:
        store.ingest("Leaks", LOOK, parse_ransomlook(look_json(*look), LOOK))


async def test_leak_topic_posts_each_watched_victim_once_from_facts(tmp_path, monkeypatch):
    fetch = AsyncMock(side_effect=AssertionError("listings are never fetched"))
    monkeypatch.setattr("signalsage.digest.pipeline.fetch_article_text", fetch)
    pipeline, store, sent = make(tmp_path)
    ingest_trackers(
        store,
        rl=[("akira", "Acme Logistics", "AU", NOW), ("akira", "Big Corp", "US", NOW)],
        rf=[("akira", "Acme Logistics Pty Ltd", "Australia", NOW + 60)],
        look=[("play", "Harbour Health", "harbourhealth.com.au clinics", NOW)],
    )
    await pipeline.publish(LEAKS, 10, urgent=True)

    cards = {s["items"][0]["headline"]: s["items"][0] for _, s, _ in sent}
    assert set(cards) == {"Acme Logistics Pty Ltd listed by akira", "Harbour Health listed by play"}
    assert all(channel == "#breaches" for channel, _, _ in sent)
    acme = cards["Acme Logistics Pty Ltd listed by akira"]
    assert "Claimed by akira" in acme["summary"] and "🇦🇺 AU" in acme["summary"]
    assert acme["content_kind"] == "source facts"
    harbour = cards["Harbour Health listed by play"]
    assert "matched on name" in harbour["summary"]
    assert "Have I Been Pwned: Domain breached 1 time" in harbour["summary"]
    assert sent[0][2]["icon"] == "🏴‍☠️"
    pipeline.summarizer.summarize_batch.assert_not_awaited()
    for path in store.path.parent.glob(store.path.name + "*"):  # the db and its WAL
        assert b"jane@example.com" not in path.read_bytes()

    # A third tracker lists Acme a day later: same victim, no second post.
    ingest_trackers(store, look=[("akira", "ACME LOGISTICS", "", NOW + 86400)])
    await pipeline.publish(LEAKS, 10, urgent=True)
    assert len(sent) == 2


async def test_slack_card_escapes_markup_from_leak_sites(tmp_path):
    pipeline, store, sent = make(tmp_path)
    ingest_trackers(store, rl=[("evil", "<!channel> Acme <https://x.test|click>", "AU", NOW)])
    await pipeline.publish(LEAKS, 10, urgent=True)
    channel, summary, meta = sent[0]
    payloads = format_digest_slack_message("Leaks", json.dumps(summary), meta=meta)
    text = json.dumps(payloads)
    assert "<!channel>" not in text and "<https://x.test" not in text


async def test_stage_registry_takes_plugins_and_topic_stage_lists(tmp_path):
    seen = []

    @stages.stage("tag")
    async def tag(run):
        seen.append([a["title"] for a in run.candidates])

    try:
        pipeline, store, sent = make(tmp_path)
        ingest_trackers(store, rl=[("akira", "Acme Logistics", "AU", NOW)])
        topic = {**LEAKS, "stages": ["dedupe", "tag", "filter", "score", "cluster", "select"]}
        await pipeline.publish(topic, 10, urgent=True)
        assert seen == [["Acme Logistics listed by akira"]]
        assert sent == []  # no summarize/enqueue stages: nothing posted
    finally:
        stages.STAGES.pop("tag", None)


async def test_share_when_offers_only_matching_listings_to_routing(tmp_path):
    pipeline, store, _ = make(
        tmp_path, {"routing": {"keywords": "on", "ai": "off", "embeddings": "off"}}
    )
    health = {
        "name": "Health",
        "description": "Health sector.",
        "sources": [],
        "digest_channel": "#h",
    }
    pipeline.keywords.seed_defaults("Health", ["hospital"], [])
    pipeline.source_config = {RL["url"]: {**RL, "share_when": SHARE}}
    ingest_trackers(
        store,
        rl=[("akira", "Harbour Hospital", "AU", NOW), ("akira", "Big Hospital", "US", NOW)],
    )
    await pipeline.route([LEAKS, health])
    with store.connect() as db:
        rows = db.execute(
            "SELECT json_extract(a.data,'$.title'), t.topic FROM topic_articles t "
            "JOIN articles a ON a.id=t.article ORDER BY 1, 2"
        ).fetchall()
    assert [tuple(r) for r in rows] == [
        ("Big Hospital listed by akira", "Leaks"),
        ("Harbour Hospital listed by akira", "Health"),
        ("Harbour Hospital listed by akira", "Leaks"),
    ]


def _urgent_scheduler(pipeline, store, topics):
    scheduler = DigestScheduler.__new__(DigestScheduler)
    scheduler.pipeline, scheduler.store, scheduler._topics = pipeline, store, topics
    scheduler._in_active_hours = lambda: True
    return scheduler


def _posted(sent, channel):
    return sorted(s["items"][0]["headline"] for c, s, _ in sent if c == channel)


async def test_urgent_leak_listings_go_to_the_urgent_channel_instead(tmp_path):
    pipeline, store, sent = make(tmp_path, {"urgent": {"channel": "#general", "max_per_day": 10}})
    ingest_trackers(
        store,
        rl=[("akira", "Harbour Hospital", "AU", NOW), ("akira", "Acme Logistics", "AU", NOW)],
    )
    topic = {**LEAKS, "urgent_keywords": ["hospital"]}
    # The scheduler tries the urgent route before publishing the watch digest.
    scheduler = _urgent_scheduler(pipeline, store, [topic])
    scheduler._top_override, scheduler.top_stories_count = None, 5
    pipeline.collect_if_idle = AsyncMock(return_value=0)
    await scheduler._run_watch_topic(topic)
    assert _posted(sent, "#breaches") == ["Acme Logistics listed by akira"]
    assert _posted(sent, "#general") == ["Harbour Hospital listed by akira"]
    # ...and never repeat it afterwards.
    await pipeline.publish(topic, 10, urgent=True)
    assert _posted(sent, "#breaches") == ["Acme Logistics listed by akira"]
    # Without urgent_keywords a watch topic stays out of the urgent route.
    sent.clear()
    await _urgent_scheduler(pipeline, store, [LEAKS])._urgent_pass()
    assert sent == []


async def test_facts_watch_falls_back_at_configured_urgent_age_without_gemini(tmp_path):
    pipeline, store, sent = make(tmp_path, {"urgent": {"channel": "#general", "max_age_hours": 6}})
    pipeline.summarizer = None
    ingest_trackers(
        store,
        rl=[
            ("akira", "Older Hospital", "AU", NOW - 8 * 3600),
            ("akira", "New Hospital", "AU", NOW),
        ],
    )
    topic = {**LEAKS, "urgent_keywords": ["hospital"]}
    scheduler = _urgent_scheduler(pipeline, store, [topic])
    scheduler._top_override, scheduler.top_stories_count = None, 5
    pipeline.collect_if_idle = AsyncMock(return_value=0)
    await scheduler._run_watch_topic(topic)
    assert _posted(sent, "#general") == ["New Hospital listed by akira"]
    assert _posted(sent, "#breaches") == ["Older Hospital listed by akira"]


async def test_urgent_leak_listing_posts_in_its_channel_when_the_route_cannot(tmp_path):
    # Urgent cap used up: the listing posts in the topic's own channel...
    pipeline, store, sent = make(tmp_path, {"urgent": {"channel": "#general", "max_per_day": 0}})
    ingest_trackers(store, rl=[("akira", "Harbour Hospital", "AU", NOW)])
    topic = {**LEAKS, "urgent_keywords": ["hospital"]}
    await pipeline.publish(topic, 10, urgent=True)
    assert _posted(sent, "#breaches") == ["Harbour Hospital listed by akira"]
    # ...and the urgent route doesn't repeat it once the cap allows.
    pipeline.settings["urgent"]["max_per_day"] = 10
    await _urgent_scheduler(pipeline, store, [topic])._urgent_pass()
    assert _posted(sent, "#general") == []


async def test_urgent_leak_listing_posts_in_its_channel_outside_route_hours(tmp_path):
    # An ignore_active_hours topic polling in quiet hours, when the route is shut.
    pipeline, store, sent = make(tmp_path, {"urgent": {"channel": "#general", "max_per_day": 10}})
    ingest_trackers(store, rl=[("akira", "Harbour Hospital", "AU", NOW)])
    topic = {**LEAKS, "urgent_keywords": ["hospital"], "ignore_active_hours": True}
    await pipeline.publish(topic, 10, urgent=True, delivery_allowed=lambda: False)
    await pipeline.flush(allowed=lambda: True)
    assert _posted(sent, "#breaches") == ["Harbour Hospital listed by akira"]


async def test_leak_urgent_keywords_also_match_the_victim_domain(tmp_path):
    pipeline, store, sent = make(tmp_path, {"urgent": {"channel": "#general", "max_per_day": 10}})
    ingest_trackers(
        store,
        look=[
            ("akira", "Acme Services Pty Ltd", "acme.gov.au published files", NOW),
            ("akira", "Widget Co Pty Ltd", "widgetco.com.au published files", NOW),
        ],
    )
    topic = {**LEAKS, "urgent_keywords": ["Gov"]}
    await _urgent_scheduler(pipeline, store, [topic])._urgent_pass()
    assert [(c, s["items"][0]["headline"]) for c, s, _ in sent] == [
        ("#general", "Acme Services Pty Ltd listed by akira")
    ]


# ---------------------------------------------------------------- !breach


async def test_breach_command_searches_listings_and_hibp(tmp_path):
    pipeline, store, _ = make(tmp_path)
    ingest_trackers(
        store,
        rf=[("n0n", "Repco", "Australia", NOW), ("akira", "Big Corp", "United States", NOW)],
    )
    await pipeline.publish(LEAKS, 10, urgent=True)
    scheduler = SimpleNamespace(store=store, timezone="UTC", pipeline=pipeline)
    replies: list[str] = []

    async def reply(text):
        replies.append(text)

    await handle_breach_command(["repco.com.au"], scheduler, reply)
    assert "*Repco* — n0n · 🇦🇺 AU" in replies[-1]
    assert "*Harbour* — breached 2026-12-01 · 1,234 accounts" in replies[-1]
    await handle_breach_command(["big", "corp"], scheduler, reply)
    assert "Big Corp" in replies[-1] and "Have I Been Pwned" not in replies[-1]
    await handle_breach_command(["recent"], scheduler, reply)
    assert "Repco" in replies[-1] and "Big Corp" not in replies[-1]
    await handle_breach_command(["status"], scheduler, reply)
    assert "2 listings collected" in replies[-1] and "RansomFeed" in replies[-1]
    await handle_breach_command(["ab"], scheduler, reply)
    assert "at least 3" in replies[-1]
    await handle_breach_command(["recent"], None, reply)
    assert "isn't running" in replies[-1]


# ---------------------------------------------------------------- config


def test_stage_options_and_source_kinds_are_validated():
    validate_digests({"topics": [LEAKS]})
    for bad, match in (
        ({"filter": {"country": ["AU"], "hints": ["("]}}, "hints"),
        ({"filter": []}, "filter"),
        ({"enrich": ["nope"]}, "enrich"),
        ({"summarize": "poem"}, "summarize"),
        ({"stages": ["dedupe", "teleport"]}, "stages"),
        ({"repost_window_hours": -1}, "repost_window_hours"),
        ({"alert_min_affected": 0}, "alert_min_affected"),
        ({"alert_min_affected": "lots"}, "alert_min_affected"),
        ({"alert_min_affected": True}, "alert_min_affected"),
        ({"sources": [{**RL, "kind": "breachforums"}]}, "kind"),
        ({"sources": [{**RL, "share_when": {"hints": "x"}}]}, "share_when"),
    ):
        with pytest.raises(ConfigError, match=match):
            validate_digests({"topics": [{**LEAKS, **bad}]})


def test_urgent_stages_check_alert_terms_first():
    assert stages.urgent_stages(list(stages.DEFAULT_STAGES)) == [
        "alert",
        "dedupe",
        "filter",
        "score",
        "cluster",
        "select",
    ]
    assert stages.urgent_stages(["score", "select", "summarize", "enqueue"]) == ["score", "select"]
