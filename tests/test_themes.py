"""Themes: detection, grouping, posting once, thread updates, and reservations."""

import json
from collections import Counter
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from signalsage.bots.formatter import format_digest_slack_message
from signalsage.digest import themes
from signalsage.digest.pipeline import THEMES_TOPIC, DigestPipeline
from signalsage.digest.store import ArticleStore
from signalsage.digest.summarizer import DigestSummarizer, SummaryValidationError
from signalsage.digest.watch import WatchKeywords
from signalsage.llm.base import LLMRateLimitError

TOPIC = {"name": "News", "keywords": [], "sources": [], "digest_channel": "#news"}
OUTLETS = ["alpha.test", "bravo.test", "charlie.test", "delta.test", "echo.test"]


def story(host: str, title: str, n: int = 0, summary: str = "") -> dict:
    return {
        "title": title,
        "summary": summary or f"{title}. Reported by {host}.",
        "link": f"https://{host}/story-{n}",
        "published_ts": None,
    }


def acme(host: str, n: int = 0) -> dict:
    return story(host, "Acme Bank breach exposes customer records", n)


class ThreadDestination:
    """A Slack-like notifier that records posts and the message each became."""

    platform_name = "slack"

    def __init__(self):
        self.posts = []

    def digest_destination(self, channel=None):
        return "slack", channel or "C123"

    async def send(self, topic, summary, channel=None, meta=None):
        self.posts.append((topic, json.loads(summary), meta))
        ts = f"C123:{100 + len(self.posts)}.1"
        if meta.get("articles"):
            meta["_sent"](0, ts)
        meta["_ack"](1)


def grouping(short, active, min_stories, min_outlets):
    """Fake model: every shortlisted story is one theme (the active one, if any)."""
    return [{"theme": active[0] if active else None, "name": "Acme Bank breach", "stories": short}]


def make(tmp_path, **theme_cfg):
    dest = ThreadDestination()
    store = ArticleStore(str(tmp_path))
    keywords = WatchKeywords(str(tmp_path))
    keywords.seed_defaults(TOPIC["name"], [], [])
    summarizer = SimpleNamespace(
        cache_key="test",
        group_themes=AsyncMock(side_effect=grouping),
        summarize_theme=AsyncMock(return_value={"overview": "Acme Bank was breached."}),
        summarize_article=AsyncMock(return_value={"summary": "S.", "evidence": "Reported by"}),
        judge_relevance=AsyncMock(return_value=(True, "Relevant")),
    )
    settings = {
        "fetch_article_text": False,
        "timezone": "UTC",
        "themes": {"channels": ["#news"], "min_stories": 3, "min_outlets": 3, **theme_cfg},
    }
    pipeline = DigestPipeline(summarizer, [dest.send], store, keywords, settings=settings)
    return pipeline, dest


def ingest(pipeline, items):
    source = {"name": "Feed", "url": "https://feeds.test/news"}
    return pipeline.store.ingest(TOPIC["name"], source, items)


# ---------------------------------------------------------------- detection


def test_outlet_and_title_of_aggregator_links():
    google = {
        "title": "Bunnings hit by cyber attack - RNZ",
        "link": "https://news.google.com/rss/articles/abc",
    }
    assert themes.outlet(google) == "RNZ"
    assert themes.display_title(google) == "Bunnings hit by cyber attack"
    assert themes.aggregated(google)
    direct = {"title": "Bunnings hit - by the numbers", "link": "https://www.abc.net.au/x"}
    assert themes.outlet(direct) == "abc.net.au"
    assert themes.display_title(direct) == "Bunnings hit - by the numbers"
    assert not themes.aggregated(direct)


def test_headline_terms_keep_names_and_pairs_but_not_filler():
    terms = themes.headline_terms("Bunnings latest victim of the cyber attack wave, says PM")
    assert {"bunnings", "cyber", "cyber attack", "attack wave"} <= terms
    assert not {"the", "says", "latest"} & terms


def annotated(items):
    stories = [{**s, "id": str(i), "collected": float(i)} for i, s in enumerate(items)]
    themes.annotate(stories)
    return stories


def test_shortlist_keeps_bursting_events_not_everyday_words():
    stories = annotated(
        [acme(h, i) for i, h in enumerate(OUTLETS)]
        + [
            story(h, f"Microsoft {thing}")
            for h, thing in zip(
                OUTLETS, ["updates Teams", "hires new CFO", "opens Sydney office", "retires Paint"]
            )
        ]
        + [story("solo.test", "Local council approves new park")]
    )
    # Several outlets mention Microsoft every day; nobody mentioned Acme before.
    baseline = Counter({"microsoft": 400})
    short, scores = themes.shortlist(stories, baseline, 12.5, 36, 50)
    titles = [s["title"] for s in short]
    assert all("Acme" in t for t in titles) and len(titles) == len(OUTLETS)
    assert "acme" in scores and "microsoft" not in scores


def test_shortlist_shares_places_between_events():
    big = [story(f"o{i}.test", f"Zorblat malware hits retailer number {i}") for i in range(40)]
    small = [story(f"p{i}.test", f"Quixel launch delayed again {i}") for i in range(5)]
    short, _ = themes.shortlist(annotated(big + small), Counter(), 12.5, 36, 12)
    assert sum("Quixel" in s["title"] for s in short) >= 4


def test_coverage_prefers_one_story_per_outlet():
    stories = annotated([acme("alpha.test", 1), acme("alpha.test", 2), acme("bravo.test", 3)])
    picked = themes.coverage(stories, 2)
    assert {s["_outlet"] for s in picked} == {"alpha.test", "bravo.test"}


def test_clean_name_rejects_markup_and_urls():
    assert themes.clean_name('  "Acme  Bank breach"  ') == "Acme Bank breach"
    assert themes.clean_name("See https://x.test") == ""
    assert themes.clean_name("<script>") == ""


# ---------------------------------------------------------------- pipeline


async def test_new_theme_posts_once_with_links_and_reserves_its_stories(tmp_path):
    pipeline, dest = make(tmp_path)
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    metrics = await pipeline.publish_themes("#news", ["News"])
    assert metrics["new"] == 1
    assert len(dest.posts) == 1
    topic, content, meta = dest.posts[0]
    assert topic == THEMES_TOPIC and meta["theme"] == "card"
    assert content["theme"]["name"] == "Acme Bank breach"
    assert content["theme"]["overview"] == "Acme Bank was breached."
    assert content["theme"]["stories"] == 4 and content["theme"]["outlets"] == 4
    assert {i["outlet"] for i in content["items"]} == set(OUTLETS[:4])
    assert all(i["url"].startswith("https://") for i in content["items"])

    # The topic digest leaves the theme's stories to it.
    await pipeline.publish(TOPIC, 5)
    assert len(dest.posts) == 1

    # Nothing new: the same shortlist isn't sent to the model again.
    await pipeline.publish_themes("#news", ["News"])
    assert pipeline.summarizer.group_themes.await_count == 1
    assert len(dest.posts) == 1


async def test_new_coverage_replies_in_the_thread_and_refreshes_the_parent(tmp_path):
    pipeline, dest = make(tmp_path, update_summary_min=1)
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    await pipeline.publish_themes("#news", ["News"])
    parent_message = dest.posts[0][2]
    assert parent_message["theme_id"]

    ingest(pipeline, [acme("echo.test", 9)])
    await pipeline.publish_themes("#news", ["News"])
    assert len(dest.posts) == 1  # too soon after the post: coverage waits

    with pipeline.store.connect() as db:
        db.execute("UPDATE themes SET posted=posted-?", (3 * 3600,))
    pipeline.summarizer.summarize_theme.return_value = {"overview": "Echo reports more."}
    await pipeline.publish_themes("#news", ["News"])
    assert len(dest.posts) == 2
    _, reply, meta = dest.posts[1]
    assert meta["theme"] == "reply"
    assert meta["_thread"] == "C123:101.1"
    assert reply["theme"]["update"] == "Echo reports more."
    assert [i["outlet"] for i in reply["items"]] == ["echo.test"]
    parent = json.loads(meta["_parent"]["summary"])
    assert parent["theme"]["stories"] == 5 and parent["theme"]["outlets"] == 5
    assert parent["theme"]["updated"]
    # A follow-up question in the thread can draw on the new coverage too.
    asked = pipeline.store.message_articles_for_post("slack", "C123:101.1")
    assert len(asked) == 5


async def test_small_group_is_not_a_theme(tmp_path):
    pipeline, dest = make(tmp_path, min_stories=5)
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    metrics = await pipeline.publish_themes("#news", ["News"])
    assert metrics["new"] == 0 and metrics["skipped"] == 1
    assert dest.posts == []
    # The stories stay free for the topic digest.
    assert pipeline.store.theme_assigned("slack:#news") == set()


async def test_daily_theme_cap(tmp_path):
    pipeline, dest = make(tmp_path, max_new_per_day=0)
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    await pipeline.publish_themes("#news", ["News"])
    assert dest.posts == []


@pytest.mark.parametrize(
    "error", [SummaryValidationError("ungrounded"), LLMRateLimitError("quota gone")]
)
async def test_theme_posts_without_overview_when_the_briefing_fails(tmp_path, error):
    pipeline, dest = make(tmp_path)
    pipeline.summarizer.summarize_theme.side_effect = error
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    await pipeline.publish_themes("#news", ["News"])
    assert len(dest.posts) == 1
    assert dest.posts[0][1]["theme"]["overview"] == ""


async def test_no_model_no_themes(tmp_path):
    pipeline, dest = make(tmp_path)
    pipeline.summarizer = None
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    assert (await pipeline.publish_themes("#news", ["News"]))["new"] == 0


async def test_reply_without_a_recorded_parent_posts_on_its_own(tmp_path):
    pipeline, dest = make(tmp_path)
    ingest(pipeline, [acme(h, i) for i, h in enumerate(OUTLETS[:4])])
    await pipeline.publish_themes("#news", ["News"])
    with pipeline.store.connect() as db:
        db.execute("DELETE FROM theme_messages")
        db.execute("UPDATE themes SET posted=posted-?", (3 * 3600,))
    ingest(pipeline, [acme("echo.test", 9)])
    await pipeline.publish_themes("#news", ["News"])
    assert "_thread" not in dest.posts[1][2]


def test_prune_moves_a_theme_story_to_its_newest_version(tmp_path):
    store = ArticleStore(str(tmp_path))
    source = {"name": "Feed", "url": "https://feeds.test/news"}
    store.ingest("News", source, [acme("alpha.test", 1)])
    old = store.theme_pool(["News"], 0)[0]
    store.create_theme("slack:#news", "Acme", [old])
    store.ingest("News", source, [{**acme("alpha.test", 1), "summary": "Revised text."}])
    with store.connect() as db:
        db.execute("UPDATE articles SET collected=collected-? WHERE id=?", (3 * 86400, old["id"]))
    store.prune()
    with store.connect() as db:
        rows = db.execute("SELECT article FROM theme_stories").fetchall()
    assert len(rows) == 1 and rows[0][0] != old["id"]
    assert store.theme_assigned("slack:#news") == {old["identity"]}


# ---------------------------------------------------------------- model calls


class FakeLLM:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    async def complete(self, **kwargs):
        self.calls.append(kwargs)
        return json.dumps(self.replies.pop(0))


async def test_group_themes_maps_numbers_and_refs_back():
    stories = annotated([acme(h, i) for i, h in enumerate(OUTLETS[:3])])
    active = [{"id": "theme-1", "name": "Older theme", "stories": annotated([acme("x.test")])}]
    llm = FakeLLM(
        {
            "themes": [
                {"theme": "A1", "name": "ignored", "stories": [1, 99]},
                {"theme": "new", "name": "Acme Bank breach", "stories": [1, 2, "3"]},
                {"theme": "A7", "name": "Unknown ref", "stories": [2]},
            ]
        }
    )
    groups = await DigestSummarizer(llm).group_themes(stories, active, 2, 2)
    assert groups[0]["theme"] is active[0] and groups[0]["name"] == "Older theme"
    assert [s["id"] for s in groups[0]["stories"]] == ["0"]
    # Story 1 is taken; 99 and the unknown ref are dropped.
    assert groups[1]["theme"] is None
    assert [s["id"] for s in groups[1]["stories"]] == ["1", "2"]
    assert len(groups) == 2
    schema = llm.calls[0]["json_schema"]
    assert schema["properties"]["themes"]["items"]["properties"]["theme"]["enum"] == ["A1", "new"]


async def test_summarize_theme_needs_verbatim_evidence():
    stories = annotated([acme(h, i) for i, h in enumerate(OUTLETS[:2])])
    good = {
        "overview": "Acme Bank's breach exposed customer records.",
        "evidence": [{"n": 1, "quote": "Reported by alpha.test"}, {"n": 2, "quote": "bravo.test"}],
    }
    bad = {**good, "evidence": [{"n": 1, "quote": "Hackers stole a billion dollars"}]}
    llm = FakeLLM(bad, good)
    result = await DigestSummarizer(llm).summarize_theme("Acme", stories)
    assert result == {"overview": good["overview"]}
    assert len(llm.calls) == 2  # the ungrounded reply was retried
    with pytest.raises(SummaryValidationError):
        await DigestSummarizer(FakeLLM(bad, bad)).summarize_theme("Acme", stories)


# ---------------------------------------------------------------- formatting


def card(**theme):
    return json.dumps(
        {
            "theme": {
                "name": "Acme Bank breach",
                "overview": "Acme Bank was breached.",
                "stories": 12,
                "outlets": 9,
                "since": "Thu 09:15",
                **theme,
            },
            "items": [
                {"headline": "Acme breach", "url": "https://alpha.test/1", "outlet": "Alpha"},
            ],
            "more": 11,
        }
    )


def test_theme_card_layout():
    payload = format_digest_slack_message(THEMES_TOPIC, card(), meta={"theme": "card"})[0]
    text = json.dumps(payload["blocks"])
    assert payload["blocks"][0]["type"] == "header"
    assert "Acme Bank breach" in payload["blocks"][0]["text"]["text"]
    assert "12 reports from 9 outlets" in text and "since Thu 09:15" in text
    assert "Acme Bank was breached." in text
    assert "<https://alpha.test/1|Acme breach>" in text and "_Alpha_" in text
    assert "+11 more reports" in text and "added in this thread" in text
    assert payload["text"].startswith("🧵 Acme Bank breach: 12 reports")


def test_theme_reply_layout():
    reply = json.dumps(
        {
            "theme": {"name": "Acme Bank breach", "update": "Echo says more.", "new": 3},
            "items": [{"headline": "More", "url": "https://echo.test/2", "outlet": "Echo"}],
            "more": 2,
        }
    )
    payload = format_digest_slack_message(THEMES_TOPIC, reply, meta={"theme": "reply"})[0]
    text = json.dumps(payload["blocks"])
    assert "3 new reports" in text and "What's new:* Echo says more." in text
    assert "+2 more reports" in text
    assert payload["blocks"][0]["type"] == "section"


def test_theme_text_is_escaped():
    payload = format_digest_slack_message(
        THEMES_TOPIC, card(overview="<!channel> & friends"), meta={"theme": "card"}
    )[0]
    assert "<!channel>" not in json.dumps(payload)


async def test_slack_reply_threads_and_updates_the_parent():
    from signalsage.bots.slack import SlackBot

    slack = SlackBot.__new__(SlackBot)
    slack.cfg = {"digest_channel": "#news"}
    slack.app = SimpleNamespace(
        client=SimpleNamespace(
            chat_postMessage=AsyncMock(return_value={"channel": "C9", "ts": "200.1"}),
            chat_update=AsyncMock(),
            reactions_add=AsyncMock(),
        )
    )
    reply = json.dumps({"theme": {"name": "Acme", "new": 1}, "items": [], "more": 0})
    meta = {
        "theme": "reply",
        "seed_votes": False,
        "_thread": "C9:100.1",
        "_parent": {"summary": card(stories=13), "meta": {"theme": "card"}},
    }
    await slack.send_digest(THEMES_TOPIC, reply, meta=meta)
    post = slack.app.client.chat_postMessage.await_args.kwargs
    assert post["channel"] == "C9" and post["thread_ts"] == "100.1"
    update = slack.app.client.chat_update.await_args.kwargs
    assert update["ts"] == "100.1" and "13 reports" in json.dumps(update["blocks"])
    slack.app.client.reactions_add.assert_not_awaited()


# ---------------------------------------------------------------- config, scheduler


def test_theme_config_validation():
    from signalsage.config import ConfigError, validate_config

    validate_config({"digest": {"themes": {"channels": ["#news"], "min_stories": 5}}})
    validate_config({"digest": {"themes": False}})
    with pytest.raises(ConfigError, match="themes.min_outlets"):
        validate_config({"digest": {"themes": {"min_outlets": 0}}})
    with pytest.raises(ConfigError, match="themes.channels"):
        validate_config({"digest": {"themes": {"channels": "#news"}}})
    with pytest.raises(ConfigError, match="baseline_days"):
        validate_config({"digest": {"themes": {"baseline_days": 1, "window_hours": 36}}})


async def test_scheduler_runs_themes_for_channels_with_topics(tmp_path):
    from signalsage.scheduler import DigestScheduler

    dest = ThreadDestination()
    scheduler = DigestScheduler(
        AsyncMock(),
        {
            "topics": [
                {"name": "News", "sources": [], "digest_channel": "#news"},
                {"name": "Radio", "sources": [], "digest_channel": "#radio"},
            ]
        },
        [dest.send],
        data_dir=str(tmp_path),
        pipeline_settings={"themes": {"channels": ["#news", "#empty"], "interval_minutes": 30}},
    )
    assert scheduler._theme_channels() == [("#news", ["News"])]
    scheduler.pipeline.publish_themes = AsyncMock()
    await scheduler._theme_pass()
    await scheduler._theme_pass()  # not due again for interval_minutes
    assert scheduler.pipeline.publish_themes.await_count == 1
    await scheduler._theme_pass({"name": "News", "digest_channel": "#news"}, max_age=0)
    assert scheduler.pipeline.publish_themes.await_count == 2
    await scheduler._theme_pass({"name": "Radio", "digest_channel": "#radio"}, max_age=0)
    assert scheduler.pipeline.publish_themes.await_count == 2
    assert await scheduler.run_themes_now()
    assert scheduler.pipeline.publish_themes.await_count == 3


def test_themes_off_by_default():
    assert themes.theme_settings({})["channels"] == []
    assert themes.theme_settings({"themes": False})["channels"] == []
    assert themes.theme_settings({"themes": {"channels": ["#news"]}})["min_outlets"] == 3


def test_baseline_counts():
    counts = themes.baseline_counts(["Acme Bank breach", "Acme earnings"])
    assert counts["acme"] == 2 and counts["acme bank"] == 1
