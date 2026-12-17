from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from signalsage.digest.store import ArticleStore


async def test_slack_bot_starts_without_signing_secret(monkeypatch):
    from signalsage.bots.slack import SlackBot

    monkeypatch.delenv("SLACK_SIGNING_SECRET", raising=False)
    config = {"platforms": {"slack": {"bot_token": "xoxb-test", "app_token": "xapp-test"}}}
    SlackBot(config, MagicMock())


async def test_individual_post_mode_seeds_thumbs_and_records_feedback(tmp_path):
    from signalsage.bots.slack import SlackBot

    store = ArticleStore(str(tmp_path))
    source = {"name": "Feed", "url": "https://source.test/feed"}
    store.ingest(
        "News",
        source,
        [
            {
                "title": "Story 1",
                "summary": "Body",
                "link": "https://source.test/1",
                "published_ts": None,
            }
        ],
    )
    article_id = store.candidates("News", "p")[0]["id"]

    handlers = {}
    slack = SlackBot.__new__(SlackBot)
    slack.cfg = {"digest_channel": "C123"}
    slack.intel_cfg = {}
    slack.scheduler = SimpleNamespace(store=store)
    slack.auth = SimpleNamespace(authorized_slack=lambda u: True)
    slack.app = SimpleNamespace(
        client=SimpleNamespace(
            chat_postMessage=AsyncMock(return_value={"channel": "C123", "ts": "100.1"}),
            reactions_add=AsyncMock(),
        ),
        event=lambda name: lambda fn: handlers.setdefault(name, fn),
        action=lambda pattern: lambda fn: fn,
        error=lambda fn: fn,
    )
    slack._register()

    meta = {
        "combined": True,
        "single": True,
        "articles": [article_id],
        "_sent": lambda i, m: store.record_message("slack", m, article_id),
    }
    import json

    summary = json.dumps(
        {
            "items": [{"headline": "Story 1", "summary": "S", "url": "https://source.test/1"}],
            "more": [],
        }
    )
    await slack.send_digest("News", summary, meta=meta)
    names = [c.kwargs["name"] for c in slack.app.client.reactions_add.await_args_list]
    assert names == ["+1", "-1"]

    await handlers["reaction_added"](
        {
            "reaction": "+1",
            "user": "U1",
            "item": {"type": "message", "channel": "C123", "ts": "100.1"},
        },
        {"bot_user_id": "B1"},
    )
    assert store.feedback_weights() == {"source.test": 0.25}


async def test_slack_channel_lookup_is_cached_and_auto_enrich_can_be_disabled():
    from signalsage.bots.slack import SlackBot

    slack = SlackBot(
        {
            "platforms": {
                "slack": {
                    "bot_token": "xoxb-test",
                    "app_token": "xapp-test",
                    "monitor_channels": ["#sec"],
                }
            },
            "intel": {"auto_enrich": False},
        },
        MagicMock(),
    )
    client = SimpleNamespace(
        conversations_info=AsyncMock(return_value={"channel": {"name": "sec"}})
    )
    assert await slack._resolve_channel_name(client, "C9") == "#sec"
    assert await slack._resolve_channel_name(client, "C9") == "#sec"
    client.conversations_info.assert_awaited_once()
    assert not slack._ioc_allowed_in_channel("C9", "#sec")


async def test_slack_thread_followup_answers_from_cached_article(tmp_path):
    from signalsage.bots.slack import SlackBot

    store = ArticleStore(str(tmp_path))
    store.ingest(
        "News",
        {"name": "Feed", "url": "https://source.test/feed"},
        [
            {
                "title": "Story 1",
                "summary": "Short",
                "link": "https://source.test/1",
                "published_ts": None,
            }
        ],
    )
    art_id = store.candidates("News", "p")[0]["id"]
    store.cache_content(art_id, "Full article details: patched in version 2.4.", "article text", [])
    store.record_stories("slack", "C9:55.1", [art_id])

    slack = SlackBot.__new__(SlackBot)
    slack.cfg = {"digest_channel": {"slack": "#news", "discord": 123}}
    slack.scheduler = SimpleNamespace(store=store)
    slack.summarizer = SimpleNamespace(answer_followup=AsyncMock(return_value="Fixed in v2.4."))
    slack.auth = SimpleNamespace(authorized_slack=lambda u: True)

    assert slack.digest_destination({"slack": "#radio", "discord": 999}) == ("slack", "#radio")

    say = AsyncMock()
    handled = await slack._maybe_answer_thread(
        {
            "channel": "C9",
            "ts": "55.2",
            "thread_ts": "55.1",
            "user": "U1",
            "text": "<@B1> What version fixes it?",
        },
        say,
    )
    assert handled
    slack.summarizer.answer_followup.assert_awaited_once()
    say.assert_awaited_once_with(text="Fixed in v2.4.", thread_ts="55.1")


async def test_slack_channel_thread_followup_requires_mention_and_dedupes(tmp_path):
    from signalsage.bots.slack import SlackBot

    store = ArticleStore(str(tmp_path))
    store.ingest(
        "News",
        {"name": "Feed", "url": "https://source.test/feed"},
        [
            {
                "title": "Redis breach",
                "summary": "Short",
                "link": "https://source.test/redis",
                "published_ts": None,
            }
        ],
    )
    art_id = store.candidates("News", "p")[0]["id"]
    store.cache_content(art_id, "No public PoC has been released.", "article text", [])
    store.record_stories("slack", "C9:100.1", [art_id])

    handlers = {}
    slack = SlackBot.__new__(SlackBot)
    slack.cfg = {}
    slack.intel_cfg = {"auto_enrich": False}
    slack.ioc_processor = SimpleNamespace(process=AsyncMock(return_value=[]))
    slack.scheduler = SimpleNamespace(store=store)
    slack.summarizer = SimpleNamespace(answer_followup=AsyncMock(return_value="No PoC reported."))
    slack.auth = SimpleNamespace(authorized_slack=lambda u: True)
    slack.app = SimpleNamespace(
        event=lambda name: lambda fn: handlers.setdefault(name, fn),
        action=lambda pattern: lambda fn: fn,
        error=lambda fn: fn,
    )
    slack._register()

    say = AsyncMock()
    client = SimpleNamespace(auth_test=AsyncMock(return_value={"user_id": "U_BOT"}))

    # Side-chat in the thread without @mention must not trigger Gemini.
    await handlers["message"](
        {"channel": "C9", "ts": "100.2", "thread_ts": "100.1", "user": "U1", "text": "good catch"},
        say,
        client,
        {},
    )
    slack.summarizer.answer_followup.assert_not_awaited()
    client.auth_test.assert_awaited_once()  # resolved and cached bot_user_id

    # Mentioning @SignalSage in the channel thread triggers follow-up via message event.
    mention_event = {
        "channel": "C9",
        "ts": "100.3",
        "thread_ts": "100.1",
        "user": "U1",
        "text": "<@U_BOT> is there a poc?",
    }
    await handlers["message"](mention_event, say, client, {})
    assert slack.summarizer.answer_followup.await_count == 1
    say.assert_awaited_once_with(text="No PoC reported.", thread_ts="100.1")
    client.auth_test.assert_awaited_once()  # cached, not called again

    # If Slack also delivers app_mention for the same message ts, it must not double-reply or send HELP_TEXT.
    await handlers["app_mention"](mention_event, say)
    assert slack.summarizer.answer_followup.await_count == 1
    assert say.await_count == 1
