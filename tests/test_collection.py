import json
import time
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from signalsage.digest.collection import collect_source, fetch_article_text
from signalsage.digest.fetcher import _extract_json_feed_items
from signalsage.digest.ranking import article_identity, canonical_url, contains, score_article


def test_keywords_respect_word_boundaries():
    assert not contains("adaptation", "apt")
    assert contains("APT group", "apt")
    assert contains("CVE-2026-1234", "cve")
    assert contains("Open weight model", "open weight")


def test_keywords_accept_common_inflections():
    assert contains("New open LLMs released", "llm")
    assert contains("Flaw actively exploited in the wild", "exploit")
    assert contains("Two data breaches disclosed", "breach")
    assert not contains("aptitude test", "apt")
    assert not contains("claudette", "claude")


def test_keywords_match_inside_chinese_and_japanese_text():
    assert contains("微软修复已被在野利用的零日漏洞", "零日")
    assert contains("Chrome 0day漏洞紧急补丁", "0day")
    assert contains("ゼロデイ脆弱性の悪用を確認", "ゼロデイ")
    assert contains("Обнаружена уязвимость нулевого дня", "нулевого дня")
    assert not contains("нулевого днях", "нулевого дн")
    assert not contains("app0day release", "0day")


def test_exclusion_and_trust_cannot_promote_irrelevant_article():
    profile = {
        "topics": {"ransomware": 3},
        "sources": {"example.com": 100},
        "exclude": ["sponsored"],
    }
    assert (
        score_article({"title": "Weather", "link": "https://example.com/"}, profile, [], [])[0] == 0
    )
    assert score_article({"title": "Sponsored ransomware story"}, profile, [], [])[2]


def test_identity_normalizes_tracking_but_preserves_meaningful_query():
    assert (
        canonical_url("https://example.com/a?id=3&utm_source=x#frag")
        == "https://example.com/a?id=3"
    )
    assert article_identity(
        {"title": "A", "summary": "body", "link": "https://example.com/a"}
    ) == article_identity(
        {"title": "A", "summary": "body", "link": "https://example.com/a?utm_source=x"}
    )


def test_json_feed_processes_new_entries_after_first_twenty():
    entries = [{"title": f"Item {i}", "date": "2000-01-01"} for i in range(25)]
    entries.append({"title": "Fresh", "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    result = _extract_json_feed_items(json.dumps(entries), 3600)
    assert [item["title"] for item in result] == ["Fresh"]


async def test_collection_never_transcribes_audio(monkeypatch):
    raw = '<rss version="2.0"><channel><title>Feed</title><item><title>Podcast</title><link>https://example.com/a</link><enclosure url="https://example.com/a.mp3" type="audio/mpeg" length="1"/></item></channel></rss>'
    monkeypatch.setattr(
        "signalsage.digest.collection._fetch_raw",
        AsyncMock(return_value=(raw, "application/rss+xml", "https://example.com/rss")),
    )
    transcribe = AsyncMock()
    monkeypatch.setattr("signalsage.digest.fetcher._transcribe_audio", transcribe)
    items, error = await collect_source({"url": "https://example.com/rss"})
    assert error is None
    assert items[0]["audio_url"] == "https://example.com/a.mp3"
    transcribe.assert_not_awaited()


async def test_empty_json_feed_does_not_fall_through_to_html(monkeypatch):
    monkeypatch.setattr(
        "signalsage.digest.collection._fetch_raw",
        AsyncMock(return_value=('{"items": []}', "application/json", "https://example.com/feed")),
    )
    assert await collect_source({"url": "https://example.com/feed"}) == ([], None)


@respx.mock
async def test_article_redirect_to_private_host_is_blocked(monkeypatch):
    monkeypatch.setattr(
        "signalsage.digest.collection._resolve_is_public_host", AsyncMock(side_effect=[True, False])
    )
    route = respx.get("https://example.com/article").mock(
        return_value=httpx.Response(302, headers={"location": "http://127.0.0.1/private"})
    )
    assert await fetch_article_text("https://example.com/article") is None
    assert route.call_count == 1


@respx.mock
async def test_article_download_size_is_bounded(monkeypatch):
    monkeypatch.setattr(
        "signalsage.digest.collection._resolve_is_public_host", AsyncMock(return_value=True)
    )
    respx.get("https://example.com/a").mock(
        return_value=httpx.Response(
            200, headers={"content-type": "text/html"}, content=b"x" * (2 * 1024 * 1024 + 1)
        )
    )
    assert await fetch_article_text("https://example.com/a") is None


def test_browser_user_agent_only_for_hosts_that_block_bots():
    from signalsage.digest.fetcher import _BROWSER_UA, _DEFAULT_UA, _user_agent

    assert _user_agent("https://www.cyber.gov.au/rss/alerts") == _BROWSER_UA
    assert _user_agent("https://www.reddit.com/r/netsec/.rss") == _BROWSER_UA
    assert _user_agent("https://dx-world.net/feed/") == _BROWSER_UA
    assert _user_agent("https://krebsonsecurity.com/feed/") == _DEFAULT_UA
    # Host match, not substring: a lookalike domain or path mention doesn't qualify.
    assert _user_agent("https://notreddit.com/feed") == _DEFAULT_UA
    assert _user_agent("https://example.com/?u=reddit.com") == _DEFAULT_UA


def test_large_feeds_keep_only_the_most_recent_entries():
    from signalsage.digest.collection import _MAX_ITEMS_PER_SOURCE, _most_recent

    # Oldest-first order, like the CISA KEV JSON feed appends new entries.
    items = [{"title": str(i), "published_ts": 1_000_000 + i} for i in range(500)]
    kept = _most_recent(items)
    assert len(kept) == _MAX_ITEMS_PER_SOURCE
    assert kept[0]["title"] == "499"
    assert {i["title"] for i in kept} == {str(i) for i in range(400, 500)}


async def test_reddit_requests_are_spaced_out(monkeypatch):
    from signalsage.digest import collection

    sleeps: list[float] = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(collection.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(collection, "_host_last", {})
    # A frozen clock: Windows' coarse monotonic clock made the real wait
    # come out as 61.00000000000003 when no time had passed.
    monkeypatch.setattr(collection.time, "monotonic", lambda: 1000.0)
    await collection._throttle("https://www.reddit.com/r/a/.rss")
    await collection._throttle("https://www.reddit.com/r/b/.rss")
    await collection._throttle("https://krebsonsecurity.com/feed/")
    assert sleeps == [61.0]


async def test_reddit_results_are_reused_for_an_hour(monkeypatch):
    from signalsage.digest import collection

    monkeypatch.setattr(collection, "_result_cache", {})
    monkeypatch.setattr(collection, "_throttle", AsyncMock())
    fetch = AsyncMock(return_value=([{"title": "Post"}], None))
    monkeypatch.setattr(collection, "_collect_source", fetch)
    reddit = {"url": "https://www.reddit.com/r/netsec/.rss"}
    other = {"url": "https://krebsonsecurity.com/feed/"}

    assert await collection.collect_source(reddit) == ([{"title": "Post"}], None)
    assert await collection.collect_source(reddit) == ([{"title": "Post"}], None)
    await collection.collect_source(other)
    await collection.collect_source(other)
    assert fetch.await_count == 3  # reddit fetched once; other sources every time

    # A rate-limit error is also reused, so a 429'd feed doesn't cost a
    # minute of waiting on every 15-minute collection.
    collection._result_cache.clear()
    fetch.return_value = ([], "Source download failed")
    await collection.collect_source(reddit)
    await collection.collect_source(reddit)
    assert fetch.await_count == 4


def test_google_news_is_spaced_and_cached():
    from signalsage.digest import collection

    url = "https://news.google.com/rss/search?q=CERT-UA"
    assert collection._host_setting(url, collection._HOST_MIN_INTERVAL) == ("news.google.com", 5.0)
    assert collection._host_setting(url, collection._HOST_REFRESH_SECONDS)[1] == 1800.0


def test_link_pattern_turns_index_page_links_into_dated_stories():
    from signalsage.digest.fetcher import _extract_page_links

    page = """<html><body>
      <a href="../head/zhaiyao/news20240415-FTTF.htm"> “伏特台风”报告 </a>
      <a href="../head/zhaiyao/news20240415-FTTF.htm">duplicate</a>
      <a href="/head/zhaiyao/news20261120-VPN.htm">VPN 预警报告</a>
      <a href="/zxdt/report20261026.htm">not a report</a>
      <a href="/head/zhaiyao/news20240708-x.htm"></a>
    </body></html>"""
    items = _extract_page_links(page, "https://www.cverc.org.cn/index/", r"/head/zhaiyao/news\d{8}")
    assert [i["link"] for i in items] == [
        "https://www.cverc.org.cn/head/zhaiyao/news20240415-FTTF.htm",
        "https://www.cverc.org.cn/head/zhaiyao/news20261120-VPN.htm",
    ]
    assert items[0]["title"] == "“伏特台风”报告"
    assert items[0]["published_ts"] == 1713139200.0  # 2024-04-15 UTC


def test_page_dates_come_from_url_or_title():
    from signalsage.digest.fetcher import _date_from_text

    assert _date_from_text("https://x/report20230327dp.htm") == 1679875200.0
    assert _date_from_text("https://x/a.htm", "Dark Power (2023.03.27)") == 1679875200.0
    assert _date_from_text("https://x/id/123456789") is None
    assert _date_from_text("https://x/20231399.htm") is None


async def test_source_with_link_pattern_collects_links(monkeypatch):
    from signalsage.digest import collection

    page = '<a href="/r/news20261120-a.htm">Report A</a><a href="/other">x</a>'

    async def fake_fetch(url, timeout):
        return page, "text/html; charset=utf-8", url

    monkeypatch.setattr(collection, "_fetch_raw", fake_fetch)
    items, error = await collection._collect_source(
        {"url": "https://example.com/", "link_pattern": r"/r/news\d{8}"}
    )
    assert error is None
    assert [i["title"] for i in items] == ["Report A"]
    items, error = await collection._collect_source(
        {"url": "https://example.com/", "link_pattern": r"/nothing"}
    )
    assert items == [] and error == "No links matched link_pattern"


def test_invalid_link_pattern_is_rejected():
    from signalsage.config import ConfigError, validate_digests

    topic = {"name": "T", "sources": [{"url": "https://x.test/", "link_pattern": "("}]}
    with pytest.raises(ConfigError, match="link_pattern"):
        validate_digests({"topics": [topic]})


def test_json_feed_parsed_once_rejects_non_documents():
    from signalsage.digest.collection import _json_feed_items

    items = _json_feed_items(
        json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-1", "vulnerabilityName": "Bug"}]})
    )
    assert items and items[0]["link"].endswith("CVE-2026-1")
    with pytest.raises(ValueError):
        _json_feed_items("42")
