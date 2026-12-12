"""Command parsing and dispatch shared by Slack and Discord bots."""

import asyncio
import logging
import re
import shlex
from collections.abc import Awaitable, Callable
from datetime import datetime

from signalsage.ioc.models import IOC, IOCType

from .formatter import Platform

logger = logging.getLogger(__name__)

COMMAND_PREFIX = "!"

HELP_TEXT = """\
📋 *SignalSage commands*

*Digest*
• `!digest` — run all digest topics right now
• `!digest list` — show scheduled topics, tags, and next run time
• `!digest <tag>` — run a topic by tag (e.g. `!digest cyber`, `!digest vuln`, `!digest ti`)
• `!digest <name>` — run a topic by partial name match (case-insensitive)
• `!digest top <N>` — override stories per digest this session (1–20, default 5)
• `!digest status` — show article, pending delivery, feedback and source-error counts
• `!digest sources` — show failing and stale (14+ day) feeds
• `!digest routing [days]` — show routing & shadow-stage stats for tuning
• `!digest themes` — look for developing stories now (posts new themes, updates threads)
• `!digest useful|less <topic> <N>` — rate story #N from a topic's latest post
• `!digest feedback <article-id> useful|less` — save feedback by article ID
• `!digest help` — show this reference

*Topic keywords* (scheduled digests and urgent alerts)
• `!digest keywords <topic>` — show a topic's include/exclude keywords
• `!digest keywords <topic> add <word>` — only post items mentioning this word
• `!digest keywords <topic> remove <word>` — remove an include keyword
• `!digest keywords <topic> exclude <word>` — never post items mentioning this word
• `!digest keywords <topic> unexclude <word>` — remove an exclude keyword
• Quote multi-word keywords (`add "open weight"`) and add several at once by
  separating them with spaces or commas (`add "open weight" llm`)

*OSINT*
• `!osint email <address>` — breach check via Have I Been Pwned
• `!osint domain <domain>` — certificate transparency + WHOIS age + passive DNS
• `!osint ip <address>` — passive DNS lookup for an IP address
• `!osint asn <AS1234>` — BGPView ASN lookup (prefixes, IP ranges, org info)

*Leak sites & breaches*
• `!breach recent` — latest leak-site listings for watched countries (e.g. Australia)
• `!breach <name>` — search collected ransomware leak-site listings by victim name
• `!breach <domain>` — the same, plus breaches Have I Been Pwned holds for the domain
• `!breach status` — trackers, listings collected and last poll

*Bot*
• `!version` — show the running version, commit and uptime
• `!help` — show this reference

*IOC enrichment* is automatic — just post any IP, domain, URL, hash, CVE or ASN in a monitored channel.\
"""


def _strip_slack_link(token: str) -> str:
    """Unwrap Slack auto-linked tokens.

    Slack formats URLs/domains as ``<http://example.com|example.com>`` or
    bare ``<http://example.com>``.  Extract the display text (after ``|``) when
    present, otherwise the raw URL between the angle brackets.
    """
    if token.startswith("<") and token.endswith(">"):
        inner = token[1:-1]
        if "|" in inner:
            return inner.split("|", 1)[1]
        return inner
    return token


def parse_command(text: str) -> tuple[str, list[str]] | None:
    """Return *(command, args)* if *text* starts with the command prefix, else None."""
    stripped = text.strip()
    # Handle Slack @-mention prefix: "<@UXXXXXXX> digest ..."
    if stripped.startswith("<@"):
        end = stripped.find(">")
        if end != -1:
            stripped = stripped[end + 1 :].strip()

    if not stripped.startswith(COMMAND_PREFIX):
        return None

    body = stripped[len(COMMAND_PREFIX) :]
    try:
        # shlex respects "quoted phrases" so multi-word keywords/topics can be
        # passed as a single argument; fall back to a plain split on unbalanced
        # quotes rather than erroring out.
        parts = shlex.split(body)
    except ValueError:
        parts = body.split()
    if not parts:
        return None
    # Strip Slack auto-link formatting from every argument token
    args = [_strip_slack_link(p) for p in parts[1:]]
    return parts[0].lower(), args


_KEYWORDS_USAGE = (
    "Usage:\n"
    "• `!digest keywords <topic>` — show include/exclude keywords\n"
    "• `!digest keywords <topic> add <word> [<word2> ...]` — add include keyword(s)\n"
    "• `!digest keywords <topic> remove <word> [<word2> ...]` — remove include keyword(s)\n"
    "• `!digest keywords <topic> exclude <word> [<word2> ...]` — add exclude keyword(s)\n"
    "• `!digest keywords <topic> unexclude <word> [<word2> ...]` — remove exclude keyword(s)\n"
    'Multi-word keywords need quotes (e.g. `add "open weight"`); multiple '
    "keywords can be comma- or space-separated.\n"
)

_KEYWORD_ACTIONS = ("add", "remove", "exclude", "unexclude")


def _split_keyword_tokens(tokens: list[str]) -> list[str]:
    """Split *tokens* (each possibly a quoted phrase) on commas into individual keywords."""
    words = []
    for tok in tokens:
        for part in tok.split(","):
            part = part.strip()
            if part:
                words.append(part)
    return words


async def _handle_keywords_command(
    args: list[str],
    scheduler,
    reply: Callable[[str], Awaitable[object]],
) -> None:
    """Handle `!digest keywords <topic> [add|remove|exclude|unexclude <word>]`."""
    if not args:
        names = scheduler.get_watch_topic_names()
        listing = "\n".join(f"• {n}" for n in names) if names else "  (none)"
        await reply(f"{_KEYWORDS_USAGE}\nTopics:\n{listing}")
        return

    action = None
    action_idx = None
    for i, tok in enumerate(args):
        if i > 0 and tok.lower() in _KEYWORD_ACTIONS:
            action = tok.lower()
            action_idx = i
            break

    if action is not None and action_idx is not None:
        topic_query = " ".join(args[:action_idx])
        words = _split_keyword_tokens(args[action_idx + 1 :])
    else:
        topic_query = " ".join(args)
        words = []

    topic = scheduler.find_watch_topic(topic_query)
    if topic is None:
        names = scheduler.get_watch_topic_names()
        listing = "\n".join(f"• {n}" for n in names) if names else "  (none)"
        await reply(f"⚠️ No topic matching *{topic_query}*. Topics:\n{listing}")
        return

    name = topic["name"]
    keywords = scheduler.watch_keywords

    if action is None:
        include, exclude = keywords.get(name)
        include_str = (
            ", ".join(f"`{w}`" for w in include) if include else "_(none — matches everything)_"
        )
        exclude_str = ", ".join(f"`{w}`" for w in exclude) if exclude else "_(none)_"
        await reply(
            f"🔑 Keywords for *{name}*:\n• Include: {include_str}\n• Exclude: {exclude_str}"
        )
        return

    if not words:
        await reply(f"⚠️ No keyword given. Usage: `!digest keywords <topic> {action} <word>`")
        return

    is_remove = action in ("remove", "unexclude")
    is_exclude_list = action in ("exclude", "unexclude")
    verb = "Removed" if is_remove else "Added"
    kind = "exclude" if is_exclude_list else "include"

    ok: list[str] = []
    failed: list[str] = []
    for word in words:
        if is_remove:
            success = keywords.remove(name, word, exclude=is_exclude_list)
        else:
            success = keywords.add(name, word, exclude=is_exclude_list)
        (ok if success else failed).append(word)

    parts = []
    if ok:
        parts.append(f"✅ {verb} {kind} keyword(s) `{'`, `'.join(ok)}` for *{name}*.")
    if failed:
        reason = "not present" if is_remove else "already present"
        parts.append(f"⚠️ `{'`, `'.join(failed)}` {reason} ({kind}) for *{name}*.")
    await reply("\n".join(parts))


async def handle_digest_command(
    args: list[str],
    scheduler,
    reply: Callable[[str], Awaitable[object]],
    reply_channel=None,
    actor: str = "local",
) -> None:
    """Execute a parsed digest command and send feedback via *reply*.

    Args:
        reply_channel: The channel ID/name where the command was typed.  Passed
                       as ``override_channel`` to the scheduler so on-demand
                       digests are delivered there when no digest_channel is
                       configured for the topic or the bot.
    """
    if scheduler is None:
        await reply("⚠️ Digest scheduler is not running (LLM not configured).")
        return

    if args and args[0] == "status":
        status = await asyncio.to_thread(scheduler.store.status)
        extra = ""
        if "stale_sources" in status:
            extra += f"; stale sources: {status['stale_sources']}"
        if "feedback_count" in status:
            extra += f"; feedback votes: {status['feedback_count']}"
        await reply(
            f"Articles: {status['articles']}; queued deliveries: {status['pending_deliveries']}; "
            f"source errors: {status['source_errors']}{extra}"
        )
    elif args and args[0] == "sources":
        health = await asyncio.to_thread(scheduler.store.source_health)
        lines = [
            f"📡 *Sources:* {health['ok']}/{health['total']} healthy, "
            f"{len(health['failing'])} failing, {len(health['stale'])} stale (14+ days)"
        ]
        if health["failing"]:
            lines.append("\n*Failing:*")
            for item in health["failing"][:10]:
                lines.append(f"• [{item['topic']}] {item['url']} — {item['error'][:100]}")
        if health["stale"]:
            lines.append("\n*Stale (no new items in 14+ days):*")
            for item in health["stale"][:10]:
                when = (
                    datetime.fromtimestamp(item["last_new_item"]).strftime("%Y-%m-%d")
                    if item.get("last_new_item")
                    else "never"
                )
                lines.append(f"• [{item['topic']}] {item['url']} (last new: {when})")
        await reply("\n".join(lines))
    elif args and args[0] == "themes":
        if not hasattr(scheduler, "run_themes_now"):
            await reply("Themes aren't available.")
            return
        await reply("🧵 Looking for developing stories...")
        if await scheduler.run_themes_now():
            await reply("🧵 Theme pass done: new themes and thread updates are posted.")
        else:
            await reply("No channel has themes turned on (`digest.themes.channels`).")
    elif args and args[0] == "routing":
        days = 7
        if len(args) >= 2:
            try:
                days = max(1, min(90, int(args[1])))
            except ValueError:
                await reply("Usage: `!digest routing [days]` (1–90)")
                return
        summary = await asyncio.to_thread(scheduler.store.routing_summary, days)
        if not summary["total"]:
            await reply(f"No routing decisions recorded in the last {days} day(s).")
            return
        states = ", ".join(f"{k}: {v}" for k, v in sorted(summary["by_state"].items()))
        lines = [f"🧭 *Routing (last {days}d):* {summary['total']} stories ({states})"]
        if summary["compared"]:
            agreed = summary["agreed_match"] + summary["agreed_none"]
            pct = int(agreed / summary["compared"] * 100)
            lines.append(
                f"• Embedding vs AI agreement: {agreed}/{summary['compared']} ({pct}% — "
                f"{summary['agreed_match']} same topic, {summary['agreed_none']} both none)"
            )
        if summary["topic_counts"]:
            top_live = ", ".join(f"{k} ({v})" for k, v in list(summary["topic_counts"].items())[:6])
            lines.append(f"• Live routed: {top_live}")
        if summary["shadow_topic_counts"]:
            top_shadow = ", ".join(
                f"{k} ({v})" for k, v in list(summary["shadow_topic_counts"].items())[:6]
            )
            lines.append(f"• Shadow picks: {top_shadow}")
        if summary["samples"]:
            lines.append("• Recent samples:")
            for s in summary["samples"][:5]:
                picks = []
                if s["routed"]:
                    picks.append("routed→" + ",".join(s["routed"]))
                if s["ai"]:
                    picks.append("AI→" + ",".join(s["ai"]))
                if s["embedding"]:
                    picks.append("emb→" + ",".join(s["embedding"]))
                lines.append(f"  - _{s['title']}_ ({'; '.join(picks)})")
        await reply("\n".join(lines))
    elif args and args[0] in ("less", "useful"):
        useful = args[0] == "useful"
        if len(args) < 3:
            await reply(f"Usage: `!digest {args[0]} <topic> <story-number>`")
            return
        try:
            position = int(args[-1])
        except ValueError:
            await reply(f"Usage: `!digest {args[0]} <topic> <story-number>`")
            return
        if position < 1 or position > 20:
            await reply("Story number must be between 1 and 20.")
            return
        topic_query = " ".join(args[1:-1])
        topic = scheduler.find_watch_topic(topic_query)
        if topic is None:
            await reply(f"⚠️ No topic matching *{topic_query}*.")
            return
        article_id = await asyncio.to_thread(
            scheduler.store.latest_topic_story, topic["name"], position
        )
        if not article_id:
            await reply(f"No recent story #{position} found for *{topic['name']}*.")
            return
        saved = await asyncio.to_thread(scheduler.store.record_feedback, article_id, actor, useful)
        await reply(
            f"Feedback saved for *{topic['name']}* #{position} (`{'useful' if useful else 'less'}`)."
            if saved
            else "Could not save feedback for that story."
        )
    elif args and args[0] == "feedback":
        if (
            len(args) != 3
            or args[2] not in ("useful", "less")
            or not re.fullmatch(r"[a-f0-9]{8,64}", args[1])
        ):
            await reply("Usage: !digest feedback <article ID> useful|less")
            return
        saved = await asyncio.to_thread(
            scheduler.store.record_feedback, args[1], actor, args[2] == "useful"
        )
        await reply(
            "Feedback saved. Future source rankings will reflect it."
            if saved
            else "Article ID not found or ambiguous."
        )
    elif not args or args[0] == "all":
        names = scheduler.get_topic_names()
        await reply(f"⏳ Running digest for all {len(names)} topic(s)…")
        await scheduler.run_all_now(override_channel=reply_channel)

    elif args[0] == "top":
        if len(args) >= 2:
            try:
                n = int(args[1])
                if n < 1 or n > 20:
                    await reply("⚠️ Top stories count must be between 1 and 20.")
                    return
                scheduler.set_top_stories_count(n)
                await reply(f"✅ Top stories count set to *{n}* for this session.")
            except ValueError:
                await reply(f"⚠️ Invalid number: `{args[1]}`. Usage: `!digest top <N>`")
        else:
            current = scheduler.top_stories_count
            await reply(
                f"Current top stories count: *{current}*. Use `!digest top <N>` to change (1–20)."
            )

    elif args[0] == "list":
        topics = scheduler.get_topics()
        if topics:
            lines = []
            for name, tags, next_run in topics:
                tag_str = f"  `{', '.join(tags)}`" if tags else ""
                if next_run is not None:
                    next_str = f"  ·  next run {next_run.day} {next_run.strftime('%b %H:%M %Z')}"
                else:
                    next_str = ""
                lines.append(f"• {name}{tag_str}{next_str}")
            await reply("📋 *Scheduled topics:*\n" + "\n".join(lines))
        else:
            await reply("No topics scheduled.")

    elif args[0] in ("help", "?"):
        await reply(HELP_TEXT)

    elif args[0] == "keywords":
        await _handle_keywords_command(args[1:], scheduler, reply)

    else:
        topic_query = " ".join(args)
        await reply(f"⏳ Running digest for *{topic_query}*…")
        found = await scheduler.run_topic_now(
            topic_query, progress=reply, override_channel=reply_channel
        )
        if not found:
            names = scheduler.get_topic_names()
            listing = "\n".join(f"• {n}" for n in names) if names else "  (none)"
            await reply(f"⚠️ No topic matching *{topic_query}*. Available topics:\n{listing}")


_OSINT_USAGE = (
    "Usage:\n"
    "• `!osint email <address>` — breach check\n"
    "• `!osint domain <domain>` — cert transparency + WHOIS age + passive DNS\n"
    "• `!osint ip <address>` — passive DNS\n"
    "• `!osint asn <AS1234>` — BGPView ASN info\n"
)

_OSINT_TYPE_MAP = {
    "email": IOCType.EMAIL,
    "domain": IOCType.DOMAIN,
    "ip": IOCType.IPV4,
    "asn": IOCType.ASN,
}


_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)


def _normalize_value(subcommand: str, value: str) -> str:
    """Strip URL scheme and path from domain/IP arguments.

    Handles cases where a user passes a full URL to ``!osint domain`` or
    ``!osint ip``, e.g. ``!osint domain https://evil.com/path`` → ``evil.com``.
    """
    if subcommand in ("domain", "ip") and _SCHEME_RE.match(value):
        # Strip scheme, then take only the host portion (drop path/query)
        host = _SCHEME_RE.sub("", value).split("/")[0].split("?")[0].split("#")[0]
        return host.lower()
    return value


async def handle_osint_command(
    args: list[str],
    processor,
    reply: Callable[[str], Awaitable[object]],
    platform: Platform = Platform.SLACK,
) -> None:
    """Run an on-demand OSINT lookup and post results via *reply*."""
    if len(args) < 2:
        await reply(_OSINT_USAGE)
        return

    subcommand = args[0].lower()
    raw_value = args[1].strip()
    value = _normalize_value(subcommand, raw_value)

    ioc_type = _OSINT_TYPE_MAP.get(subcommand)
    if ioc_type is None:
        await reply(f"⚠️ Unknown OSINT subcommand `{subcommand}`.\n{_OSINT_USAGE}")
        return

    await reply(f"🔍 Running OSINT lookup for `{value}`…")

    ioc = IOC(value=value, type=ioc_type, raw=value)
    results = await processor.lookup_ioc(ioc)

    if not results:
        await reply(f"No OSINT results found for `{value}`.")
        return

    def _bold(text: str) -> str:
        return f"*{text}*" if platform == Platform.SLACK else f"**{text}**"

    def _link(url: str, label: str) -> str:
        if platform == Platform.SLACK:
            return f"<{url}|{label}>"
        return f"[{label}]({url})"

    sep = "─" * 36
    lines = [f"🔍 {_bold(f'OSINT: `{value}`')}", sep]
    for result in results:
        name = _bold(result.provider)
        if result.error:
            lines.append(f"⚠️ {name}: {result.error}")
        else:
            line = f"{name}: {result.summary}"
            if result.report_url:
                line += f"  ·  {_link(result.report_url, 'View report')}"
            lines.append(line)
    await reply("\n".join(lines))


_BREACH_USAGE = (
    "Usage:\n"
    "• `!breach recent` — latest leak-site listings posted (watched countries)\n"
    "• `!breach <name>` — search leak-site listings by victim name\n"
    "• `!breach <domain>` — the same, plus Have I Been Pwned breaches for the domain\n"
    "• `!breach status` — listings collected per tracker\n"
)

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$", re.IGNORECASE)


def _plain(text: str) -> str:
    """Names from criminal leak sites: no markup, links or mentions."""
    return re.sub(r"[<>*_`~|\[\]@]", "", str(text or "")).strip()


def _flag(code: str) -> str:
    if not re.fullmatch(r"[A-Z]{2}", code or ""):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code) + " "


def _breach_rows(rows: list[dict], platform: Platform, tz) -> list[str]:
    lines = []
    for row in rows:
        countries = [c for c in (row.get("countries") or "").split(",") if c]
        where = " ".join(f"{_flag(c)}{c}" for c in countries)
        when = datetime.fromtimestamp(row["first"], tz) if row.get("first") else None
        name = _plain(row.get("victim") or "?")
        name = f"*{name}*" if platform == Platform.SLACK else f"**{name}**"
        link = row.get("link") or ""
        details = (
            (f"<{link}|details>" if platform == Platform.SLACK else f"[details]({link})")
            if link
            else ""
        )
        parts = [
            f"• {name} — {_plain(row.get('groups') or '?')}",
            where,
            f"{when.day} {when:%b %Y}" if when else "",
            (row.get("trackers") or "").replace(",", ", "),
            details,
        ]
        lines.append(" · ".join(p for p in parts if p))
    return lines


def _hibp_line(breach: dict, platform: Platform) -> str:
    title = str(breach.get("name") or "?")
    count = breach.get("accounts")
    classes = ", ".join(str(c) for c in (breach.get("data_classes") or [])[:4])
    parts = [f"breached {breach.get('date') or '?'}"]
    if isinstance(count, int):
        parts.append(f"{count:,} accounts")
    if classes:
        parts.append(classes)
    name = f"*{title}*" if platform == Platform.SLACK else f"**{title}**"
    return f"• {name} — " + " · ".join(parts)


async def _hibp_domain(scheduler, domain: str) -> list[dict] | None:
    """HIBP's breaches for *domain* via the HIBP provider; None if unavailable."""
    processor = getattr(getattr(scheduler, "pipeline", None), "processor", None)
    providers = getattr(processor, "providers", None) or []
    hibp = next((p for p in providers if p.name == "HIBP" and p.enabled), None)
    if hibp is None:
        return None
    result = await hibp.lookup(IOC(value=domain, type=IOCType.DOMAIN, raw=domain))
    if result is None:
        return []
    if result.error:
        raise RuntimeError(result.error)
    return list((result.details or {}).get("breaches") or [])


async def handle_breach_command(
    args: list[str],
    scheduler,
    reply: Callable[[str], Awaitable[object]],
    platform: Platform = Platform.SLACK,
) -> None:
    """Search collected ransomware leak-site listings (and HIBP for domains)."""
    if scheduler is None:
        await reply("⏳ The digest pipeline isn't running yet.")
        return
    if not args or args[0].lower() in ("help", "?"):
        await reply(_BREACH_USAGE)
        return
    from zoneinfo import ZoneInfo

    tz = ZoneInfo(getattr(scheduler, "timezone", "UTC") or "UTC")
    store = scheduler.store
    status = await asyncio.to_thread(store.leak_status)
    since = (
        f"{status['listings']} listings collected since "
        f"{datetime.fromtimestamp(status['oldest'], tz):%d %b %Y}"
        if status["oldest"]
        else "no leak-site listings collected yet"
    )
    sub = args[0].lower()
    if sub == "status":
        lines = [f"🏴‍☠️ Leak sites: {since}."]
        for tracker, last in status["trackers"]:
            lines.append(
                f"• {tracker}: last new listing {datetime.fromtimestamp(last, tz):%d %b %H:%M}"
            )
        await reply("\n".join(lines))
        return
    if sub == "recent":
        rows = await asyncio.to_thread(store.leak_listings, None, True, 10)
        if not rows:
            await reply(f"No leak-site listings posted yet ({since}).")
            return
        await reply(
            "\n".join(["🏴‍☠️ Latest leak-site listings posted:", *_breach_rows(rows, platform, tz)])
        )
        return

    query = _normalize_value("domain", " ".join(args).strip())
    if len(query) < 3:
        await reply("Search for at least 3 characters.")
        return
    rows = await asyncio.to_thread(store.leak_listings, query, False, 10)
    lines = [f"🔍 Leak-site listings matching `{_plain(query)}` ({since}):"]
    lines.extend(_breach_rows(rows, platform, tz) or ["• none found"])
    if _DOMAIN_RE.match(query):
        domain = query.lower()
        try:
            breaches = await _hibp_domain(scheduler, domain)
        except Exception as exc:
            logger.warning("HIBP domain lookup failed for %s: %s", domain, exc)
            lines.append("⚠️ Have I Been Pwned lookup failed.")
        else:
            if breaches is not None:
                lines.append(f"🔓 Have I Been Pwned breaches for `{domain}`:")
                lines.extend(
                    [_hibp_line(b, platform) for b in breaches[:10]] or ["• none on record"]
                )
    await reply("\n".join(lines))
