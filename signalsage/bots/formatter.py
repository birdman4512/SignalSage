"""Message formatting for Slack and Discord platforms."""

import json
import logging
import re
from datetime import date
from enum import Enum
from urllib.parse import urlparse

from signalsage.intel.base import IntelResult
from signalsage.ioc.models import IOC, IOCType

logger = logging.getLogger(__name__)


class Platform(Enum):
    SLACK = "slack"
    DISCORD = "discord"


IOC_TYPE_LABEL = {
    IOCType.IPV4: "IPv4 Address",
    IOCType.IPV6: "IPv6 Address",
    IOCType.DOMAIN: "Domain",
    IOCType.URL: "URL",
    IOCType.MD5: "MD5 Hash",
    IOCType.SHA1: "SHA-1 Hash",
    IOCType.SHA256: "SHA-256 Hash",
    IOCType.SHA512: "SHA-512 Hash",
    IOCType.EMAIL: "Email Address",
    IOCType.CVE: "CVE",
    IOCType.ASN: "ASN",
}


_PROVIDER_ICON: dict[str, str] = {
    "VirusTotal": "🔬",
    "Shodan": "🌐",
    "GreyNoise": "📡",
    "AbuseIPDB": "🚨",
    "OTX": "👽",
    "URLhaus": "🔗",
    "ThreatFox": "🦊",
    "MalwareBazaar": "🦠",
    "IPInfo": "ℹ️",
    "CIRCL CVE": "📋",
    "URLScan": "🔍",
}


def _provider_icon(name: str) -> str:
    return _PROVIDER_ICON.get(name, "🔎")


def _escape_mrkdwn(text: str) -> str:
    """Escape Slack mrkdwn metacharacters in attacker-influenced strings.

    Slack's documented escape policy is: ``&`` → ``&amp;``, ``<`` → ``&lt;``,
    ``>`` → ``&gt;``. That alone prevents `<url|label>` injection (the most
    impactful exploit — see https://api.slack.com/reference/surfaces/formatting).
    Use this on any string sourced from a third-party (cert transparency, RSS
    headlines, AbuseIPDB ISP names, BGPView descriptions) before interpolating
    it into a Slack ``mrkdwn`` text block.
    """
    if not text:
        return ""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _risk_emoji(result: IntelResult) -> str:
    if result.error:
        return "⚠️"
    if result.malicious is True:
        return "🔴"
    if result.malicious is False:
        return "✅"
    return "⚪"


def _overall_verdict(results: list[IntelResult]) -> tuple[str, str]:
    """Return (emoji, label) for the overall verdict across all provider results."""
    malicious = [r for r in results if r.malicious is True and not r.error]
    clean = [r for r in results if r.malicious is False and not r.error]
    total = len([r for r in results if not r.error])

    if not total:
        return "⚪", "UNKNOWN"
    if malicious:
        pct = int(len(malicious) / total * 100)
        return "🔴", f"MALICIOUS  ({len(malicious)}/{total} providers flagged, {pct}%)"
    if clean:
        return "✅", f"CLEAN  ({len(clean)}/{total} providers)"
    return "⚪", "UNKNOWN"


# ---------------------------------------------------------------------------
# Slack Block Kit (attachment-style card with coloured left border)
# ---------------------------------------------------------------------------

_VERDICT_COLOUR = {
    "malicious": "#e01e5a",  # red
    "clean": "#2eb67d",  # green
    "unknown": "#868686",  # grey
}


def _verdict_colour(results: list[IntelResult]) -> str:
    malicious = [r for r in results if r.malicious is True and not r.error]
    clean = [r for r in results if r.malicious is False and not r.error]
    if malicious:
        return _VERDICT_COLOUR["malicious"]
    if clean:
        return _VERDICT_COLOUR["clean"]
    return _VERDICT_COLOUR["unknown"]


def format_slack_message(
    ioc: IOC,
    results: list[IntelResult],
    llm_summary: str | None = None,
    assessment_pending: bool = False,
) -> dict:
    """
    Return a dict ready to be spread into ``say(**payload)`` for Slack.

    Uses a legacy attachment wrapper (for the coloured left border) containing
    Block Kit blocks (for rich formatting).  Fallback plain-text is included
    for notifications.

    Args:
        llm_summary: Optional LLM-generated plain-English assessment to include
                     below the verdict.
    """
    label = IOC_TYPE_LABEL.get(ioc.type, ioc.type.value)
    verdict_emoji, verdict_text = _overall_verdict(results)
    colour = _verdict_colour(results)
    total_providers = len([r for r in results if not r.error])
    ioc_value = _escape_mrkdwn(ioc.value)
    assessment = _md_to_mrkdwn(_escape_mrkdwn(llm_summary or ""))

    # ── header: IOC value + type context ────────────────────────────────────
    blocks: list[dict] = [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"🔍  `{ioc_value}`"},
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"*{label}*  ·  checked by {total_providers} provider{'s' if total_providers != 1 else ''}",
                }
            ],
        },
        {"type": "divider"},
        # ── verdict ─────────────────────────────────────────────────────────
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Verdict:*   {verdict_emoji}  {verdict_text}"},
        },
    ]

    # ── LLM assessment ───────────────────────────────────────────────────────
    if assessment:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Assessment:*\n{assessment}"},
            }
        )
    elif assessment_pending:
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": "💭  _Generating assessment…_"}],
            }
        )

    blocks.append({"type": "divider"})

    # ── provider results — one full-width block per provider ─────────────────
    for result in results:
        icon = _provider_icon(result.provider)
        verdict = _risk_emoji(result)
        # Provider summaries can contain third-party-influenced content (cert SANs,
        # ISP names, BGP descriptions). Escape Slack mrkdwn metacharacters so a
        # crafted value can't fake a <url|label> button or break formatting.
        if result.error:
            body = f"{verdict}  _{_escape_mrkdwn(result.error)}_"
        else:
            body = f"{verdict}  {_escape_mrkdwn(result.summary or 'No details')}"

        block: dict = {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"{icon}  *{result.provider}*\n{body}",
            },
        }
        if result.report_url and not result.error:
            block["accessory"] = {
                "type": "button",
                "text": {"type": "plain_text", "text": "View Report", "emoji": False},
                "url": result.report_url,
                "action_id": f"report_{result.provider.lower().replace(' ', '_')}",
            }
        blocks.append(block)

    blocks.append({"type": "divider"})

    fallback = f"IOC Report: {ioc_value} ({label}) — {verdict_emoji} {verdict_text}"
    if assessment:
        fallback += f"\n{assessment}"

    return {
        "text": fallback,
        "attachments": [{"color": colour, "blocks": blocks}],
    }


# ---------------------------------------------------------------------------
# Digest formatting
# ---------------------------------------------------------------------------

# Topic icon map — falls back to 📰
_TOPIC_ICON: dict[str, str] = {
    "ai & ml news": "🤖",
    "cybersecurity news": "🔐",
    "general news": "🌏",
    "government advisories": "🏛️",
    "ham radio": "📻",
    "hf amateur radio": "📻",
    "security community": "💬",
    "cybersecurity community": "💬",
    "seq weather": "⛈️",
    "solar": "☀️",
    "technology": "💻",
    "threat intelligence": "🕵️",
    "threat research": "🔬",
    "vulnerability alerts": "🚨",
    "world news": "🌍",
}

_DIGEST_COLOUR = "#3b82f6"  # blue — distinct from IOC red/green

_SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEVERITY_EMOJI: dict[str, str] = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def _topic_icon(name: str) -> str:
    key = name.lower()
    for k, icon in _TOPIC_ICON.items():
        if k in key:
            return icon
    return "📰"


def _source_label(url: str) -> str:
    """Return a short host label for a URL (e.g. 'reddit.com'). Empty if unparseable."""
    if not url:
        return ""
    try:
        host = urlparse(url).netloc.lower()
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def _md_to_mrkdwn(text: str) -> str:
    """Convert common LLM markdown output to Slack mrkdwn."""
    # Bold: **text** or __text__ → *text*
    text = re.sub(r"\*\*(.+?)\*\*", r"*\1*", text)
    text = re.sub(r"__(.+?)__", r"*\1*", text)
    # A heading may already have been bolded above.
    text = re.sub(
        r"^#{1,6}[ \t]+(?:\*([^*\n]+)\*|(.+))$",
        lambda match: f"*{match[1] or match[2]}*",
        text,
        flags=re.MULTILINE,
    )
    # Unordered list markers: "- " or "* " at line start → "• "
    text = re.sub(r"^[\-\*]\s+", "• ", text, flags=re.MULTILINE)
    return text.strip()


_SHORTCODE_TO_EMOJI: dict[str, str] = {
    ":shield:": "🛡️",
    ":red_circle:": "🔴",
    ":warning:": "⚠️",
    ":newspaper:": "📰",
    ":bug:": "🦠",
    ":link:": "🔗",
    ":mag:": "🔍",
    ":loudspeaker:": "📢",
    ":satellite:": "📡",
    ":classical_building:": "🏛️",
    ":radio:": "📻",
    ":sunny:": "☀️",
    ":rotating_light:": "🚨",
    ":clipboard:": "📋",
    ":ghost:": "👻",
    ":lock:": "🔐",
    ":fire:": "🔥",
    ":skull:": "💀",
    ":injection:": "💉",
}


def _fix_shortcodes(text: str) -> str:
    """Replace Slack/emoji shortcodes with actual emoji characters."""
    for code, emoji in _SHORTCODE_TO_EMOJI.items():
        text = text.replace(code, emoji)
    return text


# One emoji-ish character (pictographs, symbols, dingbats) plus an optional
# variation selector. Used to pull the emoji out of junk-decorated icon values
# some small models emit (e.g. "%(🔴)%" → "🔴").
_EMOJI_RE = re.compile(
    "["
    "🀀-🫿"  # pictographs, emoticons, transport, supplemental
    "←-⇿"  # arrows
    "⌀-⏿"  # misc technical (alarm clock, hourglass, ...)
    "■-➿"  # geometric shapes, misc symbols (sun, warning), dingbats
    "⬀-⯿"  # misc symbols and arrows
    "]️?"  # optional trailing variation selector (e.g. shield emoji)
)


def _clean_icon(value: object, default: str = "📰") -> str:
    """Extract the first emoji from an LLM-provided icon value; fall back to *default*."""
    m = _EMOJI_RE.search(str(value or ""))
    return m.group(0) if m else default


def _extract_overview(text: str) -> str | None:
    """Regex-extract the "overview" string value from (possibly truncated) JSON.

    Tolerates a missing closing quote so an overview cut off by a token limit is
    still recovered. Returns None when no overview is present.
    """
    m = re.search(r'"overview"\s*:\s*"((?:[^"\\]|\\.)*)', text)
    if not m:
        return None
    raw = m.group(1)
    try:
        value = json.loads(f'"{raw}"')  # decode \n, \", \uXXXX escapes
    except (json.JSONDecodeError, ValueError):
        value = raw
    value = str(value).strip()
    return value or None


def _parse_digest_json(summary: str) -> dict | None:
    """
    Parse LLM output into {"overview": str|None, "tldr": [...], "items": [...]}.

    Handles the new structured format (overview string) and falls back to the
    legacy tldr-array format for backward compatibility. Returns None if parsing
    fails entirely (caller falls back to plain-text rendering).
    """

    def _try_parse(text: str) -> dict | None:
        # Quote bare shortcodes used as JSON values (e.g. "icon": :shield: → "icon": ":shield:")
        text = re.sub(r'(?<!["\w]):([\w]+):(?!["\w])', r'":\1:"', text)
        # Fix emoji shortcodes that some models emit (e.g. :shield: → 🛡️)
        text = _fix_shortcodes(text)
        # Quote unquoted emoji/non-string values in "icon" fields
        # e.g. "icon": 🔴, → "icon": "🔴",
        text = re.sub(r'("icon"\s*:\s*)(?!")(\S+?)(\s*[,}\]])', r'\1"\2"\3', text)
        parsed = json.loads(text)
        # Accept an overview-only object (small models sometimes stop after the
        # overview even in JSON mode) — rendering just the overview beats the
        # plain-text fallback dumping raw JSON into the channel.
        if isinstance(parsed, dict) and (
            "items" in parsed or str(parsed.get("overview") or "").strip()
        ):
            overview = str(parsed.get("overview") or "").strip() or None
            tldr = [str(b) for b in parsed.get("tldr", []) if str(b).strip()]
            items = [i for i in parsed.get("items") or [] if isinstance(i, dict)]
            return {
                "overview": overview,
                "tldr": tldr,
                "items": items,
                "coverage_confidence": parsed.get("coverage_confidence") or None,
            }
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return {"overview": None, "tldr": [], "items": parsed, "coverage_confidence": None}
        return None

    text = summary.strip()

    # 1. Strip leading/trailing markdown code fences (handles ```json, ```JSON, ``` etc.)
    text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
    text = re.sub(r"\s*```$", "", text).strip()

    # 2. If there's still an embedded code fence (LLM added preamble text), extract it
    fence_match = re.search(r"```[a-zA-Z]*\s*(.*?)```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1).strip()

    # 3. If text still doesn't start with { or [, find the first JSON object/array
    if text and text[0] not in ("{", "["):
        obj_match = re.search(r"[{\[].*", text, re.DOTALL)
        if obj_match:
            text = obj_match.group(0).strip()

    try:
        return _try_parse(text)
    except (json.JSONDecodeError, ValueError, IndexError):
        pass

    # 4. Some models URL-encode JSON structural characters after URL values
    #    e.g. "url": "https://..."  %7D,  instead of  "url": "https://..."},
    #    Decode only the structural chars that appear outside quoted strings.
    decoded = re.sub(
        r"%7[Dd]", "}", re.sub(r"%7[Bb]", "{", re.sub(r"%5[Bb]", "[", re.sub(r"%5[Dd]", "]", text)))
    )
    if decoded != text:
        try:
            return _try_parse(decoded)
        except (json.JSONDecodeError, ValueError, IndexError):
            pass

    # 5. Truncation recovery — LLM hit token limit mid-JSON.
    #    Find all complete item objects and reconstruct a minimal valid response.
    item_texts = re.findall(r"\{[^{}]*\"art_id\"[^{}]*\}", text, re.DOTALL)
    if item_texts:
        recovered_items = []
        for raw_item in item_texts:
            try:
                obj = json.loads(raw_item)
                if isinstance(obj, dict) and "art_id" in obj:
                    recovered_items.append(obj)
            except (json.JSONDecodeError, ValueError):
                continue
        if recovered_items:
            tldr_match = re.search(r'"tldr"\s*:\s*\[([^\]]*)\]', text, re.DOTALL)
            tldr: list[str] = []
            if tldr_match:
                try:
                    tldr = [s for s in json.loads(f"[{tldr_match.group(1)}]") if isinstance(s, str)]
                except (json.JSONDecodeError, ValueError):
                    pass
            logger.warning(
                "Truncation recovery: salvaged %d item(s) from incomplete JSON",
                len(recovered_items),
            )
            return {
                "overview": _extract_overview(text),
                "tldr": tldr,
                "items": recovered_items,
                "coverage_confidence": None,
            }

    # 6. Last resort — no items were salvageable, but if an overview string is
    #    present, render that alone rather than dumping raw JSON into the channel.
    overview = _extract_overview(text)
    if overview:
        logger.warning(
            "Digest JSON unparseable (length=%d) — recovered overview text only", len(summary)
        )
        return {"overview": overview, "tldr": [], "items": [], "coverage_confidence": None}

    logger.warning("Failed to parse digest JSON (length=%d): %r…", len(summary), summary[:120])
    return None


def _digest_footer_parts(parsed: dict | None, meta: dict | None) -> list[str]:
    """Build the metadata footer strings shared by Slack and Discord formatters."""
    parts: list[str] = []
    if not meta:
        return parts
    sources_ok = meta.get("sources_ok", 0)
    sources_total = meta.get("sources_total", 0)
    parts.append(f"📡 {sources_ok}/{sources_total} sources")

    confidence = (parsed or {}).get("coverage_confidence") or meta.get("coverage_confidence")
    if confidence:
        conf_emoji = {"high": "🟢", "medium": "🟡", "low": "🔴"}.get(str(confidence).lower(), "⚪")
        parts.append(f"{conf_emoji} {confidence.title()} coverage")

    deduped = meta.get("deduped_count", 0)
    if deduped:
        parts.append(f"🔁 {deduped} cross-topic duplicate{'s' if deduped != 1 else ''} removed")

    empty = meta.get("empty_sources", [])
    if empty:
        names = ", ".join(empty[:3])
        if len(empty) > 3:
            names += f" +{len(empty) - 3} more"
        parts.append(f"⚠️ Empty: {names}")

    chronic = meta.get("chronically_failing", [])
    if chronic:
        parts.append(f"🚨 Failing 3+ days: {', '.join(chronic[:3])}")

    return parts


def _overview_text(parsed: dict, valid_items: list[dict]) -> str:
    """Return the best available overview text, falling back to item headlines."""
    text = str(parsed.get("overview") or "").strip()
    if not text and parsed.get("tldr"):
        text = "\n".join(f"• {b}" for b in parsed["tldr"])
    if not text and valid_items:
        headlines = [
            str(i.get("headline", "")).strip()
            for i in valid_items[:6]
            if str(i.get("headline", "")).strip()
        ]
        text = "\n".join(f"• {h}" for h in headlines)
    return text


def _compact_digest_slack(topic_name: str, parsed: dict, meta: dict) -> list[dict]:
    """One message per story, each with a verified source link.

    Stories are posted individually rather than batched so each can be read,
    threaded and reacted to on its own.
    """
    from signalsage.digest.ranking import canonical_url

    messages = []
    topic_label = _escape_mrkdwn(f"{_topic_icon(topic_name)}  {topic_name}"[:150])
    for index, item in enumerate(parsed.get("items") or []):
        title = _escape_mrkdwn(str(item.get("headline", ""))[:160])
        url = canonical_url(str(item.get("url", "")))
        heading = f"<{url}|{title}>" if url else title
        summary = _escape_mrkdwn(str(item.get("summary", ""))[:600])
        reason = _escape_mrkdwn(str(item.get("relevance_reason", ""))[:200])
        kind = _escape_mrkdwn(str(item.get("content_kind", "feed excerpt")))
        article_id = str(item.get("art_id", ""))[:12]
        text = f"*{heading}*\n{summary}\n_Why selected: {reason} · Based on {kind}_"
        blocks: list[dict] = [
            {"type": "context", "elements": [{"type": "mrkdwn", "text": topic_label}]},
            {"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}},
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"React :+1: / :-1: to tune rankings · id `{article_id}`",
                    }
                ],
            },
        ]
        if index == 0:
            for image_url in meta.get("images", [])[:3]:
                if safe_image := canonical_url(str(image_url)):
                    blocks.append(
                        {
                            "type": "image",
                            "image_url": safe_image,
                            "alt_text": f"{topic_name} source image"[:200],
                        }
                    )
        messages.append(
            {
                "text": f"{topic_name}: {str(item.get('headline', ''))[:160]}",
                "blocks": blocks,
                "unfurl_links": False,
                "unfurl_media": False,
            }
        )
    return messages


# Story numbers on a combined digest post; reacting with one rates that story.
NUMBER_SHORTCODES = [
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "keycap_ten",
]  # fmt: skip
NUMBER_EMOJI = ["1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟"]


def combined_digest_parts(summary: str) -> tuple[list[dict], list[dict]]:
    """Return (stories, headline-only extras) from a pipeline digest payload."""
    try:
        data = json.loads(summary)
    except (TypeError, ValueError):
        data = _parse_digest_json(summary) or {}
    if not isinstance(data, dict):
        return [], []
    items = [i for i in data.get("items") or [] if isinstance(i, dict)]
    more = [i for i in data.get("more") or [] if isinstance(i, dict)]
    return items, more


def vote_hint(count: int, emoji: list[str]) -> str:
    """Footer telling readers which reactions rate a numbered story."""
    count = min(count, len(emoji))
    if count <= 0:
        return ""
    numbers = emoji[0] if count == 1 else f"{emoji[0]}–{emoji[count - 1]}"
    return f"React {numbers} for more stories like that one"


def _combined_digest_slack(topic_name: str, summary: str, meta: dict) -> list[dict]:
    """Every story in ONE message: numbered headline links, one short summary each.

    Numbers match the 1️⃣–🔟 reactions that rate a story, so the post stays
    a single scannable message instead of a card (and Read More) per story.
    """
    from signalsage.digest.ranking import canonical_url

    items, more = combined_digest_parts(summary)
    items = items[:20]
    more = [item for item in more[:15] if item.get("headline")]
    icon = str(meta.get("icon") or "") or ("🚨" if meta.get("bare") else _topic_icon(topic_name))
    count = len(items)
    stories = f"{count} stor{'y' if count == 1 else 'ies'}"
    if more:
        stories += f"  ·  {len(more)} more headline{'' if len(more) == 1 else 's'} at the end"
    # A header block renders larger than the stories, so the post has an
    # obvious starting point after scrolling up to it.
    blocks: list[dict] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"{icon}  {topic_name}"[:150], "emoji": True},
        },
    ]
    # A one-story post (post_mode: individual) needs no story count.
    single = bool(meta.get("single"))
    if not single or more:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": stories}]})
    for index, item in enumerate(items):
        title = _escape_mrkdwn(str(item.get("headline", ""))[:160])
        url = canonical_url(str(item.get("url", "")))
        discussion = canonical_url(str(item.get("discussion_url", "")))
        heading = f"<{url}|{title}>" if url else title
        number = (
            ""
            if single
            else (
                f":{NUMBER_SHORTCODES[index]}: "
                if index < len(NUMBER_SHORTCODES)
                else f"{index + 1}. "
            )
        )
        source = _source_label(url)
        others = [str(s) for s in (item.get("other_sources") or []) if s]
        line = f"{number}*{heading}*" + (f"  ·  _{_escape_mrkdwn(source)}_" if source else "")
        if others:
            line += f"  ·  _+{len(others)} more_"
        if earlier := str(item.get("earlier") or "")[:60]:
            line += f"  ·  _🕒 {_escape_mrkdwn(earlier)}_"
        if discussion and discussion != url:
            line += f"  ·  <{discussion}|comments>"
        story = _escape_mrkdwn(str(item.get("summary", ""))[:400])
        # A divider before each story marks where one ends and the next begins.
        blocks.append({"type": "divider"})
        blocks.append(
            {"type": "section", "text": {"type": "mrkdwn", "text": f"{line}\n{story}"[:2900]}}
        )
    lines = []
    for item in more:
        title = _escape_mrkdwn(str(item.get("headline", ""))[:160])
        url = canonical_url(str(item.get("url", "")))
        source = _source_label(url)
        # Italic host like the numbered stories: a bare domain would be auto-linked
        # right next to the headline link, making both hard to tap on mobile.
        lines.append(
            ("• " + (f"<{url}|{title}>" if url else title))
            + (f"  ·  _{_escape_mrkdwn(source)}_" if source else "")
        )
    if lines:
        # A section (not context) block keeps the list at full text size, and a
        # blank line between items gives each link its own tap target.
        blocks.append({"type": "divider"})
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": ("*Also:*\n" + "\n\n".join(lines))[:2900]},
            }
        )
    for image_url in (meta.get("images") or [])[:2]:
        if len(blocks) >= 48:
            break
        if safe_image := canonical_url(str(image_url)):
            blocks.append(
                {
                    "type": "image",
                    "image_url": safe_image,
                    "alt_text": f"{topic_name} chart"[:200],
                }
            )
    hint = (
        "React :+1: / :-1: to rate this story"
        if single and items
        else vote_hint(len(items), [f":{name}:" for name in NUMBER_SHORTCODES])
    )
    if hint:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": hint}]})
    # ``text`` is the phone notification, so lead with the top headline rather
    # than just a story count.
    alert = f"{icon} {topic_name}"
    if items:
        alert += f": {str(items[0].get('headline', ''))[:120]}"
        if count > 1:
            alert += f" (+{count - 1} more)"
    return [
        {
            "text": _escape_mrkdwn(alert),
            "blocks": blocks,
            "unfurl_links": False,
            "unfurl_media": False,
        }
    ]


THEME_ICON = "🧵"


def theme_parts(summary: str) -> tuple[dict, list[dict], int]:
    """(theme, link items, count of further stories) from a theme post payload."""
    try:
        data = json.loads(summary)
    except (TypeError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    raw_theme = data.get("theme")
    theme: dict = raw_theme if isinstance(raw_theme, dict) else {}
    items = [i for i in data.get("items") or [] if isinstance(i, dict) and i.get("headline")]
    try:
        more = max(0, int(data.get("more") or 0))
    except (TypeError, ValueError):
        more = 0
    return theme, items, more


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _theme_links(items: list[dict]) -> str:
    from signalsage.digest.ranking import canonical_url

    lines = []
    for item in items[:15]:
        title = _escape_mrkdwn(str(item.get("headline", ""))[:160])
        url = canonical_url(str(item.get("url", "")))
        source = _escape_mrkdwn(str(item.get("outlet") or _source_label(url))[:48])
        lines.append(
            "• " + (f"<{url}|{title}>" if url else title) + (f"  ·  _{source}_" if source else "")
        )
    return "\n".join(lines)


def _theme_slack(summary: str, meta: dict) -> list[dict]:
    """A theme: one developing story, with links to every outlet covering it.

    The parent post ("card") leads with the theme as a header, the counts and
    a short overview, then the coverage. Later coverage arrives as replies in
    its thread ("reply"), and the parent's counts are refreshed.
    """
    theme, items, more = theme_parts(summary)
    name = str(theme.get("name") or "Developing story")[:140]
    if meta.get("theme") == "reply":
        new = int(theme.get("new") or len(items))
        lead = f"*{_plural(new, 'new report')}*  ·  {THEME_ICON} _{_escape_mrkdwn(name)}_"
        blocks: list[dict] = [{"type": "section", "text": {"type": "mrkdwn", "text": lead}}]
        if update := str(theme.get("update") or "").strip():
            blocks.append(
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*What's new:* {_escape_mrkdwn(update)}"},
                }
            )
        if items:
            blocks.append(
                {"type": "section", "text": {"type": "mrkdwn", "text": _theme_links(items)[:2900]}}
            )
        if more:
            blocks.append(
                {
                    "type": "context",
                    "elements": [{"type": "mrkdwn", "text": f"+{_plural(more, 'more report')}"}],
                }
            )
        text = f"{THEME_ICON} {name}: {_plural(new, 'new report')}"
    else:
        stories, outlets = int(theme.get("stories") or len(items)), int(theme.get("outlets") or 0)
        facts = [f"Developing story  ·  {_plural(stories, 'report')}"]
        if outlets:
            facts[0] += f" from {_plural(outlets, 'outlet')}"
        if since := str(theme.get("since") or ""):
            facts.append(f"since {since}")
        if updated := str(theme.get("updated") or ""):
            facts.append(f"updated {updated}")
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{THEME_ICON}  {name}"[:150],
                    "emoji": True,
                },
            },
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": _escape_mrkdwn("  ·  ".join(facts))}],
            },
        ]
        if overview := str(theme.get("overview") or "").strip():
            blocks.append(
                {"type": "section", "text": {"type": "mrkdwn", "text": _escape_mrkdwn(overview)}}
            )
        blocks.append({"type": "divider"})
        if items:
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": ("*Coverage*\n" + _theme_links(items))[:2900],
                    },
                }
            )
        footer = "New coverage is added in this thread"
        if more:
            footer = f"+{_plural(more, 'more report')}  ·  " + footer
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": footer}]})
        text = f"{THEME_ICON} {name}: {_plural(stories, 'report')}"
        if outlets:
            text += f" from {_plural(outlets, 'outlet')}"
    return [
        {
            "text": _escape_mrkdwn(text),
            "blocks": blocks,
            "unfurl_links": False,
            "unfurl_media": False,
        }
    ]


def format_digest_slack_message(
    topic_name: str,
    summary: str,
    lookback: str | None = None,
    meta: dict | None = None,
) -> list[dict]:
    """
    Return a list of ``chat_postMessage`` payloads for a digest topic.

    Message 0: topic header + overview narrative + compact list of the remaining
               stories (headline + link) + metadata footer + images.
    Messages 1..top_n: one card per top story (headline + full summary + Read More button).

    Falls back to a single-message plain rendering when JSON parsing fails.
    """
    icon = _topic_icon(topic_name)
    today = date.today().strftime("%B %d, %Y")
    window = f"last {lookback}" if lookback else today
    top_n = int((meta or {}).get("top_stories_count", 10))
    bare = bool((meta or {}).get("bare"))

    if (meta or {}).get("theme"):
        return _theme_slack(summary, meta or {})

    if (meta or {}).get("combined"):
        return _combined_digest_slack(topic_name, summary, meta or {})

    parsed = _parse_digest_json(summary)

    if parsed and (meta or {}).get("compact"):
        return _compact_digest_slack(topic_name, parsed, meta or {})

    # ── fallback: JSON parse failed — single plain-text message ─────────────
    if not parsed:
        blocks: list[dict] = [
            {"type": "section", "text": {"type": "mrkdwn", "text": f"{icon}  *{topic_name}*"}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": f"Digest  ·  {window}"}]},
            {"type": "divider"},
        ]
        summary_mrkdwn = _md_to_mrkdwn(summary)
        current_chunk: list[str] = []
        current_len = 0
        for para in re.split(r"\n{2,}", summary_mrkdwn):
            para = para.strip()
            if not para:
                continue
            if current_len + len(para) + 2 > 2900 and current_chunk:
                blocks.append(
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": "\n\n".join(current_chunk)},
                    }
                )
                current_chunk = []
                current_len = 0
            current_chunk.append(para)
            current_len += len(para) + 2
        if current_chunk:
            blocks.append(
                {"type": "section", "text": {"type": "mrkdwn", "text": "\n\n".join(current_chunk)}}
            )
        return [
            {
                "text": f"{icon} {topic_name} digest — {window}",
                "attachments": [{"color": _DIGEST_COLOUR, "blocks": blocks}],
            }
        ]

    # Sort items by severity, then take top_n / tail
    sorted_items = sorted(
        parsed["items"],
        key=lambda i: _SEVERITY_ORDER.get(str(i.get("severity") or "").lower(), 4),
    )
    valid_items = [i for i in sorted_items[:20] if str(i.get("headline", "")).strip()]
    top_items = valid_items[:top_n]
    tail_items = valid_items[top_n:]

    messages: list[dict] = []

    # ── Message 0: header + overview + metadata + images ─────────────────────
    # Skipped entirely in "bare" mode (watch-mode alerts) — just the story card(s).
    if not bare:
        header_blocks: list[dict] = [
            {"type": "section", "text": {"type": "mrkdwn", "text": f"{icon}  *{topic_name}*"}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": f"Digest  ·  {window}"}]},
            {"type": "divider"},
        ]

        overview_text = _overview_text(parsed, valid_items)

        if overview_text:
            header_blocks.append(
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*📰 Overview*\n{overview_text}"},
                }
            )
            header_blocks.append({"type": "divider"})

        # Remaining stories ride along in the header message as a compact link list
        # (rather than a separate trailing message) to keep the digest to
        # 1 + top_n messages total.
        if tail_items:
            tail_lines: list[str] = []
            for item in tail_items:
                headline = _escape_mrkdwn(str(item.get("headline", "")).strip())
                url = str(item.get("url") or "").strip()
                item_icon = _clean_icon(item.get("icon"))
                if not headline:
                    continue
                source = _source_label(url)
                source_suffix = f"  ·  {source}" if source else ""
                tail_lines.append(
                    f"• {item_icon} <{url}|{headline}>{source_suffix}"
                    if url.startswith("http")
                    else f"• {item_icon} {headline}{source_suffix}"
                )
            if tail_lines:
                header_blocks.append(
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": f"*📋 More Stories ({len(tail_lines)})*",
                        },
                    }
                )
                current_lines: list[str] = []
                current_len = 0
                for line in tail_lines:
                    if current_len + len(line) + 1 > 2900 and current_lines:
                        header_blocks.append(
                            {
                                "type": "section",
                                "text": {"type": "mrkdwn", "text": "\n".join(current_lines)},
                            }
                        )
                        current_lines = []
                        current_len = 0
                    current_lines.append(line)
                    current_len += len(line) + 1
                if current_lines:
                    header_blocks.append(
                        {
                            "type": "section",
                            "text": {"type": "mrkdwn", "text": "\n".join(current_lines)},
                        }
                    )
                header_blocks.append({"type": "divider"})

        footer_parts = _digest_footer_parts(parsed, meta)
        if footer_parts:
            header_blocks.append(
                {
                    "type": "context",
                    "elements": [{"type": "mrkdwn", "text": "  ·  ".join(footer_parts)}],
                }
            )

        for img_url in (meta or {}).get("images", []):
            if img_url and str(img_url).startswith("http"):
                header_blocks.append({"type": "divider"})
                header_blocks.append(
                    {"type": "image", "image_url": img_url, "alt_text": f"{topic_name} chart"}
                )

        messages.append(
            {
                "text": f"{icon} {topic_name} digest — {window}",
                "attachments": [{"color": _DIGEST_COLOUR, "blocks": header_blocks}],
            }
        )

    # ── Messages 1..top_n: individual story cards ────────────────────────────
    for idx, item in enumerate(top_items):
        # Headlines and summaries come from RSS feeds + LLM output — escape so a
        # crafted feed entry can't inject Slack <url|label> link syntax.
        headline = _escape_mrkdwn(str(item.get("headline", "")).strip())
        item_summary = _escape_mrkdwn(str(item.get("summary", "") or item.get("blurb", "")).strip())
        url = str(item.get("url") or "").strip()
        item_icon = _clean_icon(item.get("icon"))
        trend = str(item.get("trend") or "").lower()

        source = _source_label(url)
        source_str = f"  ·  {source}" if source else ""
        trend_str = "  🔥 Trending" if trend == "trending" else ""
        text = f"{item_icon}  *{headline}*{source_str}{trend_str}"
        if bare:
            text = f"{icon} *{topic_name}*\n{text}"
        if item_summary:
            text += f"\n{item_summary}"

        block: dict = {"type": "section", "text": {"type": "mrkdwn", "text": text}}
        if url and url.startswith("http"):
            block["accessory"] = {
                "type": "button",
                "text": {"type": "plain_text", "text": "Read More", "emoji": False},
                "url": url,
                "action_id": f"digest_story_{idx}",
            }
        messages.append(
            {
                "text": headline,
                "attachments": [{"color": _DIGEST_COLOUR, "blocks": [block]}],
            }
        )

    return messages
