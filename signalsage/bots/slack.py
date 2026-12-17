"""Slack bot using Socket Mode (no public URL required)."""

import asyncio
import logging
import re
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from signalsage.scheduler import DigestScheduler

from cachetools import TTLCache
from slack_bolt.adapter.socket_mode.aiohttp import AsyncSocketModeHandler
from slack_bolt.async_app import AsyncApp

from signalsage.ioc.processor import IOCProcessor
from signalsage.version import version_text

from .auth import CommandAuth
from .commands import (
    HELP_TEXT,
    Platform,
    handle_breach_command,
    handle_digest_command,
    handle_osint_command,
    parse_command,
)
from .formatter import NUMBER_SHORTCODES, format_digest_slack_message, format_slack_message

logger = logging.getLogger(__name__)

# Reaction names (skin-tone suffix stripped) that rate a digest story.
_VOTES = {"+1": True, "thumbsup": True, "-1": False, "thumbsdown": False}
# Number reactions on a combined digest post: "more like story N".
_STORY_NUMBERS = {name: position for position, name in enumerate(NUMBER_SHORTCODES, 1)}


class SlackBot:
    """Async Slack bot that monitors messages and enriches IOCs."""

    platform_name = "slack"

    def __init__(
        self,
        config: dict,
        ioc_processor: IOCProcessor,
        summarizer=None,
        auth: CommandAuth | None = None,
    ) -> None:
        self.cfg = config["platforms"]["slack"]
        self.intel_cfg = config.get("intel") or {}
        self.ioc_processor = ioc_processor
        self.summarizer = summarizer  # optional DigestSummarizer for IOC assessment
        self.auth = auth or CommandAuth()
        # Socket Mode has no inbound HTTP requests to verify, so no signing secret.
        self.app = AsyncApp(token=self.cfg["bot_token"], request_verification_enabled=False)
        self._bot_user_id: str | None = None
        self._channel_names: TTLCache = TTLCache(maxsize=256, ttl=3600)
        self._answered_threads: TTLCache = TTLCache(maxsize=256, ttl=300)
        self.scheduler: DigestScheduler | None = None  # set by main.py
        self._register()

    async def _resolve_channel_name(self, client, channel: str) -> str | None:
        cache = getattr(self, "_channel_names", None)
        if cache is not None and channel in cache:
            return cache[channel]
        info = await client.conversations_info(channel=channel)
        ch_name = f"#{info['channel']['name']}"
        if cache is not None:
            cache[channel] = ch_name
        return ch_name

    async def _mentions_bot(self, text: str, client, context=None) -> bool:
        """Return True if *text* explicitly @mentions this bot user."""
        bot_user_id = (
            (context.get("bot_user_id") if isinstance(context, dict) else None)
            or getattr(context, "bot_user_id", None)
            or getattr(self, "_bot_user_id", None)
        )
        if not bot_user_id and client is not None and hasattr(client, "auth_test"):
            try:
                resp = await client.auth_test()
                bot_user_id = resp.get("user_id") if isinstance(resp, dict) else None
            except Exception as exc:
                logger.debug("Could not resolve Slack bot user ID: %s", exc)
        if bot_user_id:
            self._bot_user_id = str(bot_user_id)
            return bool(re.search(rf"<@{re.escape(self._bot_user_id)}(?:\|[^>]*)?>", text))
        return False

    async def _maybe_answer_thread(self, event: dict, say) -> bool:
        """If *event* is a reply in a tracked digest thread, answer from cached story text."""
        thread_ts = event.get("thread_ts")
        channel = event.get("channel") or ""
        if (
            not thread_ts
            or thread_ts == event.get("ts")
            or self.scheduler is None
            or self.summarizer is None
            or not hasattr(self.summarizer, "answer_followup")
        ):
            return False
        user_id = event.get("user", "") or ""
        if not self.auth.authorized_slack(user_id):
            return False
        question = re.sub(r"<@[^>]+>", "", event.get("text", "")).strip()
        if not question:
            return False
        articles = await asyncio.to_thread(
            self.scheduler.store.message_articles_for_post,
            self.platform_name,
            f"{channel}:{thread_ts}",
        )
        if not articles:
            return False
        event_ts = event.get("ts")
        event_key = f"{channel}:{event_ts}" if event_ts else ""
        seen = getattr(self, "_answered_threads", None)
        if seen is None:
            seen = TTLCache(maxsize=256, ttl=300)
            self._answered_threads = seen
        if event_key and event_key in seen:
            return True
        if event_key:
            seen[event_key] = True
        try:
            answer = await self.summarizer.answer_followup(question, articles)
        except Exception as exc:
            logger.warning("Thread follow-up failed: %s", exc)
            answer = f"⚠️ Could not answer follow-up: {exc}"
        await say(text=answer, thread_ts=thread_ts)
        logger.info(
            "Answered Slack thread follow-up in %s:%s (%d articles)",
            channel,
            thread_ts,
            len(articles),
        )
        return True

    def _ioc_allowed_in_channel(self, channel: str, ch_name: str | None) -> bool:
        intel_cfg = getattr(self, "intel_cfg", None) or {}
        if not intel_cfg.get("auto_enrich", True):
            return False
        ioc_channels = self.cfg.get("ioc_channels") or []
        if not ioc_channels or channel.startswith("D"):
            return True
        return channel in ioc_channels or (ch_name is not None and ch_name in ioc_channels)

    def _register(self) -> None:
        """Register Slack event handlers."""

        @self.app.event("message")
        async def on_message(event: dict, say, client, context=None) -> None:
            # Ignore bot messages and message subtypes (edits, deletes, etc.)
            if event.get("bot_id") or event.get("subtype"):
                return

            channel = event.get("channel", "")
            is_dm = channel.startswith("D")
            monitor = self.cfg.get("monitor_channels") or []
            ch_name: str | None = None

            if monitor and not is_dm:
                try:
                    ch_name = await self._resolve_channel_name(client, channel)
                    if channel not in monitor and ch_name not in monitor:
                        return
                except Exception as exc:
                    logger.debug("Could not resolve channel %s: %s", channel, exc)
                    return

            text = event.get("text", "")
            if not text:
                return

            # --- Command handling ---
            cmd = parse_command(text)
            if cmd is not None:
                cmd_name, cmd_args = cmd
                user_id = event.get("user", "") or ""
                if cmd_name in ("digest", "osint", "breach", "help", "?", "version"):
                    if not self.auth.authorized_slack(user_id):
                        logger.info(
                            "Slack user %s denied command %r — not in allowlist",
                            user_id,
                            cmd_name,
                        )
                        return
                    cd = self.auth.cooldown_remaining("slack", user_id)
                    if cd:
                        await say(text=f"⏳ Slow down — try again in {cd}s.")
                        return
                    self.auth.record("slack", user_id)
                if cmd_name == "digest":
                    await handle_digest_command(
                        cmd_args,
                        self.scheduler,
                        reply=lambda msg: say(text=msg),
                        reply_channel=channel,
                        actor=user_id,
                    )
                elif cmd_name == "osint":
                    await handle_osint_command(
                        cmd_args,
                        self.ioc_processor,
                        reply=lambda msg: say(text=msg),
                        platform=Platform.SLACK,
                    )
                elif cmd_name == "breach":
                    await handle_breach_command(
                        cmd_args,
                        self.scheduler,
                        reply=lambda msg: say(text=msg),
                        platform=Platform.SLACK,
                    )
                elif cmd_name in ("help", "?"):
                    await say(text=HELP_TEXT)
                elif cmd_name == "version":
                    await say(text=version_text())
                return  # don't also process commands as IOCs

            if (
                event.get("thread_ts")
                and event.get("thread_ts") != event.get("ts")
                and (is_dm or await self._mentions_bot(text, client, context))
                and await self._maybe_answer_thread(event, say)
            ):
                return

            # --- IOC enrichment ---
            if not self._ioc_allowed_in_channel(channel, ch_name):
                if (self.cfg.get("ioc_channels") or []) and ch_name is None and not is_dm:
                    try:
                        ch_name = await self._resolve_channel_name(client, channel)
                    except Exception:
                        ch_name = None
                if not self._ioc_allowed_in_channel(channel, ch_name):
                    return
            logger.info("Message received in channel %s: %r", channel, text[:80])
            results = await self.ioc_processor.process(text)
            for ioc, intel in results:
                pending = self.summarizer is not None and bool(intel)

                # Post immediately with a "generating…" placeholder
                resp = await say(**format_slack_message(ioc, intel, assessment_pending=pending))

                if not pending:
                    continue

                # Generate LLM summary and update the posted message in-place
                msg_ts = resp.get("ts")
                msg_channel = resp.get("channel")
                llm_summary: str = "⚠️ Assessment unavailable — summarizer did not respond"
                try:
                    llm_summary = await self.summarizer.summarize_ioc(ioc, intel)
                except Exception as exc:
                    logger.warning("IOC LLM summary failed for %s: %s", ioc.value, exc)
                    llm_summary = f"⚠️ Assessment unavailable — {exc}"

                if msg_ts and msg_channel:
                    try:
                        await client.chat_update(
                            channel=msg_channel,
                            ts=msg_ts,
                            **format_slack_message(ioc, intel, llm_summary=llm_summary),
                        )
                    except Exception as exc:
                        logger.warning("Failed to update IOC message: %s", exc)

        @self.app.event("app_mention")
        async def on_mention(event: dict, say) -> None:
            """Handle @SignalSage mentions as commands."""
            text = event.get("text", "")
            user_id = event.get("user", "") or ""
            cmd = parse_command(text)
            if cmd is not None:
                cmd_name, cmd_args = cmd
                if cmd_name in ("digest", "osint", "breach", "help", "?", "version"):
                    if not self.auth.authorized_slack(user_id):
                        logger.info(
                            "Slack user %s denied @mention command %r — not in allowlist",
                            user_id,
                            cmd_name,
                        )
                        return
                    cd = self.auth.cooldown_remaining("slack", user_id)
                    if cd:
                        await say(text=f"⏳ Slow down — try again in {cd}s.")
                        return
                    self.auth.record("slack", user_id)
                if cmd_name == "digest":
                    await handle_digest_command(
                        cmd_args,
                        self.scheduler,
                        reply=lambda msg: say(text=msg),
                        reply_channel=event.get("channel"),
                        actor=user_id,
                    )
                    return
                if cmd_name == "osint":
                    await handle_osint_command(
                        cmd_args,
                        self.ioc_processor,
                        reply=lambda msg: say(text=msg),
                        platform=Platform.SLACK,
                    )
                    return
                if cmd_name == "breach":
                    await handle_breach_command(
                        cmd_args,
                        self.scheduler,
                        reply=lambda msg: say(text=msg),
                        platform=Platform.SLACK,
                    )
                    return
                if cmd_name == "version":
                    await say(text=version_text())
                    return
            if await self._maybe_answer_thread(event, say):
                return
            await say(text=HELP_TEXT)

        async def on_reaction(event: dict, context, removed: bool) -> None:
            item = event.get("item") or {}
            user = event.get("user", "")
            reaction = str(event.get("reaction", "")).split("::")[0]
            position = _STORY_NUMBERS.get(reaction)
            useful = True if position else _VOTES.get(reaction)
            if (
                useful is None
                or item.get("type") != "message"
                or not user
                or user == context.get("bot_user_id")
                or self.scheduler is None
                or not self.auth.authorized_slack(user)
            ):
                return
            message = f"{item.get('channel')}:{item.get('ts')}"
            if await asyncio.to_thread(
                self.scheduler.store.react_feedback,
                self.platform_name,
                message,
                user,
                useful,
                removed=removed,
                position=position,
            ):
                logger.info("Slack feedback from %s on %s: %s", user, message, useful)

        @self.app.event("reaction_added")
        async def on_reaction_added(event: dict, context) -> None:
            await on_reaction(event, context, removed=False)

        @self.app.event("reaction_removed")
        async def on_reaction_removed(event: dict, context) -> None:
            await on_reaction(event, context, removed=True)

        @self.app.action(re.compile(".*"))
        async def on_any_action(ack) -> None:
            """Acknowledge all block_actions (e.g. URL buttons) to suppress 404 warnings."""
            await ack()

        @self.app.error
        async def on_error(error: Exception) -> None:
            logger.error("Slack bolt error: %s", error)

    def digest_destination(self, channel=None):
        if isinstance(channel, dict):
            ch = channel.get("slack") or self.cfg.get("digest_channel")
        else:
            ch = channel or self.cfg.get("digest_channel")
        if not ch or str(ch).isdigit():
            ch = self.cfg.get("digest_channel")
        if not ch:
            raise ValueError("No Slack digest channel configured")
        return self.platform_name, str(ch)

    def digest_payloads(self, topic, summary, meta):
        return format_digest_slack_message(topic, summary, meta=meta)

    async def send_digest(
        self,
        topic_name: str,
        summary: str,
        lookback: str | None = None,
        channel: str | None = None,
        meta: dict | None = None,
    ) -> None:
        """Send a digest message to a channel using Block Kit formatting."""
        _, ch = self.digest_destination(channel)
        meta = meta or {}
        payloads = meta.get("_payloads")
        if payloads is None:
            payloads = format_digest_slack_message(topic_name, summary, lookback, meta=meta)
        # A theme update replies in its theme's thread ("channel_id:ts").
        thread_channel, _, thread_ts = str(meta.get("_thread") or "").partition(":")
        for index, payload in enumerate(payloads):
            if index < meta.get("_offset", 0):
                continue
            if meta.get("_delivery_id"):
                payload["client_msg_id"] = str(
                    uuid.uuid5(uuid.NAMESPACE_URL, f"{meta['_delivery_id']}:{index}")
                )
            if thread_ts:
                response = await self.app.client.chat_postMessage(
                    channel=thread_channel, thread_ts=thread_ts, **payload
                )
            else:
                response = await self.app.client.chat_postMessage(channel=ch, **payload)
            articles = meta.get("articles") or []
            if meta.get("single"):
                if index == 0 and articles:
                    await self._seed_votes(response, meta, index)
            elif meta.get("combined"):
                if index == 0:
                    names = NUMBER_SHORTCODES[: len(articles)]
                    await self._seed_votes(response, meta, index, names)
            elif index < len(articles):
                await self._seed_votes(response, meta, index)
            if meta.get("_ack_async"):
                await meta["_ack_async"](index + 1)
            elif meta.get("_ack"):
                meta["_ack"](index + 1)
        parent = meta.get("_parent")
        if thread_ts and isinstance(parent, dict):
            # Best effort: the reply is out, so a failure mustn't re-send it.
            try:
                updated = format_digest_slack_message(
                    topic_name, parent["summary"], meta=parent.get("meta") or {}
                )[0]
                await self.app.client.chat_update(
                    channel=thread_channel,
                    ts=thread_ts,
                    text=updated["text"],
                    blocks=updated["blocks"],
                )
            except Exception as exc:
                logger.debug("Could not refresh theme post %s: %s", thread_ts, exc)

    async def _seed_votes(
        self, response, meta: dict, index: int, names: list[str] | tuple[str, ...] = ("+1", "-1")
    ) -> None:
        """Map a story message to its article(s) and pre-add the rating reactions.

        A per-story message gets 👍/👎; a combined post gets one number per story.

        Pre-adding is skipped when ``digest.seed_vote_reactions`` is off; users'
        own reactions still count because the message is mapped either way.

        Best effort: the message is already posted, so a failure here must not
        fail the delivery (which would re-post it).
        """
        channel, ts = response.get("channel"), response.get("ts")
        if not channel or not ts:
            return
        if meta.get("_sent_async"):
            await meta["_sent_async"](index, f"{channel}:{ts}")
        elif meta.get("_sent"):
            meta["_sent"](index, f"{channel}:{ts}")
        if not meta.get("seed_votes", True):
            return
        for name in names:
            try:
                await self.app.client.reactions_add(channel=channel, timestamp=ts, name=name)
            except Exception as exc:
                logger.debug("Could not add %s to digest story: %s", name, exc)

    async def start(self) -> None:
        """Start the Socket Mode handler (blocks until stopped)."""
        app_token = self.cfg.get("app_token", "")
        if not app_token:
            raise ValueError("Slack app_token is required for Socket Mode")
        logger.info("Starting Slack Socket Mode handler...")
        handler = AsyncSocketModeHandler(self.app, app_token)
        await handler.start_async()
