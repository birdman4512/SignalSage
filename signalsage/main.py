"""SignalSage main entry point."""

import asyncio
import logging
import os
import sys
from collections.abc import Callable

from signalsage.observability import HealthServer, configure_logging, supervise

configure_logging()
logger = logging.getLogger(__name__)


async def main() -> None:
    # ------------------------------------------------------------------ #
    # Config                                                               #
    # ------------------------------------------------------------------ #
    from signalsage.config import (
        ConfigError,
        load_config,
        load_digests,
        validate_config,
        validate_digests,
    )

    try:
        cfg = validate_config(load_config())
        watchlist = validate_digests(
            load_digests(), (cfg.get("digest", {}) or {}).get("timezone", "UTC")
        )
    except (FileNotFoundError, ConfigError) as exc:
        logger.error("Configuration error: %s", exc)
        sys.exit(1)

    intel_cfg = cfg.get("intel", {})
    timeout: int = intel_cfg.get("timeout", 10)

    # ------------------------------------------------------------------ #
    # Intel providers                                                      #
    # ------------------------------------------------------------------ #
    import httpx

    from signalsage.bootstrap import build_llm, build_providers

    # One shared httpx.AsyncClient is reused by every provider so consecutive IOC
    # lookups skip the TCP/TLS handshake. Limits chosen for the typical workload:
    # ~16 providers × max_iocs_per_message=5 burst.
    shared_http_client = httpx.AsyncClient(
        timeout=timeout,
        limits=httpx.Limits(max_keepalive_connections=20, max_connections=50),
    )

    providers = build_providers(cfg, shared_http_client)

    # ------------------------------------------------------------------ #
    # IOC Processor                                                        #
    # ------------------------------------------------------------------ #
    from signalsage.ioc.processor import IOCProcessor

    processor = IOCProcessor(
        providers=providers,
        cache_ttl=intel_cfg.get("cache_ttl", 3600),
        max_per_msg=intel_cfg.get("max_iocs_per_message", 5),
    )

    # ------------------------------------------------------------------ #
    # LLM + Digest Summarizer                                             #
    # ------------------------------------------------------------------ #
    digest_cfg = cfg.get("digest", {})
    from signalsage.digest import fetcher as digest_fetcher

    digest_fetcher.set_http_client(shared_http_client)
    summarizer = None
    try:
        llm = build_llm(digest_cfg, http_client=shared_http_client)
    except Exception as exc:
        logger.error("Failed to initialize the Gemini LLM: %s", exc)
        llm = None

    if llm:
        from signalsage.digest.summarizer import DigestSummarizer

        summarizer = DigestSummarizer(
            llm=llm,
            max_chars=digest_cfg.get("article_chars", 24000),
            max_total_chars=digest_cfg.get("max_prompt_chars", 30000),
            # Several articles per call: the free tier limits requests per day.
            batch_size=int(digest_cfg.get("llm_batch_size", 8)),
            batch_chars=int(digest_cfg.get("llm_batch_chars", 100_000)),
        )
        logger.info("Digest summarizer ready (Gemini model: %s)", getattr(llm, "model", "?"))
    else:
        logger.warning("Digest summarizer not started — set GEMINI_API_KEY to enable it")

    # ------------------------------------------------------------------ #
    # Bot initialization                                                   #
    # ------------------------------------------------------------------ #
    tasks: list[asyncio.Task] = []
    notifiers: list[Callable] = []
    scheduler = None
    slack_bot = None
    discord_bot = None

    platforms_cfg = cfg.get("platforms", {})

    # Shared command-auth gate. Empty allowlists = open (anyone in monitored channels).
    from signalsage.bots.auth import CommandAuth

    auth_cfg = cfg.get("auth", {}) or {}
    command_auth = CommandAuth(
        slack_users=(platforms_cfg.get("slack", {}) or {}).get("command_allowlist") or [],
        discord_users=(platforms_cfg.get("discord", {}) or {}).get("command_allowlist") or [],
        cooldown_seconds=int(auth_cfg.get("command_cooldown_seconds", 30)),
    )

    # Slack
    if platforms_cfg.get("slack", {}).get("enabled"):
        try:
            from signalsage.bots.slack import SlackBot

            slack_bot = SlackBot(cfg, processor, summarizer=summarizer, auth=command_auth)
            notifiers.append(slack_bot.send_digest)
            tasks.append(asyncio.create_task(supervise("slack", slack_bot.start), name="slack"))
            logger.info("Slack bot task created")
        except Exception as exc:
            logger.error("Failed to initialize Slack bot: %s", exc)

    # Discord
    if platforms_cfg.get("discord", {}).get("enabled"):
        try:
            from signalsage.bots.discord_bot import DiscordBot

            discord_bot = DiscordBot(cfg, processor, summarizer=summarizer, auth=command_auth)
            notifiers.append(discord_bot.send_digest)
            tasks.append(
                asyncio.create_task(supervise("discord", discord_bot.start_bot), name="discord")
            )
            logger.info("Discord bot task created")
        except Exception as exc:
            logger.error("Failed to initialize Discord bot: %s", exc)

    if not tasks:
        logger.error("No platforms enabled. Enable at least one platform in config/config.yaml.")
        return

    # ------------------------------------------------------------------ #
    # Scheduler                                                            #
    # ------------------------------------------------------------------ #
    if (watchlist.get("topics") or []) and notifiers:
        from signalsage.scheduler import DigestScheduler

        # Shortlisted podcast episodes are transcribed by Gemini (audio input).
        transcriber = None
        if summarizer and digest_cfg.get("transcribe_podcasts", True):
            transcriber = getattr(summarizer.llm, "transcribe", None)
        logger.info("Podcast transcription %s", "enabled (Gemini)" if transcriber else "disabled")

        try:
            scheduler = DigestScheduler(
                summarizer=summarizer,
                watchlist=watchlist,
                notifiers=notifiers,
                default_schedule=digest_cfg.get("default_schedule", "0 6 * * *"),
                timezone=digest_cfg.get("timezone", "UTC"),
                transcriber=transcriber,
                data_dir=digest_cfg.get("data_dir", "data"),
                top_stories_count=int(digest_cfg.get("top_stories_count", 10)),
                lookback_buffer_hours=float(digest_cfg.get("lookback_buffer_hours", 2)),
                watch_default_poll_minutes=int(digest_cfg.get("watch_default_poll_minutes", 15)),
                active_hours=digest_cfg.get("active_hours"),
                profile=digest_cfg.get("profile") or {},
                processor=processor,
                pipeline_settings=digest_cfg,
            )
            scheduler.start()
            # Give bots a scheduler reference so !digest commands work
            if slack_bot is not None:
                slack_bot.scheduler = scheduler
            if discord_bot is not None:
                discord_bot.scheduler = scheduler
            if not summarizer:
                logger.info("Digest scheduler collecting feeds and publishing facts-only alerts")
        except Exception as exc:
            logger.error("Failed to start digest scheduler: %s", exc)
    elif not notifiers:
        logger.info("Digest scheduler not started — no notifiers available")

    # ------------------------------------------------------------------ #
    # Run                                                                  #
    # ------------------------------------------------------------------ #
    def _metrics() -> dict:
        if scheduler is not None and hasattr(scheduler, "pipeline"):
            status = scheduler.pipeline.store.status()
            status["budget_ai_used_24h"] = scheduler.pipeline._route_budget.used()
            status["budget_embed_used_24h"] = scheduler.pipeline._embed_budget.used()
            return status
        return {"components": len(tasks)}

    health = HealthServer(_metrics)
    health_port = int(os.getenv("HEALTH_PORT", "8080"))
    await health.start(port=health_port)
    health.ready = True
    logger.info("SignalSage started. Running %d bot(s); health port=%d", len(tasks), health_port)
    try:
        await asyncio.gather(*tasks)
    except asyncio.CancelledError:
        logger.info("Bot tasks cancelled")
    except Exception as exc:
        logger.exception("Unexpected error: %s", exc)
    finally:
        health.ready = False
        await health.close()
        if scheduler:
            scheduler.shutdown()
        digest_fetcher.set_http_client(None)
        await shared_http_client.aclose()
        logger.info("SignalSage shutting down")


def run() -> None:
    """Console-script entry point."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Received keyboard interrupt, exiting")


if __name__ == "__main__":
    run()
