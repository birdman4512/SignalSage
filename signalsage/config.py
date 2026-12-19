"""Configuration loading with environment variable substitution."""

import logging
import os
import re
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml
from apscheduler.triggers.cron import CronTrigger
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


class ConfigError(ValueError):
    """Raised when configuration is syntactically valid but unsafe or incomplete."""


def _positive_number(value: Any, path: str, *, allow_zero: bool = False) -> None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ConfigError(f"{path} must be a number")
    if value < 0 or (value == 0 and not allow_zero):
        qualifier = "non-negative" if allow_zero else "positive"
        raise ConfigError(f"{path} must be {qualifier}")


def validate_config(config: dict) -> dict:
    """Validate application settings and return them unchanged."""
    if not isinstance(config, dict):
        raise ConfigError("configuration root must be a mapping")
    platforms = config.get("platforms", {}) or {}
    if not isinstance(platforms, dict):
        raise ConfigError("platforms must be a mapping")
    enabled = 0
    for name in ("slack", "discord"):
        platform = platforms.get(name, {}) or {}
        if not isinstance(platform, dict):
            raise ConfigError(f"platforms.{name} must be a mapping")
        if platform.get("enabled"):
            enabled += 1
            if not platform.get("bot_token"):
                raise ConfigError(f"platforms.{name}.bot_token is required when enabled")
            if name == "slack" and not platform.get("app_token"):
                raise ConfigError("platforms.slack.app_token is required when enabled")
    if platforms and not enabled:
        raise ConfigError("at least one platform must be enabled")

    intel = config.get("intel", {}) or {}
    for key in ("timeout", "cache_ttl", "max_iocs_per_message"):
        if key in intel:
            _positive_number(intel[key], f"intel.{key}")
    if "auto_enrich" in intel and not isinstance(intel["auto_enrich"], bool):
        raise ConfigError("intel.auto_enrich must be true or false")

    digest = config.get("digest", {}) or {}
    if digest:
        timezone = str(digest.get("timezone", "UTC"))
        try:
            ZoneInfo(timezone)
        except Exception as exc:
            raise ConfigError(f"digest.timezone is invalid: {timezone}") from exc
        schedule = digest.get("default_schedule")
        if schedule:
            try:
                CronTrigger.from_crontab(str(schedule), timezone=timezone)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"digest.default_schedule is invalid: {schedule}") from exc
        for key in (
            "collection_minutes",
            "retention_days",
            "max_article_age_days",
            "article_chars",
            "max_prompt_chars",
            "top_stories_count",
        ):
            if key in digest:
                _positive_number(digest[key], f"digest.{key}")
        for key in (
            "max_per_source",
            "repost_window_hours",
            "age_penalty_per_day",
            "source_retry_hours",
        ):
            if key in digest:
                _positive_number(digest[key], f"digest.{key}", allow_zero=True)
        if "gemini_fallback_models" in digest:
            fallbacks = digest["gemini_fallback_models"]
            if not isinstance(fallbacks, list) or not all(
                isinstance(m, str) and m.strip() for m in fallbacks
            ):
                raise ConfigError("digest.gemini_fallback_models must be a list of model names")
        _post_mode(digest.get("post_mode"), "digest.post_mode")
        if "selective" in digest and not isinstance(digest["selective"], bool):
            raise ConfigError("digest.selective must be true or false")
        if "min_importance" in digest:
            _importance_score(digest["min_importance"], "digest.min_importance")
        routing = digest.get("routing")
        if routing is not None and routing is not False:
            if not isinstance(routing, dict):
                raise ConfigError("digest.routing must be a mapping")
            for stage in ("keywords", "ai", "embeddings"):
                value = str(routing.get(stage, "shadow")).strip().lower()
                if value not in ("off", "shadow", "on"):
                    raise ConfigError(f"digest.routing.{stage} must be one of: off, shadow, on")
            for key in ("margin_route", "margin_uncertain"):
                value = routing.get(key, 0.0)
                if (
                    not isinstance(value, (int, float))
                    or isinstance(value, bool)
                    or not 0 <= value <= 1
                ):
                    raise ConfigError(f"digest.routing.{key} must be a number from 0 to 1")
            for key in (
                "interval_minutes",
                "max_topics_per_story",
                "ai_batch_size",
                "max_age_hours",
                "embed_batch_size",
                "min_examples",
                "example_days",
            ):
                if key in routing:
                    _positive_number(routing[key], f"digest.routing.{key}")
            for key in ("max_ai_calls_per_day", "max_embed_stories_per_day", "max_embed_per_pass"):
                if key in routing:
                    _positive_number(routing[key], f"digest.routing.{key}", allow_zero=True)
        _validate_themes(digest.get("themes"))
        urgent = digest.get("urgent")
        if urgent:
            if not isinstance(urgent, dict):
                raise ConfigError("digest.urgent must be a mapping")
            _validate_digest_channel(urgent.get("channel"), "digest.urgent.channel", required=True)
            if "max_per_day" in urgent:
                _positive_number(urgent["max_per_day"], "digest.urgent.max_per_day")
            if "max_age_hours" in urgent:
                _positive_number(urgent["max_age_hours"], "digest.urgent.max_age_hours")
            if not isinstance(urgent.get("alert_keywords") or [], list):
                raise ConfigError("digest.urgent.alert_keywords must be a list")
    return config


def _validate_themes(themes: Any) -> None:
    """``digest.themes``: a mapping (or false/absent for off)."""
    if themes is None or themes is False:
        return
    if not isinstance(themes, dict):
        raise ConfigError("digest.themes must be a mapping")
    channels = themes.get("channels") or []
    if not isinstance(channels, list):
        raise ConfigError("digest.themes.channels must be a list")
    for channel in channels:
        _validate_digest_channel(channel, "digest.themes.channels", required=True)
    for key in (
        "window_hours",
        "baseline_days",
        "interval_minutes",
        "min_stories",
        "min_outlets",
        "max_candidates",
        "update_minutes",
        "active_hours",
        "max_links",
    ):
        if key in themes:
            _positive_number(themes[key], f"digest.themes.{key}")
    for key in ("max_new_per_day", "update_summary_min"):
        if key in themes:
            _positive_number(themes[key], f"digest.themes.{key}", allow_zero=True)
    window = themes.get("window_hours", 36)
    if themes.get("baseline_days", 14) * 24 <= window:
        raise ConfigError("digest.themes.baseline_days must reach back beyond window_hours")


def _validate_digest_channel(value: Any, path: str, *, required: bool = False) -> None:
    if value is None:
        if required:
            raise ConfigError(f"{path} is required")
        return
    if isinstance(value, dict):
        unknown = set(value) - {"slack", "discord"}
        if unknown:
            raise ConfigError(f"{path} has unknown platform keys: {', '.join(sorted(unknown))}")
        valid_entries = 0
        if "slack" in value and value["slack"] is not None:
            if not isinstance(value["slack"], str) or not value["slack"].strip():
                raise ConfigError(f"{path}.slack must be a non-empty string")
            valid_entries += 1
        if "discord" in value and value["discord"] is not None:
            d = value["discord"]
            if isinstance(d, bool) or not (
                (isinstance(d, int) and d > 0)
                or (isinstance(d, str) and d.strip().isdigit() and int(d) > 0)
            ):
                raise ConfigError(f"{path}.discord must be a positive channel ID")
            valid_entries += 1
        if required and valid_entries == 0:
            raise ConfigError(f"{path} must define at least one platform channel")
        return
    if isinstance(value, bool):
        raise ConfigError(f"{path} must be a channel name, ID, or platform mapping")
    if isinstance(value, int):
        if value <= 0:
            raise ConfigError(f"{path} must be a positive channel ID")
        return
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{path} is required" if required else f"{path} must not be empty")


POST_MODES = ("combined", "individual")


def _post_mode(value: Any, path: str) -> None:
    if value is not None and str(value).strip().lower() not in POST_MODES:
        raise ConfigError(f"{path} must be one of: {', '.join(POST_MODES)}")


def _importance_score(value: Any, path: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
        raise ConfigError(f"{path} must be a whole number from 1 to 5")


def _validate_criteria(value: Any, path: str) -> None:
    """``{fact: [allowed values], hints: [regex, ...]}`` (topic filter, share_when)."""
    if not isinstance(value, dict) or not value:
        raise ConfigError(f"{path} must be a mapping of fact names to allowed values")
    for key, allowed in value.items():
        if key == "hints":
            if not isinstance(allowed, list):
                raise ConfigError(f"{path}.hints must be a list of regular expressions")
            for hint in allowed:
                try:
                    re.compile(str(hint))
                except re.error as exc:
                    raise ConfigError(
                        f"{path}.hints has an invalid pattern {hint!r}: {exc}"
                    ) from exc
        elif not isinstance(allowed, (list, str, int)) or isinstance(allowed, bool):
            raise ConfigError(f"{path}.{key} must be a value or a list of values")


def _validate_source_kind(source: dict, path: str) -> None:
    from signalsage.digest.adapters import ADAPTERS

    kind = source.get("kind")
    if kind is not None and str(kind) not in ADAPTERS:
        raise ConfigError(f"{path}.kind must be one of: {', '.join(sorted(ADAPTERS))}")
    if "share_when" in source:
        _validate_criteria(source["share_when"], f"{path}.share_when")


def _validate_stage_options(topic: dict, path: str) -> None:
    from signalsage.digest.enrichers import ENRICHERS
    from signalsage.digest.stages import STAGES, SUMMARY_MODES

    if "filter" in topic:
        _validate_criteria(topic["filter"], f"{path}.filter")
    enrich = topic.get("enrich")
    if enrich is not None:
        if not isinstance(enrich, list) or any(str(e) not in ENRICHERS for e in enrich):
            raise ConfigError(
                f"{path}.enrich must list enrichers from: {', '.join(sorted(ENRICHERS))}"
            )
    mode = topic.get("summarize")
    if mode is not None and str(mode).strip().lower() not in SUMMARY_MODES:
        raise ConfigError(f"{path}.summarize must be one of: {', '.join(SUMMARY_MODES)}")
    stages = topic.get("stages")
    if stages is not None:
        if not isinstance(stages, list) or not stages or any(str(s) not in STAGES for s in stages):
            raise ConfigError(f"{path}.stages must list stages from: {', '.join(STAGES)}")
    for key in ("urgent_keywords", "alert_keywords"):
        if not isinstance(topic.get(key) or [], list):
            raise ConfigError(f"{path}.{key} must be a list")
    for key in ("repost_window_hours", "age_penalty_per_day"):
        if key in topic:
            _positive_number(topic[key], f"{path}.{key}", allow_zero=True)
    if "max_article_age_days" in topic:
        _positive_number(topic["max_article_age_days"], f"{path}.max_article_age_days")
    if "selective" in topic and not isinstance(topic["selective"], bool):
        raise ConfigError(f"{path}.selective must be true or false")
    if "min_importance" in topic:
        _importance_score(topic["min_importance"], f"{path}.min_importance")
    if "alert_min_affected" in topic:
        value = topic["alert_min_affected"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ConfigError(f"{path}.alert_min_affected must be a positive whole number")


def validate_digests(watchlist: dict, timezone: str = "UTC") -> dict:
    """Validate topic definitions, including source URLs and cron expressions."""
    topics = watchlist.get("topics", [])
    if not isinstance(topics, list):
        raise ConfigError("digest topics must be a list")
    names: set[str] = set()
    for index, topic in enumerate(topics):
        path = f"topics[{index}]"
        if not isinstance(topic, dict):
            raise ConfigError(f"{path} must be a mapping")
        name = str(topic.get("name", "")).strip()
        if not name:
            raise ConfigError(f"{path}.name is required")
        if name.casefold() in names:
            raise ConfigError(f"duplicate digest topic name: {name}")
        names.add(name.casefold())
        sources = topic.get("sources", [])
        if not isinstance(sources, list):
            raise ConfigError(f"{path}.sources must be a list")
        for source_index, source in enumerate(sources):
            url = source.get("url", "") if isinstance(source, dict) else ""
            if not str(url).startswith(("http://", "https://")):
                raise ConfigError(f"{path}.sources[{source_index}].url must be HTTP(S)")
            pattern = source.get("link_pattern")
            if pattern is not None:
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    raise ConfigError(
                        f"{path}.sources[{source_index}].link_pattern is invalid: {exc}"
                    ) from exc
            _validate_source_kind(source, f"{path}.sources[{source_index}]")
        _post_mode(topic.get("post_mode"), f"{path}.post_mode")
        _validate_stage_options(topic, path)
        if "digest_channel" in topic:
            _validate_digest_channel(topic.get("digest_channel"), f"{path}.digest_channel")
        description = topic.get("description")
        if description is not None and not isinstance(description, str):
            raise ConfigError(f"{path}.description must be text")
        if name.startswith("_"):
            raise ConfigError(f"{path}.name must not start with '_'")
        schedule = topic.get("schedule")
        if schedule and not topic.get("watch_mode"):
            try:
                CronTrigger.from_crontab(str(schedule), timezone=timezone)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"{path}.schedule is invalid: {schedule}") from exc
    for index, source in enumerate(watchlist.get("sources") or []):
        path = f"sources.yaml[{index}]"
        if not isinstance(source, dict):
            raise ConfigError(f"{path} must be a mapping")
        if not str(source.get("url", "")).startswith(("http://", "https://")):
            raise ConfigError(f"{path}.url must be HTTP(S)")
        pinned = source.get("topics") or []
        if not isinstance(pinned, list):
            raise ConfigError(f"{path}.topics must be a list of topic names")
        for topic_name in pinned:
            if str(topic_name).casefold() not in names:
                raise ConfigError(f"{path}.topics names an unknown topic: {topic_name}")
        if "share" in source and not isinstance(source["share"], bool):
            raise ConfigError(f"{path}.share must be true or false")
        _validate_source_kind(source, path)
        pattern = source.get("link_pattern")
        if pattern is not None:
            try:
                re.compile(str(pattern))
            except re.error as exc:
                raise ConfigError(f"{path}.link_pattern is invalid: {exc}") from exc
    return watchlist


# Supports ${VAR} and ${VAR:-default} syntax
_ENV_VAR_RE = re.compile(r"\$\{([^}:-]+)(?::-([^}]*))?\}")


def _expand_env(value: Any) -> Any:
    """Recursively walk dict/list/str and substitute ${VAR} and ${VAR:-default} patterns."""
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if isinstance(value, str):

        def replacer(match: re.Match) -> str:
            var_name = match.group(1)
            has_default = match.group(2) is not None
            default = match.group(2) if has_default else ""
            env_value = os.environ.get(var_name)
            if env_value is not None:
                return env_value
            if has_default:
                return default
            logger.debug("Environment variable %s not set (no default)", var_name)
            return ""

        result = _ENV_VAR_RE.sub(replacer, value)
        if result.lower() == "true":
            return True
        if result.lower() == "false":
            return False
        return result
    return value


def _deep_merge(base: Any, override: Any) -> Any:
    """Merge *override* into *base*: mappings merge key by key, anything else replaces."""
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        for key, value in override.items():
            merged[key] = _deep_merge(base.get(key), value) if key in base else value
        return merged
    return override


def load_config(path: str = "config/config.yaml") -> dict:
    """Load and expand the main configuration file.

    A sibling ``*.local.yaml`` (e.g. ``config/config.local.yaml``) is gitignored
    and merged over it, so an install keeps private settings such as its
    interest profile without editing the tracked file that ``git pull`` updates.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        local = Path(path).with_suffix(".local.yaml")
        if local.is_file():
            with open(local, encoding="utf-8") as fh:
                raw = _deep_merge(raw, yaml.safe_load(fh) or {})
            logger.info("Merged local config overrides from %s", local)
        return _expand_env(raw) or {}
    except FileNotFoundError:
        logger.error("Config file not found: %s", path)
        raise
    except yaml.YAMLError as exc:
        logger.error("Failed to parse config YAML: %s", exc)
        raise


def load_digests(path: str = "config/digests") -> dict:
    """Load every digest topic from the digests directory.

    Each ``*.yaml`` file in the directory defines one digest topic — its keys
    are the topic fields (``name``, ``schedule``, ``sources``, ...). Dropping a
    new file into the directory adds a new digest; no other file needs editing.

    Files using a ``*.local.yaml`` suffix are install-private and gitignored, so
    a deployment can carry private digests alongside the repo's core set. A file
    may also wrap a ``topics:`` list to define several topics at once.

    Returns ``{"topics": [...]}`` so callers see the same shape as before.
    A missing directory is non-fatal — it just yields no topics.
    """
    dir_path = Path(path)
    if not dir_path.is_dir():
        logger.warning("Digest directory not found: %s — no digest topics loaded", path)
        return {"topics": []}

    topics: list[dict] = []
    for file in sorted(dir_path.glob("*.yaml")):
        try:
            with open(file, encoding="utf-8") as fh:
                raw = yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            logger.error("Failed to parse digest file %s: %s", file.name, exc)
            raise

        if raw is None:
            logger.warning("Digest file %s is empty — skipping", file.name)
            continue

        raw = _expand_env(raw)
        if isinstance(raw, list):
            topics.extend(raw)
        elif isinstance(raw, dict) and "topics" in raw:
            topics.extend(raw.get("topics") or [])
        elif isinstance(raw, dict):
            topics.append(raw)
        else:
            logger.warning("Ignoring digest file %s — unexpected top-level type", file.name)

    logger.info("Loaded %d digest topic(s) from %s", len(topics), path)
    sources = load_sources(dir_path.parent)
    by_name = {str(t.get("name", "")).casefold(): t for t in topics if isinstance(t, dict)}
    for source in sources:
        if not isinstance(source, dict):
            continue
        for name in source.get("topics") or []:
            topic = by_name.get(str(name).casefold())
            if topic is None:
                continue  # validate_digests reports it
            own = topic.setdefault("sources", [])
            if isinstance(own, list) and all(
                not isinstance(s, dict) or s.get("url") != source.get("url") for s in own
            ):
                own.append(source)
    return {"topics": topics, "sources": sources}


def load_sources(config_dir: str | Path = "config") -> list:
    """The central source list: ``sources.yaml`` then ``sources.local.yaml``.

    A source's ``topics`` always receive its stories; with routing, routed topics
    can receive them too unless the source sets ``share: false``. A source with
    no ``topics`` feeds routing only.
    """
    sources: list = []
    for name in ("sources.yaml", "sources.local.yaml"):
        file = Path(config_dir) / name
        if not file.is_file():
            continue
        with open(file, encoding="utf-8") as fh:
            raw = _expand_env(yaml.safe_load(fh))
        if raw is None:
            continue
        if isinstance(raw, dict):
            raw = raw.get("sources")
        if not isinstance(raw, list):
            raise ConfigError(f"{name} must be a list of sources (or a `sources:` list)")
        sources.extend(raw)
    if sources:
        logger.info("Loaded %d source(s) from the central source list", len(sources))
    return sources
