"""Tests for startup validation, migrations, and operational helpers."""

import asyncio
import json
import logging
import sqlite3

import pytest

from signalsage.config import ConfigError, validate_config, validate_digests
from signalsage.digest.migrations import SCHEMA_VERSION, migrate
from signalsage.observability import JsonFormatter, supervise


def test_config_validation_rejects_missing_enabled_platform_secret():
    with pytest.raises(ConfigError, match="bot_token"):
        validate_config({"platforms": {"slack": {"enabled": True}}})


def test_digest_validation_rejects_duplicate_names():
    with pytest.raises(ConfigError, match="duplicate"):
        validate_digests({"topics": [{"name": "News"}, {"name": "news"}]})


def test_migration_versions_new_database(tmp_path):
    db = sqlite3.connect(tmp_path / "articles.sqlite3")
    with db:
        migrate(db)
    assert db.execute("SELECT version FROM schema_version").fetchone()[0] == SCHEMA_VERSION
    assert db.execute("SELECT name FROM sqlite_master WHERE name='outbox'").fetchone()
    db.close()


def test_migration_6_marks_existing_deliveries_as_full_posts(tmp_path):
    from signalsage.digest.migrations import MIGRATIONS

    db = sqlite3.connect(tmp_path / "articles.sqlite3")
    with db:
        db.executescript(MIGRATIONS[1])
        db.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
        db.execute("INSERT INTO schema_version VALUES(5)")
        db.execute("INSERT INTO deliveries VALUES('slack:C1','a1','o1')")
        migrate(db)
    assert db.execute("SELECT headline FROM deliveries").fetchone()[0] == 0
    assert db.execute("SELECT version FROM schema_version").fetchone()[0] == SCHEMA_VERSION
    db.close()


def test_migration_7_starts_backoff_for_sources_already_failing(tmp_path):
    db = sqlite3.connect(tmp_path / "articles.sqlite3")
    with db:
        migrate(db)
        # Back to a version 6 database holding sources in each state.
        db.execute("ALTER TABLE sources DROP COLUMN failing_since")
        db.execute("UPDATE schema_version SET version=6")
        db.execute(
            "INSERT INTO sources(topic,url,last_attempt,status) VALUES('T','u1',100,'error')"
        )
        db.execute(
            "INSERT INTO sources(topic,url,last_attempt,last_success,status) "
            "VALUES('T','u2',100,50,'error')"
        )
        db.execute("INSERT INTO sources(topic,url,last_attempt,status) VALUES('T','u3',100,'ok')")
        migrate(db)
    rows = dict(db.execute("SELECT url, failing_since FROM sources").fetchall())
    assert rows == {"u1": 100, "u2": 50, "u3": None}
    assert db.execute("SELECT version FROM schema_version").fetchone()[0] == SCHEMA_VERSION
    db.close()


def test_migration_rejects_newer_database(tmp_path):
    db = sqlite3.connect(tmp_path / "articles.sqlite3")
    db.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    db.execute("INSERT INTO schema_version VALUES(?)", (SCHEMA_VERSION + 1,))
    with pytest.raises(RuntimeError, match="newer"):
        migrate(db)
    db.close()


def test_json_formatter_is_machine_readable():
    record = logging.LogRecord("test", logging.INFO, __file__, 1, "hello %s", ("world",), None)
    payload = json.loads(JsonFormatter().format(record))
    assert payload["event"] == "hello world"
    assert payload["level"] == "INFO"


async def test_supervisor_restarts_failed_component():
    attempts = 0

    async def component():
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("temporary")
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await supervise("test", component, max_backoff=0)
    assert attempts == 2


def test_migration_9_indexes_lookups_outside_primary_keys(tmp_path):
    db = sqlite3.connect(tmp_path / "articles.sqlite3")
    with db:
        migrate(db)
    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"articles_collected", "topic_articles_article", "outbox_due"} <= names
    plan = " ".join(
        str(r[-1])
        for r in db.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM outbox WHERE state='pending' AND next_attempt<=1"
        )
    )
    assert "outbox_due" in plan
    db.close()
