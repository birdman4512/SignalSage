"""Versioned, transactional SQLite schema migrations."""

import sqlite3

SCHEMA_VERSION = 9

MIGRATIONS: dict[int, str] = {
    1: """
        CREATE TABLE IF NOT EXISTS articles (
            id TEXT PRIMARY KEY, identity TEXT NOT NULL, version TEXT NOT NULL,
            data TEXT NOT NULL, collected REAL NOT NULL, body TEXT, body_kind TEXT,
            enrichment TEXT, cached_summary TEXT, summary_key TEXT);
        CREATE INDEX IF NOT EXISTS article_identity ON articles(identity, collected);
        CREATE TABLE IF NOT EXISTS topic_articles (
            topic TEXT NOT NULL, article TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'discovered',
            profile TEXT, reason TEXT, score REAL, PRIMARY KEY(topic, article));
        CREATE TABLE IF NOT EXISTS ignored_versions (
            topic TEXT NOT NULL, article TEXT NOT NULL, PRIMARY KEY(topic, article));
        CREATE TABLE IF NOT EXISTS sources (
            topic TEXT NOT NULL, url TEXT NOT NULL, last_success REAL, last_attempt REAL,
            status TEXT, error TEXT, PRIMARY KEY(topic, url));
        CREATE TABLE IF NOT EXISTS outbox (
            id TEXT PRIMARY KEY, destination TEXT NOT NULL, topic TEXT NOT NULL,
            body TEXT NOT NULL, offset INTEGER NOT NULL DEFAULT 0,
            state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt REAL NOT NULL DEFAULT 0, error TEXT, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS deliveries (
            destination TEXT NOT NULL, article TEXT NOT NULL, outbox TEXT NOT NULL,
            PRIMARY KEY(destination, article));
        CREATE TABLE IF NOT EXISTS message_articles (
            platform TEXT NOT NULL, message TEXT NOT NULL, article TEXT NOT NULL,
            PRIMARY KEY(platform, message));
        CREATE TABLE IF NOT EXISTS message_stories (
            platform TEXT NOT NULL, message TEXT NOT NULL, position INTEGER NOT NULL,
            article TEXT NOT NULL, PRIMARY KEY(platform, message, position));
        CREATE TABLE IF NOT EXISTS feedback (
            article TEXT NOT NULL, actor TEXT NOT NULL, useful INTEGER NOT NULL,
            PRIMARY KEY(article, actor));
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY, topic TEXT, started REAL, metrics TEXT);
    """,
    # Story routing: a story from any source can be linked to another topic.
    # topic_articles.routed holds why (so publish doesn't re-judge it), and
    # routes records that a story has been considered, so it's routed once.
    2: """
        CREATE TABLE IF NOT EXISTS routes (
            article TEXT PRIMARY KEY, state TEXT NOT NULL, topics TEXT, decided REAL NOT NULL);
    """,
    # Story embeddings (unit vectors, float32), kept briefly for routing and
    # longer for stories with feedback.
    3: """
        CREATE TABLE IF NOT EXISTS embeddings (
            article TEXT PRIMARY KEY, model TEXT NOT NULL, vector BLOB NOT NULL,
            created REAL NOT NULL);
    """,
    # Keyword routing first ran live, not in shadow, and routed generic matches
    # (e.g. every CVE feed entry to a "cve" keyword topic). Undo the routes that
    # haven't been posted, so the shadow stages look at those stories again.
    4: """
        DELETE FROM topic_articles WHERE routed LIKE 'keyword match%'
            AND state NOT IN ('pending', 'delivered');
        DELETE FROM routes WHERE state='keywords';
    """,
    # Persistent key-value state (e.g. CallBudget) and HTTP conditional-GET /
    # freshness tracking columns on sources.
    5: """
        CREATE TABLE IF NOT EXISTS kv_state (
            key TEXT PRIMARY KEY, value TEXT NOT NULL, updated REAL NOT NULL);
    """,
    # deliveries.headline: shown only as a headline link (the column is added
    # below), so the story can still get a full summary in a later run.
    6: "",
    # sources.failing_since: when a source's current run of failures began
    # (added below), so a source that keeps failing is retried less often.
    7: "",
    # Themes (signalsage.digest.themes): a developing story many outlets cover,
    # posted once per destination with later coverage added in its thread.
    # theme_stories reserves a story for its theme in that destination, so
    # topic digests don't post it on its own; posted is when it was shown.
    8: """
        CREATE TABLE IF NOT EXISTS themes (
            id TEXT PRIMARY KEY, destination TEXT NOT NULL, name TEXT NOT NULL,
            overview TEXT, created REAL NOT NULL, updated REAL NOT NULL,
            posted REAL, card TEXT);
        CREATE INDEX IF NOT EXISTS themes_destination ON themes(destination, updated);
        CREATE TABLE IF NOT EXISTS theme_stories (
            destination TEXT NOT NULL, identity TEXT NOT NULL, article TEXT NOT NULL,
            theme TEXT NOT NULL, added REAL NOT NULL, posted REAL,
            PRIMARY KEY(destination, identity));
        CREATE INDEX IF NOT EXISTS theme_stories_theme ON theme_stories(theme);
        CREATE TABLE IF NOT EXISTS theme_messages (
            theme TEXT NOT NULL, platform TEXT NOT NULL, message TEXT NOT NULL,
            PRIMARY KEY(theme, platform));
    """,
    # Lookups the primary keys don't cover: recent articles (collection,
    # routing, themes, pruning), an article's topics and deliveries, and the
    # outbox's due and recent messages (delivery retries every minute).
    9: """
        CREATE INDEX IF NOT EXISTS articles_collected ON articles(collected);
        CREATE INDEX IF NOT EXISTS topic_articles_article ON topic_articles(article);
        CREATE INDEX IF NOT EXISTS deliveries_article ON deliveries(article);
        CREATE INDEX IF NOT EXISTS deliveries_outbox ON deliveries(outbox);
        CREATE INDEX IF NOT EXISTS outbox_due ON outbox(state, next_attempt);
        CREATE INDEX IF NOT EXISTS outbox_created ON outbox(created);
    """,
}


def migrate(db: sqlite3.Connection) -> None:
    """Upgrade *db* to the current schema or reject a newer database."""
    db.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
    row = db.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
    current = int(row[0]) if row else 0
    if current > SCHEMA_VERSION:
        raise RuntimeError(
            f"database schema {current} is newer than supported schema {SCHEMA_VERSION}"
        )
    for version in range(current + 1, SCHEMA_VERSION + 1):
        db.executescript(MIGRATIONS[version])
        if version == 2:
            columns = {r[1] for r in db.execute("PRAGMA table_info(topic_articles)")}
            if "routed" not in columns:
                db.execute("ALTER TABLE topic_articles ADD COLUMN routed TEXT")
        if version == 5:
            columns = {r[1] for r in db.execute("PRAGMA table_info(sources)")}
            for col, col_type in (
                ("etag", "TEXT"),
                ("last_modified", "TEXT"),
                ("last_new_item", "REAL"),
            ):
                if col not in columns:
                    db.execute(f"ALTER TABLE sources ADD COLUMN {col} {col_type}")
        if version == 6:
            columns = {r[1] for r in db.execute("PRAGMA table_info(deliveries)")}
            if "headline" not in columns:
                db.execute("ALTER TABLE deliveries ADD COLUMN headline INTEGER NOT NULL DEFAULT 0")
        if version == 7:
            columns = {r[1] for r in db.execute("PRAGMA table_info(sources)")}
            if "failing_since" not in columns:
                db.execute("ALTER TABLE sources ADD COLUMN failing_since REAL")
                db.execute(
                    "UPDATE sources SET failing_since=COALESCE(last_success, last_attempt) "
                    "WHERE status='error'"
                )
        if row is None and version == 1:
            db.execute("INSERT INTO schema_version(version) VALUES(?)", (version,))
        else:
            db.execute("UPDATE schema_version SET version=?", (version,))
