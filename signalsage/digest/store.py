"""Durable article state and an at-least-once delivery outbox, using SQLite."""

import asyncio
import json
import sqlite3
import time
import uuid
from array import array
from contextlib import contextmanager
from pathlib import Path

from .migrations import migrate
from .ranking import (
    article_identity,
    canonical_url,
    fingerprint,
    similar_story,
    source_feedback_key,
)

# Bulk scans read every column but the cached article text (up to 24 KB a
# story), which only the few stories a run posts need.
_SCAN_COLUMNS = (
    "a.id, a.identity, a.version, a.data, a.collected, a.body_kind, a.enrichment, "
    "a.cached_summary, a.summary_key, (a.body IS NOT NULL AND a.body != '') AS has_body"
)


class ArticleStore:
    def __init__(self, data_dir: str):
        self.path = Path(data_dir) / "articles.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            migrate(db)

    async def acall(self, method: str, *args, **kwargs):
        """Run a repository operation off the asyncio event loop."""
        return await asyncio.to_thread(getattr(self, method), *args, **kwargs)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        # WAL + NORMAL: a commit no longer fsyncs. Measured on the production
        # disk, FULL cost 65 ms per commit versus 0.5 ms — enough that a publish
        # run's per-article decisions blocked the event loop for ~10s and
        # dropped the Slack socket. A power cut can lose the last few commits
        # but can't corrupt the database; delivery is at-least-once regardless.
        db.execute("PRAGMA synchronous=NORMAL")
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def checkpoint(self, topic: str, url: str) -> float | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT last_success FROM sources WHERE topic=? AND url=?", (topic, url)
            ).fetchone()
            return row[0] if row else None

    def source_validators(self, topic: str, url: str) -> dict[str, str | None]:
        """Return stored ETag / Last-Modified headers for conditional GET."""
        with self.connect() as db:
            row = db.execute(
                "SELECT etag, last_modified FROM sources WHERE topic=? AND url=?", (topic, url)
            ).fetchone()
            if not row:
                return {"etag": None, "last_modified": None}
            return {"etag": row["etag"], "last_modified": row["last_modified"]}

    def source_backoff(self, topic: str, url: str, retry_hours: float) -> float:
        """Hours a persistently failing source has been down, if it should be
        skipped now; 0 to fetch it. After *retry_hours* of continuous failure it
        is tried once per *retry_hours*; one success resets it."""
        if retry_hours <= 0:
            return 0.0
        with self.connect() as db:
            row = db.execute(
                "SELECT failing_since, last_attempt FROM sources WHERE topic=? AND url=?",
                (topic, url),
            ).fetchone()
        if not row or row["failing_since"] is None:
            return 0.0
        now, window = time.time(), retry_hours * 3600
        down = now - row["failing_since"]
        if down >= window and now - (row["last_attempt"] or 0) < window:
            return down / 3600
        return 0.0

    def ingest(
        self,
        topic: str,
        source: dict,
        items: list[dict],
        error: str | None = None,
        bootstrap_cutoff: float | None = None,
        etag: str | None = None,
        last_modified: str | None = None,
        not_modified: bool = False,
    ) -> int:
        """Persist items and their collection checkpoint in the SAME transaction."""
        now = time.time()
        added = 0
        with self.connect() as db:
            if not_modified:
                db.execute(
                    """INSERT INTO sources(topic,url,last_attempt,last_success,status,error,etag,last_modified)
                    VALUES(?,?,?,?,?,?,?,?)
                    ON CONFLICT(topic,url) DO UPDATE SET last_attempt=excluded.last_attempt,
                    last_success=excluded.last_success,status='ok',error=NULL,failing_since=NULL,
                    etag=COALESCE(excluded.etag,sources.etag),
                    last_modified=COALESCE(excluded.last_modified,sources.last_modified)""",
                    (topic, source["url"], now, now, "ok", None, etag, last_modified),
                )
                return 0
            db.execute(
                """INSERT INTO sources(topic,url,last_attempt,status,error,etag,last_modified,
                    failing_since)
                VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(topic,url) DO UPDATE SET last_attempt=excluded.last_attempt,
                status=excluded.status,error=excluded.error,
                etag=COALESCE(excluded.etag,sources.etag),
                last_modified=COALESCE(excluded.last_modified,sources.last_modified),
                failing_since=CASE WHEN excluded.failing_since IS NULL THEN NULL
                    ELSE COALESCE(sources.failing_since, excluded.failing_since) END""",
                (
                    topic,
                    source["url"],
                    now,
                    "error" if error else "ok" if items else "empty",
                    error,
                    etag,
                    last_modified,
                    now if error else None,
                ),
            )
            if error:
                return 0
            for item in items:
                record = dict(
                    item,
                    source_name=source.get("name", ""),
                    source_url=source["url"],
                    source_image_url=source.get("image_url"),
                )
                identity, version = article_identity(record)
                article = fingerprint([identity, version])
                if db.execute(
                    "SELECT 1 FROM ignored_versions WHERE topic=? AND article=?", (topic, article)
                ).fetchone():
                    continue
                published = record.get("published_ts")
                if (
                    bootstrap_cutoff is not None
                    and published is not None
                    and published < bootstrap_cutoff
                ):
                    db.execute(
                        "INSERT OR IGNORE INTO ignored_versions VALUES(?,?)", (topic, article)
                    )
                    continue
                record.update(
                    id=article,
                    identity=identity,
                    version=version,
                    link=canonical_url(record.get("link", "")),
                )
                db.execute(
                    "INSERT OR IGNORE INTO articles(id,identity,version,data,collected) VALUES(?,?,?,?,?)",
                    (article, identity, version, json.dumps(record), now),
                )
                cur = db.execute(
                    "INSERT OR IGNORE INTO topic_articles(topic,article) VALUES(?,?)",
                    (topic, article),
                )
                added += cur.rowcount
            db.execute(
                "UPDATE sources SET last_success=?, last_new_item=CASE WHEN ?>0 THEN ? ELSE last_new_item END WHERE topic=? AND url=?",
                (now, added, now, topic, source["url"]),
            )
        return added

    def candidates(self, topic: str, profile: str, max_age_days: float | None = None) -> list[dict]:
        """Undelivered, unrejected latest versions for *topic*.

        *max_age_days* drops stale backlog: an article first collected, or
        published, longer ago than this is old news and is never posted, even
        on a quiet day with nothing newer to crowd it out. It also keeps each
        publish run's dedup scan proportional to recent volume rather than to
        the whole retention window.
        """
        cutoff = time.time() - max_age_days * 86400 if max_age_days else 0.0
        with self.connect() as db:
            rows = db.execute(
                f"""SELECT {_SCAN_COLUMNS}, t.routed, t.state AS topic_state,
                t.profile AS topic_profile
                FROM articles a JOIN topic_articles t ON t.article=a.id
                WHERE t.topic=? AND a.collected>=?
                AND (t.state!='rejected' OR t.profile!=? OR t.profile IS NULL)
                AND NOT EXISTS (SELECT 1 FROM articles newer
                    WHERE newer.identity=a.identity AND newer.collected>a.collected)
                ORDER BY a.collected DESC""",
                (topic, cutoff, profile),
            ).fetchall()
        articles = []
        for row in rows:
            article = self._article(row)
            if row["topic_state"] == "relevant" and row["topic_profile"] == profile:
                article["judged_relevant"] = True  # a past run's model verdict; don't ask again
            articles.append(article)
        return [a for a in articles if (a.get("published_ts") or cutoff) >= cutoff]

    @staticmethod
    def _article(row) -> dict:
        data = json.loads(row["data"])
        keys = row.keys()
        if "body" in keys:
            body = row["body"]
        else:
            # A scan leaves the text out; prepare() loads it for the few it posts.
            body = None
            if row["has_body"]:
                data["_body_stored"] = True
        data.update(
            body=body,
            body_kind=row["body_kind"],
            enrichment=json.loads(row["enrichment"] or "[]"),
            cached_summary=row["cached_summary"],
            summary_key=row["summary_key"],
            collected=row["collected"],
        )
        if "routed" in row.keys() and row["routed"]:
            data["routed"] = row["routed"]
        return data

    def route_candidates(self, since: float) -> list[dict]:
        """Latest versions collected since *since* that routing hasn't decided yet.

        Each article carries ``linked``: the topics it already belongs to.
        """
        with self.connect() as db:
            rows = db.execute(
                f"""SELECT {_SCAN_COLUMNS}, (SELECT group_concat(t.topic, char(31)) FROM topic_articles t
                    WHERE t.article=a.id) AS linked
                FROM articles a WHERE a.collected>=?
                AND NOT EXISTS (SELECT 1 FROM routes r WHERE r.article=a.id)
                AND NOT EXISTS (SELECT 1 FROM articles newer
                    WHERE newer.identity=a.identity AND newer.collected>a.collected)
                ORDER BY a.collected DESC""",
                (since,),
            ).fetchall()
        out = []
        for row in rows:
            article = self._article(row)
            article["linked"] = [t for t in (row["linked"] or "").split("\x1f") if t]
            out.append(article)
        return out

    def embeddings(self, articles: list[str], model: str) -> dict[str, list[float]]:
        """Stored unit vectors for *articles* made by *model*."""
        out: dict[str, list[float]] = {}
        with self.connect() as db:
            for start in range(0, len(articles), 500):
                chunk = articles[start : start + 500]
                marks = ",".join("?" * len(chunk))
                for article, blob in db.execute(
                    f"SELECT article, vector FROM embeddings WHERE model=? AND article IN ({marks})",
                    (model, *chunk),
                ):
                    out[article] = array("f", blob).tolist()
        return out

    def topic_examples(
        self, topic: str, model: str, since: float, limit: int = 300
    ) -> list[list[float]]:
        """Embeddings of *topic*'s recent stories from its own sources.

        Routed stories are left out, so routing never learns from itself.
        """
        with self.connect() as db:
            rows = db.execute(
                """SELECT e.vector FROM topic_articles t
                JOIN embeddings e ON e.article=t.article AND e.model=?
                JOIN articles a ON a.id=t.article
                WHERE t.topic=? AND t.routed IS NULL AND a.collected>=?
                ORDER BY a.collected DESC LIMIT ?""",
                (model, topic, since, limit),
            ).fetchall()
        return [array("f", row[0]).tolist() for row in rows]

    def save_embeddings(self, model: str, vectors: dict[str, list[float]]) -> None:
        now = time.time()
        with self.connect() as db:
            db.executemany(
                "INSERT OR REPLACE INTO embeddings(article,model,vector,created) VALUES(?,?,?,?)",
                [(a, model, array("f", v).tobytes(), now) for a, v in vectors.items()],
            )

    def route(
        self,
        article: str,
        topics: list[tuple[str, str]],
        state: str | None,
        detail: dict | None = None,
    ) -> int:
        """Link *article* to each (topic, reason) and record the routing decision.

        A topic the article already belongs to keeps its existing row. With no
        *state* the decision stays open (routing will look at it again).
        *detail* records what shadow stages would have done, alongside it.
        """
        with self.connect() as db:
            return self._route(db, article, topics, state, detail)

    @staticmethod
    def _route(db, article: str, topics, state: str | None, detail: dict | None) -> int:
        added = 0
        for topic, reason in topics:
            cur = db.execute(
                "INSERT OR IGNORE INTO topic_articles(topic,article,routed) VALUES(?,?,?)",
                (topic, article, reason[:200]),
            )
            added += cur.rowcount
        if state is not None:
            db.execute(
                "INSERT OR REPLACE INTO routes(article,state,topics,decided) VALUES(?,?,?,?)",
                (
                    article,
                    state,
                    json.dumps({"routed": topics, **(detail or {})}),
                    time.time(),
                ),
            )
        return added

    def route_many(self, entries: list[tuple]) -> int:
        """:meth:`route` for many (article, topics, state, detail), in one transaction."""
        added = 0
        with self.connect() as db:
            for article, topics, state, detail in entries:
                added += self._route(db, article, topics, state, detail)
        return added

    def decision(
        self, topic: str, article: str, profile: str, state: str, score: float, reasons: list[str]
    ):
        with self.connect() as db:
            db.execute(
                "UPDATE topic_articles SET state=?,profile=?,score=?,reason=? WHERE topic=? AND article=?",
                (state, profile, score, json.dumps(reasons), topic, article),
            )

    def decisions(self, topic: str, profile: str, state: str, entries: list[tuple]):
        """:meth:`decision` for many (article, score, reasons), in one transaction."""
        with self.connect() as db:
            db.executemany(
                "UPDATE topic_articles SET state=?,profile=?,score=?,reason=? WHERE topic=? AND article=?",
                [
                    (state, profile, score, json.dumps(reasons), topic, article)
                    for article, score, reasons in entries
                ],
            )

    def content(self, article: str) -> tuple[str | None, str | None, list[dict]]:
        """A story's cached text, its kind and enrichment (see :meth:`cache_content`)."""
        with self.connect() as db:
            row = db.execute(
                "SELECT body, body_kind, enrichment FROM articles WHERE id=?", (article,)
            ).fetchone()
        if row is None:
            return None, None, []
        return row[0], row[1], json.loads(row[2] or "[]")

    def cache_content(self, article: str, body: str, kind: str, enrichment: list[dict]):
        with self.connect() as db:
            db.execute(
                "UPDATE articles SET body=?,body_kind=?,enrichment=? WHERE id=?",
                (body, kind, json.dumps(enrichment), article),
            )

    def cache_summary(self, article: str, key: str, summary: str):
        with self.connect() as db:
            db.execute(
                "UPDATE articles SET cached_summary=?,summary_key=? WHERE id=?",
                (summary, key, article),
            )
            db.execute(
                "UPDATE topic_articles SET state='summarized' WHERE article=? AND state!='rejected'",
                (article,),
            )

    def reservations(
        self, destination: str, repost_hours: float = 24.0, include_headlines: bool = False
    ) -> tuple[set[str], list[dict]]:
        """Snapshot of what *destination* already has: (reserved keys, recent articles).

        Reserved keys are the article (version) IDs delivered there, plus the
        identities (canonical URLs) of stories delivered within *repost_hours*:
        a revised version of a page is held back until that window passes.
        Measured: 40 of 41 same-URL repeats came within 24 h of the earlier
        post, nearly all headline rewrites of live or rolling stories.
        Both kinds of key are content fingerprints, so they can't collide.

        After the window, a revision still counts as the story already sent
        unless it was collected *repost_hours* or more after that post: live
        blogs otherwise came back 36-40 h later as a stale version collected a
        few hours after the first post (``_repost_after`` on recent articles).

        Pending deliveries count too, preventing simultaneous topic duplicates.
        Headline-only links count only with *include_headlines*: they keep a
        story from being a headline link twice, not from a full summary later.
        Take one snapshot per publish run and test candidates with ``reserved``
        rather than calling ``is_reserved`` per candidate, which re-reads and
        re-decodes every recent delivery each time.
        """
        only = "" if include_headlines else " AND d.headline=0"
        with self.connect() as db:
            ids = {
                row[0]
                for row in db.execute(
                    "SELECT article FROM deliveries d WHERE destination=?" + only, (destination,)
                )
            }
            # A story in one of this destination's themes belongs to that theme's
            # thread (it may not be posted there yet): no topic posts it alone.
            ids.update(
                row[0]
                for row in db.execute(
                    "SELECT identity FROM theme_stories WHERE destination=?", (destination,)
                )
            )
            if repost_hours > 0:
                ids.update(
                    row[0]
                    for row in db.execute(
                        """SELECT DISTINCT a.identity FROM deliveries d
                        JOIN outbox o ON o.id=d.outbox JOIN articles a ON a.id=d.article
                        WHERE d.destination=? AND o.created>?"""
                        + only,
                        (destination, time.time() - repost_hours * 3600),
                    )
                )
            recent = []
            for data, delivered in db.execute(
                """SELECT a.data, o.created FROM deliveries d JOIN articles a ON a.id=d.article
                JOIN outbox o ON o.id=d.outbox
                WHERE d.destination=? AND a.collected>?"""
                + only,
                (destination, time.time() - 7 * 86400),
            ):
                article = json.loads(data)
                if repost_hours > 0:
                    article["_repost_after"] = delivered + repost_hours * 3600
                recent.append(article)
        return ids, recent

    def urgent_count(self, destination: str, since: float) -> int:
        """Stories the global urgent route queued for *destination* since *since*."""
        with self.connect() as db:
            row = db.execute(
                """SELECT COUNT(*) FROM deliveries d JOIN outbox o ON o.id=d.outbox
                WHERE d.destination=? AND o.created>=?
                AND json_extract(o.body, '$.meta.urgent_route')=1""",
                (destination, since),
            ).fetchone()
        return int(row[0])

    @staticmethod
    def reserved(
        reservations: tuple[set[str], list[dict]],
        item: dict,
        item_vec: list[float] | None = None,
        recent_vecs: dict[str, list[float]] | None = None,
    ) -> bool:
        ids, recent = reservations
        if item["id"] in ids or item.get("identity") in ids:
            return True
        identity, collected = item.get("identity"), item.get("collected")
        if identity and collected is not None:
            for other in recent:
                after = other.get("_repost_after")
                if after is not None and other.get("identity") == identity and collected < after:
                    return True  # a revision from the same news cycle as that post
        vecs = recent_vecs or {}
        return any(
            similar_story(item, other, item_vec, vecs.get(other.get("id", ""))) for other in recent
        )

    def is_reserved(self, destination: str, item: dict, repost_hours: float = 24.0) -> bool:
        return self.reserved(self.reservations(destination, repost_hours), item)

    def enqueue(
        self,
        destination: str,
        topic: str,
        body: dict,
        articles: list[dict],
        headlines: list[dict] | None = None,
    ) -> str:
        """Persist one outgoing message: its summarized *articles* and its
        headline-only links. A headline link doesn't use the story up: a later
        run may still summarize it, and that delivery replaces the headline one."""
        outbox_id = str(uuid.uuid4())
        with self.connect() as db:
            db.execute(
                "INSERT INTO outbox(id,destination,topic,body,created) VALUES(?,?,?,?,?)",
                (outbox_id, destination, topic, json.dumps(body), time.time()),
            )
            for item in articles:
                # A headline link gives way; a second full delivery still fails
                # (and rolls the whole message back).
                db.execute(
                    "DELETE FROM deliveries WHERE destination=? AND article=? AND headline=1",
                    (destination, item["id"]),
                )
                db.execute(
                    "INSERT INTO deliveries(destination,article,outbox,headline) VALUES(?,?,?,0)",
                    (destination, item["id"], outbox_id),
                )
                db.execute(
                    "UPDATE topic_articles SET state='pending' WHERE topic=? AND article=?",
                    (topic, item["id"]),
                )
            for item in headlines or []:
                db.execute(
                    """INSERT OR IGNORE INTO deliveries(destination,article,outbox,headline)
                    VALUES(?,?,?,1)""",
                    (destination, item["id"], outbox_id),
                )
                db.execute(
                    "UPDATE topic_articles SET state='pending' WHERE topic=? AND article=?",
                    (topic, item["id"]),
                )
        return outbox_id

    def pending(self, force: bool = False) -> list[dict]:
        with self.connect() as db:
            return [
                dict(row)
                for row in db.execute(
                    """SELECT * FROM outbox o WHERE state='pending' AND next_attempt<=?
                    AND NOT EXISTS (SELECT 1 FROM outbox blocked WHERE blocked.destination=o.destination
                        AND blocked.state='pending' AND blocked.next_attempt>?) ORDER BY created""",
                    (
                        float("inf") if force else time.time(),
                        float("inf") if force else time.time(),
                    ),
                )
            ]

    def acknowledge(self, outbox_id: str, offset: int):
        with self.connect() as db:
            db.execute("UPDATE outbox SET offset=MAX(offset,?) WHERE id=?", (offset, outbox_id))

    def delivered(self, outbox_id: str):
        with self.connect() as db:
            db.execute("UPDATE outbox SET state='delivered',error=NULL WHERE id=?", (outbox_id,))
            db.execute(
                """UPDATE topic_articles SET state='delivered' WHERE article IN
                (SELECT article FROM deliveries WHERE outbox=?) AND NOT EXISTS
                (SELECT 1 FROM deliveries d JOIN outbox o ON o.id=d.outbox
                 WHERE d.article=topic_articles.article AND o.state='pending')""",
                (outbox_id,),
            )

    def failed(self, outbox_id: str, error: Exception):
        with self.connect() as db:
            attempts = (
                db.execute("SELECT attempts FROM outbox WHERE id=?", (outbox_id,)).fetchone()[0] + 1
            )
            retry_after = 0.0
            response = getattr(error, "response", None)
            if response is not None:
                try:
                    retry_after = float(response.headers.get("Retry-After", 0))
                except (TypeError, ValueError, AttributeError):
                    pass
            delay = max(retry_after, min(3600, 30 * 2 ** min(attempts, 7)))
            db.execute(
                "UPDATE outbox SET attempts=?,next_attempt=?,error=? WHERE id=?",
                (
                    attempts,
                    time.time() + delay,
                    f"{type(error).__name__}: {error}"[:500],
                    outbox_id,
                ),
            )

    def record_feedback(self, article_prefix: str, actor: str, useful: bool) -> bool:
        with self.connect() as db:
            rows = db.execute(
                "SELECT id FROM articles WHERE id LIKE ?", (article_prefix + "%",)
            ).fetchall()
            if len(rows) != 1:
                return False
            db.execute(
                "INSERT OR REPLACE INTO feedback(article,actor,useful) VALUES(?,?,?)",
                (rows[0][0], actor, int(useful)),
            )
        return True

    def record_message(self, platform: str, message: str, article: str) -> None:
        """Remember which article a posted story message carries, for reaction feedback."""
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO message_articles(platform,message,article) VALUES(?,?,?)",
                (platform, message, article),
            )

    def record_story(self, platform: str, message: str, position: int, article: str) -> None:
        """Remember that story number *position* of a combined digest post is *article*."""
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO message_stories(platform,message,position,article) VALUES(?,?,?,?)",
                (platform, message, position, article),
            )

    def record_stories(self, platform: str, message: str, articles: list[str]) -> None:
        """Persist all numbered story mappings for a combined digest post in one transaction."""
        with self.connect() as db:
            db.executemany(
                "INSERT OR REPLACE INTO message_stories(platform,message,position,article) VALUES(?,?,?,?)",
                [
                    (platform, message, position, article)
                    for position, article in enumerate(articles, 1)
                ],
            )

    def react_feedback(
        self,
        platform: str,
        message: str,
        actor: str,
        useful: bool,
        removed: bool = False,
        position: int | None = None,
    ) -> bool:
        """Apply a reaction on a story message as feedback.

        With *position*, the reaction is a number on a combined digest post and
        rates that numbered story. Adding a reaction sets the actor's vote (last
        one wins); removing it clears the vote only if it is still the one that
        reaction set.
        """
        with self.connect() as db:
            if position is None:
                row = db.execute(
                    "SELECT article FROM message_articles WHERE platform=? AND message=?",
                    (platform, message),
                ).fetchone()
                if row is None:
                    # Fallback for single-story posts recorded in message_stories.
                    rows = db.execute(
                        "SELECT article FROM message_stories WHERE platform=? AND message=?",
                        (platform, message),
                    ).fetchall()
                    if len(rows) == 1:
                        row = rows[0]
            else:
                row = db.execute(
                    "SELECT article FROM message_stories WHERE platform=? AND message=? AND position=?",
                    (platform, message, position),
                ).fetchone()
            if (
                row is None
                or not db.execute("SELECT 1 FROM articles WHERE id=?", (row[0],)).fetchone()
            ):
                return False
            if removed:
                db.execute(
                    "DELETE FROM feedback WHERE article=? AND actor=? AND useful=?",
                    (row[0], actor, int(useful)),
                )
            else:
                db.execute(
                    "INSERT OR REPLACE INTO feedback(article,actor,useful) VALUES(?,?,?)",
                    (row[0], actor, int(useful)),
                )
        return True

    def feedback_weights(self) -> dict[str, float]:
        weights: dict[str, float] = {}
        with self.connect() as db:
            rows = db.execute(
                "SELECT a.data,f.useful FROM feedback f JOIN articles a ON a.id=f.article"
            ).fetchall()
        for row in rows:
            data = json.loads(row[0])
            key = source_feedback_key(data.get("link") or data.get("source_url", ""))
            weights[key] = weights.get(key, 0) + (0.25 if row[1] else -0.25)
        return weights

    def feedback_embeddings(self, model: str) -> tuple[list[list[float]], list[list[float]]]:
        """Return (liked_vectors, disliked_vectors) for voted stories."""
        liked: list[list[float]] = []
        disliked: list[list[float]] = []
        with self.connect() as db:
            rows = db.execute(
                """SELECT f.useful, e.vector FROM feedback f
                JOIN embeddings e ON e.article=f.article AND e.model=?""",
                (model,),
            ).fetchall()
        for useful, blob in rows:
            vec = array("f", blob).tolist()
            (liked if useful else disliked).append(vec)
        return liked, disliked

    def feedback_missing_embeddings(self, model: str, limit: int = 50) -> list[dict]:
        """Return voted articles that don't yet have an embedding for *model*."""
        with self.connect() as db:
            rows = db.execute(
                """SELECT DISTINCT a.* FROM feedback f
                JOIN articles a ON a.id=f.article
                WHERE NOT EXISTS (SELECT 1 FROM embeddings e WHERE e.article=f.article AND e.model=?)
                LIMIT ?""",
                (model, limit),
            ).fetchall()
        return [self._article(row) for row in rows]

    def recent_feedback_headlines(self, limit: int = 10) -> tuple[list[str], list[str]]:
        """Return up to *limit* most recently voted (liked_titles, disliked_titles)."""
        liked: list[str] = []
        disliked: list[str] = []
        with self.connect() as db:
            rows = db.execute(
                """SELECT a.data, f.useful FROM feedback f
                JOIN articles a ON a.id=f.article
                ORDER BY f.rowid DESC LIMIT ?""",
                (limit * 2,),
            ).fetchall()
        for data_raw, useful in rows:
            title = str(json.loads(data_raw).get("title") or "").strip()
            if not title:
                continue
            target = liked if useful else disliked
            if len(target) < limit and title not in target:
                target.append(title[:160])
        return liked, disliked

    def latest_topic_story(self, topic: str, position: int) -> str | None:
        """Return the 1-indexed *position*-th article ID from the most recent post for *topic*."""
        if position < 1:
            return None
        with self.connect() as db:
            rows = db.execute(
                "SELECT body FROM outbox WHERE LOWER(topic)=LOWER(?) ORDER BY created DESC LIMIT 10",
                (topic,),
            ).fetchall()
        for (body_raw,) in rows:
            try:
                body = json.loads(body_raw)
                articles = (body.get("meta") or {}).get("articles") or []
            except (ValueError, TypeError):
                continue
            if position <= len(articles):
                return str(articles[position - 1])
        return None

    def message_articles_for_post(self, platform: str, message: str) -> list[dict]:
        """Return the ordered article records linked to a posted Slack/Discord message."""
        with self.connect() as db:
            rows = db.execute(
                """SELECT a.* FROM message_stories m
                JOIN articles a ON a.id=m.article
                WHERE m.platform=? AND m.message=?
                ORDER BY m.position ASC""",
                (platform, message),
            ).fetchall()
            if not rows:
                rows = db.execute(
                    """SELECT a.* FROM message_articles m
                    JOIN articles a ON a.id=m.article
                    WHERE m.platform=? AND m.message=?""",
                    (platform, message),
                ).fetchall()
        return [self._article(row) for row in rows]

    def get_kv(self, key: str) -> str | None:
        with self.connect() as db:
            row = db.execute("SELECT value FROM kv_state WHERE key=?", (key,)).fetchone()
            return str(row[0]) if row else None

    def set_kv(self, key: str, value: str) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO kv_state(key,value,updated) VALUES(?,?,?)",
                (key, value, time.time()),
            )

    def record_run(self, topic: str, started: float, metrics: dict):
        with self.connect() as db:
            db.execute(
                "INSERT INTO runs(topic,started,metrics) VALUES(?,?,?)",
                (topic, started, json.dumps(metrics)),
            )

    def prune(self, retention_days: int = 90):
        """Bound completed history; never discard undelivered work or feedback."""
        cutoff = time.time() - max(7, retention_days) * 86400
        # Superseded versions (a newer version of the same URL exists) are never
        # candidates again, and whole-page sources that change on every fetch
        # (e.g. live solar/propagation pages) create one every collection — so
        # they get a short retention instead of waiting out the full window.
        superseded_cutoff = time.time() - 2 * 86400
        with self.connect() as db:
            removable = [
                r[0]
                for r in db.execute(
                    """SELECT a.id FROM articles a WHERE
                (
                    (a.collected<? AND NOT EXISTS (SELECT 1 FROM topic_articles t
                        WHERE t.article=a.id AND t.state='pending'))
                    OR (a.collected<? AND EXISTS (SELECT 1 FROM articles newer
                        WHERE newer.identity=a.identity AND newer.collected>a.collected))
                )
                AND NOT EXISTS (SELECT 1 FROM feedback f WHERE f.article=a.id)
                AND NOT EXISTS (SELECT 1 FROM deliveries d JOIN outbox o ON o.id=d.outbox WHERE d.article=a.id AND o.state='pending')""",
                    (cutoff, superseded_cutoff),
                )
            ]
            for article in removable:
                db.execute(
                    "INSERT OR IGNORE INTO ignored_versions SELECT topic,article FROM topic_articles WHERE article=?",
                    (article,),
                )
                db.execute("DELETE FROM deliveries WHERE article=?", (article,))
                db.execute("DELETE FROM message_articles WHERE article=?", (article,))
                db.execute("DELETE FROM message_stories WHERE article=?", (article,))
                db.execute("DELETE FROM topic_articles WHERE article=?", (article,))
                db.execute("DELETE FROM routes WHERE article=?", (article,))
                db.execute("DELETE FROM embeddings WHERE article=?", (article,))
                db.execute("DELETE FROM articles WHERE id=?", (article,))
            db.execute(
                "DELETE FROM outbox WHERE state='delivered' AND created<? AND NOT EXISTS (SELECT 1 FROM deliveries WHERE outbox=outbox.id)",
                (cutoff,),
            )
            db.execute("DELETE FROM runs WHERE started<?", (cutoff,))
            # Embeddings are only needed while a story is fresh, except for
            # stories with feedback (they describe what readers like).
            db.execute(
                """DELETE FROM embeddings WHERE created<?
                AND NOT EXISTS (SELECT 1 FROM feedback f WHERE f.article=embeddings.article)""",
                (time.time() - 14 * 86400,),
            )
            # Themes quiet for two weeks are history; their stories are free again.
            old = [
                r[0]
                for r in db.execute(
                    "SELECT id FROM themes WHERE updated<?", (time.time() - 14 * 86400,)
                )
            ]
            for theme in old:
                db.execute("DELETE FROM theme_stories WHERE theme=?", (theme,))
                db.execute("DELETE FROM theme_messages WHERE theme=?", (theme,))
                db.execute("DELETE FROM themes WHERE id=?", (theme,))
            # A pruned superseded version hands its theme place to the newest one.
            db.execute(
                """UPDATE theme_stories SET article=(SELECT a.id FROM articles a
                    WHERE a.identity=theme_stories.identity ORDER BY a.collected DESC LIMIT 1)
                WHERE NOT EXISTS (SELECT 1 FROM articles a WHERE a.id=theme_stories.article)
                AND EXISTS (SELECT 1 FROM articles a WHERE a.identity=theme_stories.identity)"""
            )
            db.execute(
                """DELETE FROM theme_stories WHERE NOT EXISTS
                (SELECT 1 FROM articles a WHERE a.id=theme_stories.article)"""
            )

    # ------------------------------------------------------------------ #
    # Themes (see signalsage.digest.themes)                                #
    # ------------------------------------------------------------------ #

    def theme_pool(self, topics: list[str], since: float) -> list[dict]:
        """Latest versions collected since *since*, linked to any of *topics*
        and not rejected by all of them. Listings with ``facts`` aren't news
        coverage, so they're left out."""
        if not topics:
            return []
        marks = ",".join("?" * len(topics))
        with self.connect() as db:
            rows = db.execute(
                f"""SELECT {_SCAN_COLUMNS} FROM articles a WHERE a.collected>=?
                AND EXISTS (SELECT 1 FROM topic_articles t WHERE t.article=a.id
                    AND t.topic IN ({marks}) AND t.state!='rejected')
                AND NOT EXISTS (SELECT 1 FROM articles newer
                    WHERE newer.identity=a.identity AND newer.collected>a.collected)
                ORDER BY a.collected DESC""",
                (since, *topics),
            ).fetchall()
        return [a for a in (self._article(row) for row in rows) if not a.get("facts")]

    def theme_baseline(self, topics: list[str], since: float, until: float) -> list[dict]:
        """Headline and link of each story collected between *since* and *until*."""
        if not topics:
            return []
        marks = ",".join("?" * len(topics))
        with self.connect() as db:
            rows = db.execute(
                f"""SELECT json_extract(a.data,'$.title'), json_extract(a.data,'$.link')
                FROM articles a WHERE a.collected>=? AND a.collected<?
                AND EXISTS (SELECT 1 FROM topic_articles t WHERE t.article=a.id
                    AND t.topic IN ({marks}))
                AND NOT EXISTS (SELECT 1 FROM articles newer WHERE newer.identity=a.identity
                    AND newer.collected>a.collected AND newer.collected<?)""",
                (since, until, *topics, until),
            ).fetchall()
        return [{"title": title or "", "link": link or ""} for title, link in rows]

    def theme_assigned(self, destination: str) -> set[str]:
        """Identities already in one of *destination*'s themes."""
        with self.connect() as db:
            return {
                row[0]
                for row in db.execute(
                    "SELECT identity FROM theme_stories WHERE destination=?", (destination,)
                )
            }

    def active_themes(self, destination: str, since: float) -> list[dict]:
        """*destination*'s themes with coverage added since *since*, each with its
        stories (article dicts, newest first; ``_posted`` marks those shown)."""
        with self.connect() as db:
            themes = [
                dict(row)
                for row in db.execute(
                    "SELECT * FROM themes WHERE destination=? AND updated>=? ORDER BY created",
                    (destination, since),
                )
            ]
            for theme in themes:
                rows = db.execute(
                    """SELECT a.*, s.posted AS theme_posted FROM theme_stories s
                    JOIN articles a ON a.id=s.article WHERE s.theme=?
                    ORDER BY a.collected DESC""",
                    (theme["id"],),
                ).fetchall()
                stories = []
                for row in rows:
                    article = self._article(row)
                    article["_posted"] = row["theme_posted"]
                    stories.append(article)
                theme["stories"] = stories
                theme["card"] = json.loads(theme["card"]) if theme.get("card") else None
        return themes

    def themes_created_since(self, destination: str, since: float) -> int:
        with self.connect() as db:
            return int(
                db.execute(
                    "SELECT COUNT(*) FROM themes WHERE destination=? AND created>=?",
                    (destination, since),
                ).fetchone()[0]
            )

    def create_theme(self, destination: str, name: str, articles: list[dict]) -> str:
        """A new theme for *destination* holding *articles*; returns its id."""
        theme = str(uuid.uuid4())
        now = time.time()
        with self.connect() as db:
            db.execute(
                "INSERT INTO themes(id,destination,name,created,updated) VALUES(?,?,?,?,?)",
                (theme, destination, name, now, now),
            )
            self._add_theme_stories(db, destination, theme, articles, now)
        return theme

    def add_theme_stories(self, destination: str, theme: str, articles: list[dict]) -> int:
        """Reserve *articles* for *theme*; returns how many were new to it."""
        now = time.time()
        with self.connect() as db:
            added = self._add_theme_stories(db, destination, theme, articles, now)
            if added:
                db.execute("UPDATE themes SET updated=? WHERE id=?", (now, theme))
        return added

    @staticmethod
    def _add_theme_stories(db, destination, theme, articles, now) -> int:
        added = 0
        for article in articles:
            cursor = db.execute(
                """INSERT OR IGNORE INTO theme_stories(destination,identity,article,theme,added)
                VALUES(?,?,?,?,?)""",
                (destination, article["identity"], article["id"], theme, now),
            )
            added += cursor.rowcount
        return added

    def enqueue_theme(
        self,
        destination: str,
        topic: str,
        body: dict,
        theme: str,
        articles: list[dict],
        card: dict | None = None,
        overview: str | None = None,
    ) -> str:
        """Persist a theme post (or thread reply) covering *articles*.

        Each story counts as delivered to *destination*: a headline-only
        delivery gives way, an earlier full delivery stays. *card* (the
        parent post's content) and *overview* are kept for later updates.
        """
        outbox_id = str(uuid.uuid4())
        now = time.time()
        with self.connect() as db:
            db.execute(
                "INSERT INTO outbox(id,destination,topic,body,created) VALUES(?,?,?,?,?)",
                (outbox_id, destination, topic, json.dumps(body), now),
            )
            for item in articles:
                db.execute(
                    "DELETE FROM deliveries WHERE destination=? AND article=? AND headline=1",
                    (destination, item["id"]),
                )
                db.execute(
                    """INSERT OR IGNORE INTO deliveries(destination,article,outbox,headline)
                    VALUES(?,?,?,0)""",
                    (destination, item["id"], outbox_id),
                )
                db.execute(
                    """UPDATE theme_stories SET posted=? WHERE destination=? AND identity=?
                    AND theme=?""",
                    (now, destination, item["identity"], theme),
                )
            db.execute("UPDATE themes SET posted=? WHERE id=?", (now, theme))
            if card is not None:
                db.execute("UPDATE themes SET card=? WHERE id=?", (json.dumps(card), theme))
            if overview is not None:
                db.execute("UPDATE themes SET overview=? WHERE id=?", (overview, theme))
        return outbox_id

    def set_theme_message(self, theme: str, platform: str, message: str) -> None:
        """Remember the posted theme message (``channel:ts``) its replies thread under."""
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO theme_messages(theme,platform,message) VALUES(?,?,?)",
                (theme, platform, message),
            )

    def theme_message(self, theme: str, platform: str) -> str | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT message FROM theme_messages WHERE theme=? AND platform=?",
                (theme, platform),
            ).fetchone()
        return row[0] if row else None

    def extend_message_stories(self, platform: str, message: str, articles: list[str]) -> None:
        """Append *articles* to a post's story list, so follow-up questions in its
        thread can draw on coverage added later."""
        with self.connect() as db:
            last = db.execute(
                "SELECT COALESCE(MAX(position),0) FROM message_stories WHERE platform=? AND message=?",
                (platform, message),
            ).fetchone()[0]
            known = {
                row[0]
                for row in db.execute(
                    "SELECT article FROM message_stories WHERE platform=? AND message=?",
                    (platform, message),
                )
            }
            fresh = [a for a in dict.fromkeys(articles) if a not in known]
            db.executemany(
                "INSERT OR REPLACE INTO message_stories(platform,message,position,article) VALUES(?,?,?,?)",
                [(platform, message, last + i, a) for i, a in enumerate(fresh, 1)],
            )

    def leak_listings(
        self, query: str | None = None, delivered_only: bool = False, limit: int = 10
    ) -> list[dict]:
        """Leak-site listings (stories with ``facts.kind == leak_listing``), one row per victim.

        *query* matches the victim name or its loose key; *delivered_only* keeps
        victims that were posted somewhere (the watched-country alerts).
        """
        where = ["json_extract(a.data, '$.facts.kind')='leak_listing'"]
        params: list = []
        if query:
            from .adapters import victim_key

            where.append(
                "(lower(json_extract(a.data, '$.facts.victim')) LIKE ? "
                "OR json_extract(a.data, '$.identity_key') LIKE ?)"
            )
            params += [f"%{query.lower()}%", f"leak:%{victim_key(query)}%"]
        if delivered_only:
            where.append(
                "EXISTS (SELECT 1 FROM deliveries d JOIN articles b ON b.id=d.article "
                "WHERE b.identity=a.identity)"
            )
        with self.connect() as db:
            rows = db.execute(
                f"""SELECT a.identity,
                    MIN(COALESCE(json_extract(a.data, '$.published_ts'), a.collected)) AS first,
                    MAX(a.collected) AS last,
                    MAX(json_extract(a.data, '$.facts.victim')) AS victim,
                    group_concat(DISTINCT json_extract(a.data, '$.facts.group')) AS groups,
                    group_concat(DISTINCT json_extract(a.data, '$.facts.country')) AS countries,
                    group_concat(DISTINCT json_extract(a.data, '$.facts.tracker')) AS trackers,
                    MAX(json_extract(a.data, '$.facts.domain')) AS domain,
                    MIN(json_extract(a.data, '$.link')) AS link
                FROM articles a WHERE {" AND ".join(where)}
                GROUP BY a.identity ORDER BY last DESC LIMIT ?""",
                (*params, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def leak_status(self) -> dict:
        """Listings stored, the oldest one, and each tracker's latest collection."""
        with self.connect() as db:
            total, oldest = db.execute(
                """SELECT COUNT(*), MIN(collected) FROM articles
                WHERE json_extract(data, '$.facts.kind')='leak_listing'"""
            ).fetchone()
            trackers = db.execute(
                """SELECT json_extract(data, '$.facts.tracker'), MAX(collected) FROM articles
                WHERE json_extract(data, '$.facts.kind')='leak_listing' GROUP BY 1 ORDER BY 1"""
            ).fetchall()
        return {"listings": int(total), "oldest": oldest, "trackers": [tuple(t) for t in trackers]}

    def source_health(self, stale_days: int = 14, retired_days: int = 2) -> dict:
        """Return failing and stale sources across topics.

        Sources not attempted for ``retired_days`` have been removed from the
        config (collection tries every source at least hourly), so they are left out.
        """
        stale_cutoff = time.time() - stale_days * 86400
        retired_cutoff = time.time() - retired_days * 86400
        with self.connect() as db:
            rows = db.execute(
                "SELECT topic, url, last_success, last_attempt, status, error, last_new_item FROM sources "
                "WHERE last_attempt IS NULL OR last_attempt>=? ORDER BY topic, url",
                (retired_cutoff,),
            ).fetchall()
        failing: list[dict] = []
        stale: list[dict] = []
        ok_count = 0
        for row in rows:
            if row["status"] == "error":
                failing.append(
                    {
                        "topic": row["topic"],
                        "url": row["url"],
                        "error": row["error"] or "unknown error",
                        "last_success": row["last_success"],
                    }
                )
            else:
                ok_count += 1
                newest = row["last_new_item"]
                last_ok = row["last_success"]
                if newest is not None and newest < stale_cutoff:
                    stale.append(
                        {
                            "topic": row["topic"],
                            "url": row["url"],
                            "last_new_item": newest,
                            "last_success": last_ok,
                        }
                    )
        return {"total": len(rows), "ok": ok_count, "failing": failing, "stale": stale}

    def routing_summary(self, days: int = 7) -> dict:
        """Aggregate recent routing decisions (including shadow comparisons) for tuning."""
        since = time.time() - max(1, days) * 86400
        with self.connect() as db:
            rows = db.execute(
                """SELECT r.article, r.state, r.topics, r.decided, a.data
                FROM routes r LEFT JOIN articles a ON a.id=r.article
                WHERE r.decided>=? ORDER BY r.decided DESC""",
                (since,),
            ).fetchall()
        by_state: dict[str, int] = {}
        topic_counts: dict[str, int] = {}
        shadow_topic_counts: dict[str, int] = {}
        both_evaluated = 0
        both_same = 0
        both_none = 0
        samples: list[dict] = []
        for row in rows:
            state = str(row["state"] or "")
            by_state[state] = by_state.get(state, 0) + 1
            try:
                info = json.loads(row["topics"] or "{}")
            except ValueError:
                info = {}
            routed = info.get("routed") or []
            for entry in routed:
                if isinstance(entry, (list, tuple)) and entry:
                    t = str(entry[0])
                    topic_counts[t] = topic_counts.get(t, 0) + 1
            shadow_ai = [
                str(e[0]) for e in (info.get("shadow") or []) if isinstance(e, (list, tuple)) and e
            ]
            emb_info = info.get("embedding") or {}
            emb_routed = [
                str(e[0])
                for e in (emb_info.get("routed") or [])
                if isinstance(e, (list, tuple)) and e
            ]
            for t in shadow_ai or emb_routed:
                shadow_topic_counts[t] = shadow_topic_counts.get(t, 0) + 1
            if "shadow" in info and "embedding" in info:
                both_evaluated += 1
                ai_set = set(shadow_ai)
                emb_set = set(emb_routed)
                if ai_set == emb_set:
                    if not ai_set:
                        both_none += 1
                    else:
                        both_same += 1
            if len(samples) < 5 and (routed or shadow_ai or emb_routed):
                title = ""
                if row["data"]:
                    try:
                        title = str(json.loads(row["data"]).get("title") or "")[:90]
                    except ValueError:
                        pass
                samples.append(
                    {
                        "title": title or row["article"][:12],
                        "routed": [e[0] for e in routed if isinstance(e, (list, tuple)) and e],
                        "ai": shadow_ai,
                        "embedding": emb_routed,
                    }
                )
        return {
            "days": days,
            "total": len(rows),
            "by_state": by_state,
            "topic_counts": dict(sorted(topic_counts.items(), key=lambda kv: -kv[1])),
            "shadow_topic_counts": dict(sorted(shadow_topic_counts.items(), key=lambda kv: -kv[1])),
            "compared": both_evaluated,
            "agreed_match": both_same,
            "agreed_none": both_none,
            "samples": samples,
        }

    def status(self) -> dict:
        stale_cutoff = time.time() - 14 * 86400
        with self.connect() as db:
            return {
                "articles": db.execute("SELECT COUNT(*) FROM articles").fetchone()[0],
                "pending_deliveries": db.execute(
                    "SELECT COUNT(*) FROM outbox WHERE state='pending'"
                ).fetchone()[0],
                "source_errors": db.execute(
                    "SELECT COUNT(*) FROM sources WHERE status='error'"
                ).fetchone()[0],
                "stale_sources": db.execute(
                    "SELECT COUNT(*) FROM sources WHERE status!='error' AND last_new_item IS NOT NULL AND last_new_item<?",
                    (stale_cutoff,),
                ).fetchone()[0],
                "feedback_count": db.execute("SELECT COUNT(*) FROM feedback").fetchone()[0],
                "last_run": dict(row)
                if (
                    row := db.execute(
                        "SELECT topic,started,metrics FROM runs ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                )
                else None,
            }
