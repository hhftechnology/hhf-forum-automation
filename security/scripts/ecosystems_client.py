"""Bounded, anonymous/polite reads and durable state for single-host shadow runs."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import re
import sqlite3
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

ORIGIN = "https://advisories.ecosyste.ms/api/v1/advisories"
MAX_BYTES = 2_000_000
MAX_PAGES = 30
PER_PAGE = 100
SECURITY_BUDGET = 60
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,20}")


class Unavailable(RuntimeError):
    """Safe reason code; never embeds headers, bodies, paths or credentials."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def utc(value):
    if not isinstance(value, str) or len(value) > 40:
        raise Unavailable("invalid_timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is not None:
            return result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        pass
    raise Unavailable("invalid_timestamp")


def decode(payload):
    if len(payload) > MAX_BYTES:
        raise Unavailable("response_too_large")
    try:
        data = json.loads(payload)
    except (ValueError, RecursionError) as exc:
        raise Unavailable("invalid_json") from exc
    if not isinstance(data, list) or len(data) > PER_PAGE or any(not isinstance(x, dict) for x in data):
        raise Unavailable("invalid_page")
    return data


def retry_deadline(headers, now):
    wait = [now + 60]
    for header, absolute in (("Retry-After", False), ("x-ratelimit-reset", True)):
        value = headers.get(header, "")
        if value.isascii() and value.isdecimal() and len(value) <= 12:
            wait.append(int(value) if absolute else now + int(value))
        elif not absolute and value:
            try:
                stamp = parsedate_to_datetime(value)
                if stamp.tzinfo is not None:
                    wait.append(stamp.timestamp())
            except (ValueError, TypeError, OverflowError):
                pass
    return max(wait)


class Client:
    """One state file on one host, shared across local processes. Not for CI runners."""

    def __init__(self, path, *, contact=None, clock=time.time, opener=None):
        if contact is not None and not EMAIL.fullmatch(contact):
            raise ValueError("invalid operational contact")
        self.path, self.contact, self.clock = path, contact, clock
        self.profile = "polite" if contact else "common"
        self.opener = opener or build_opener(NoRedirect())
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS attempts (at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS cooldown (profile TEXT PRIMARY KEY, until REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS completed (window TEXT PRIMARY KEY, at REAL NOT NULL);
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=3)

    def reserve(self):
        now = self.clock()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            # A throttle in either public profile pauses both; choosing another identity
            # must not circumvent the provider's cooldown.
            if db.execute("SELECT 1 FROM cooldown WHERE until > ?", (now,)).fetchone():
                raise Unavailable("cooldown")
            db.execute("DELETE FROM attempts WHERE at <= ?", (now - 3600,))
            if db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] >= SECURITY_BUDGET:
                raise Unavailable("security_hourly_budget")
            db.execute("INSERT INTO attempts VALUES (?)", (now,))

    def pause(self, headers):
        until = retry_deadline(headers, self.clock())
        with closing(self.connect()) as db, db:
            db.execute("""INSERT INTO cooldown VALUES (?, ?)
                          ON CONFLICT(profile) DO UPDATE SET until = MAX(until, excluded.until)""",
                       (self.profile, until))

    def page(self, start, page):
        if not 1 <= page <= MAX_PAGES:
            raise Unavailable("page_budget")
        self.reserve()  # includes transport errors and responses that fail validation
        url = ORIGIN + "?" + urlencode({
            "updated_after": start.isoformat(),
            "sort": "updated_at,uuid",
            "order": "asc,asc",
            "per_page": PER_PAGE,
            "page": page,
        })
        agent = "HHF-catalogue-shadow/1" + (f" (mailto:{self.contact})" if self.contact else "")
        request = Request(url, headers={"User-Agent": agent, "Accept": "application/json"})
        try:
            with self.opener.open(request, timeout=12) as response:
                if response.headers.get("x-ratelimit-remaining") == "0":
                    self.pause(response.headers)
                return decode(response.read(MAX_BYTES + 1))
        except HTTPError as exc:
            with exc:
                if exc.code == 429 or (exc.code == 403 and
                        (exc.headers.get("Retry-After") or exc.headers.get("x-ratelimit-remaining") == "0")):
                    self.pause(exc.headers)
                    raise Unavailable("rate_limited") from None
                raise Unavailable(f"http_{exc.code}") from None
        except (URLError, OSError) as exc:
            raise Unavailable("network_unavailable") from exc

    def remember_completion(self, window):
        """An audit receipt only; never a publisher cursor or evidence of fresh indexing."""
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM completed WHERE at < ?", (self.clock() - 30 * 86400,))
            db.execute("INSERT OR REPLACE INTO completed VALUES (?, ?)", (window, self.clock()))
