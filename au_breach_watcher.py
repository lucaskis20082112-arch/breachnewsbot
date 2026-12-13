#!/usr/bin/env python3
"""
Australian Cyber Breach Watcher
-------------------------------
Checks news/advisory feeds for Australian data breaches, cyber attacks and
ransomware incidents published within the last 35 minutes (tuned for a
30-minute scheduler interval), remembers what it has already seen and
reported, and notifies you on Discord (and/or Slack / ntfy) ONLY when a
genuinely new incident or material update occurs.

AI review (optional, automatic):
1. Claude          if ANTHROPIC_API_KEY is set (claude-haiku-5-5)
2. Gemini          if GEMINI_API_KEY is set (free tier available, gemini-2.5-flash)
3. Keyword rules   otherwise, or if the AI calls fail

Big incidents (health / financial / government / identity data, or very large
numbers of people) get a red dot. All posts go out quietly without pinging.

Usage
  python au_breach_watcher.py --test          # send a test message
  python au_breach_watcher.py --baseline      # mark everything now in feeds as seen
  python au_breach_watcher.py                 # normal run (<= 35 min old only)
  python au_breach_watcher.py --max-age 60    # override age limit in minutes
  python au_breach_watcher.py --dry-run       # show what would be sent, change nothing
  python au_breach_watcher.py --digest        # post the weekly digest (silent if empty)
"""

import argparse
import calendar
import html
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse
from zoneinfo import ZoneInfo

import feedparser
import requests

# --------------------------------------------------------------------------
# CONFIG  (set secrets as environment variables; never hardcode them in a repo)
# --------------------------------------------------------------------------
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
NTFY_TOPIC_URL = os.environ.get("NTFY_TOPIC_URL", "")

CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-haiku-5-5")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

LOCAL_TZ = ZoneInfo(os.environ.get("WATCHER_TZ", "Australia/Melbourne"))

BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = BASE_DIR / "seen_breaches.json"
INCIDENTS_FILE = BASE_DIR / "incidents.json"   # history for dedup & weekly digest
LOG_FILE = BASE_DIR / "au_breach_watcher.log"

DEFAULT_MAX_AGE_MINUTES = 35
MAX_CANDIDATES_PER_RUN = 25
MAX_SEEN_KEPT = 6000
MAX_INCIDENTS_KEPT = 300
INCIDENT_KEEP_DAYS = 60
RECENT_CONTEXT_DAYS = 14
MAX_ENTRIES_PER_FEED = 40
HTTP_TIMEOUT = 20
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; AUBreachWatcher/1.3)"}


def now_local() -> datetime:
    return datetime.now(LOCAL_TZ)


def format_local_time(dt: datetime | None, fallback: str = "") -> str:
    """Format a datetime in Australian local time (AEST/AEDT) instead of GMT."""
    if dt is None:
        return fallback
    local_dt = dt.astimezone(LOCAL_TZ)
    hour = local_dt.strftime("%I").lstrip("0") or "12"
    return f"{local_dt.day} {local_dt:%b %Y}, {hour}:{local_dt:%M %p %Z}"


def gnews(query: str) -> str:
    """Google News RSS search, Australian edition."""
    return ("https://news.google.com/rss/search?q=" + quote(query)
            + "&hl=en-AU&gl=AU&ceid=AU:en")


# (name, url, assume_australian) — using when:1h for freshest Google News results
FEEDS = [
    ("Google News: AU breaches",
     gnews('("data breach" OR ransomware OR "cyber attack" OR hacked) Australia when:1h'), True),
    ("Google News: AU cyber incident",
     gnews('Australian company "cyber incident" OR "data breach" OR "ransomware" when:1h'), True),
    ("OAIC / notifiable breaches",
     gnews('OAIC ("data breach" OR "notifiable data breach") when:1h'), True),
    ("Cyber Daily",
     gnews('site:cyberdaily.au (breach OR ransomware OR "cyber attack") when:1h'), True),
    ("Cyber Security Connect",
     gnews('site:cybersecurityconnect.com.au (breach OR ransomware OR attack) when:1h'), True),
    ("cyber.gov.au",
     gnews('site:cyber.gov.au (alert OR advisory OR breach OR ransomware) when:1h'), True),
    ("Govt / councils / hospitals",
     gnews('(council OR "state government" OR department OR hospital OR university) '
           'Australia ("data breach" OR "cyber incident" OR ransomware) when:1h'), True),
    ("ITnews", "https://www.itnews.com.au/RSS/rss.ashx", True),
    ("ABC News (top)", "https://www.abc.net.au/news/feed/51120/rss.xml", False),
]

# --------------------------------------------------------------------------
# FILTERING & SIMILARITY
# --------------------------------------------------------------------------
BREACH_RE = re.compile(
    r"\b(data breach(?:es)?|breach(?:ed)?|cyber ?attacks?|cyber ?incidents?|ransomware|"
    r"hack(?:ed|ers?|ing)|data leak(?:ed|s)?|leak(?:ed)? data|stolen data|"
    r"compromised|extortion|malware|infostealer|exposed (?:data|records)|"
    r"unauthori[sz]ed access)\b", re.I)

AU_RE = re.compile(
    r"\b(australia|australian|aussie|nsw|new south wales|victoria|victorian|queensland|"
    r"western australia|south australia|tasmania|northern territory|"
    r"sydney|melbourne|brisbane|perth|adelaide|canberra|darwin|hobart|"
    r"oaic|acsc|asd|medicare|centrelink|mygov)\b", re.I)

NOISE_RE = re.compile(
    r"\b(how to|tips for|guide to|webinar|podcast|survey finds|report finds|"
    r"what is|explained|best practices?|opinion|sponsored|quarterly report|"
    r"threat landscape|predictions for)\b", re.I)

# Used for the red-dot fallback when no AI is available.
PRIORITY_RE = re.compile(
    r"\b(health|medical|hospital|patients?|medicare|ivf|clinic|bank|banking|financial|"
    r"superannuation|super fund|credit card|government|department|police|defence|"
    r"passport|driver'?s? licen[cs]e|identity|millions?|\d{2,3},\d{3}|hundreds of thousands)\b",
    re.I)

STOPWORDS = {
    "the", "and", "for", "that", "with", "from", "into", "over", "after",
    "amid", "says", "said", "new", "data", "breach", "cyber", "attack",
    "incident", "ransomware", "hack", "hacked", "australia", "australian",
    "company", "customers", "users", "records", "exposed", "leaked",
}


def clean(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def canonical_url(url: str) -> str:
    """Strip tracking parameters so identical articles don't look new."""
    try:
        p = urlparse(url.strip())
        kept_q = [
            (k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
            if not k.lower().startswith(("utm_", "fbclid", "gclid", "ocid", "ref"))
        ]
        return urlunparse((p.scheme, p.netloc.lower(), p.path, p.params, urlencode(kept_q), ""))
    except Exception:
        return url.strip()


def norm_title(title: str) -> str:
    title = re.sub(r"\s+[-|–—]\s+[^-|–—]{2,45}$", "", title)
    return re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()


def title_tokens(title: str) -> set:
    words = norm_title(title).split()
    return {w for w in words if len(w) > 2 and w not in STOPWORDS}


def is_similar_title(a_tokens: set, b_tokens: set, threshold: float = 0.65) -> bool:
    if not a_tokens or not b_tokens:
        return False
    inter = len(a_tokens & b_tokens)
    union = len(a_tokens | b_tokens)
    return (inter / union) >= threshold


def parse_entry_time(entry) -> datetime | None:
    """Extract UTC publication datetime from a feedparser entry."""
    for attr in ("published_parsed", "updated_parsed"):
        parsed = entry.get(attr)
        if parsed:
            try:
                ts = calendar.timegm(parsed)
                return datetime.fromtimestamp(ts, tz=timezone.utc)
            except (TypeError, ValueError, OverflowError):
                pass

    for attr in ("published", "updated"):
        raw = entry.get(attr, "")
        if raw:
            try:
                dt = parsedate_to_datetime(raw)
                return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                pass
    return None


def is_recent(published_dt: datetime | None, max_age_minutes: int, now_utc: datetime) -> bool:
    """Return True only if published_dt is valid and within max_age_minutes."""
    if published_dt is None:
        return False
    age = now_utc - published_dt
    return timedelta(minutes=-5) <= age <= timedelta(minutes=max_age_minutes)


def is_candidate(item: dict) -> bool:
    text = f"{item['title']} {item['summary']}"
    if not BREACH_RE.search(text) or NOISE_RE.search(item["title"]):
        return False
    if not item["assume_au"] and not AU_RE.search(text):
        return False
    return True


# --------------------------------------------------------------------------
# STATE
# --------------------------------------------------------------------------
def log(msg: str) -> None:
    line = f"{now_local():%Y-%m-%d %H:%M:%S %Z}  {msg}"
    print(line)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _load_json_list(path: Path) -> list:
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            log(f"WARNING: {path.name} unreadable, starting fresh.")
    return []


def _save_json_list(path: Path, data: list) -> None:
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    tmp.replace(path)


def load_seen() -> list:
    return _load_json_list(STATE_FILE)


def save_seen(seen_list: list) -> None:
    _save_json_list(STATE_FILE, seen_list[-MAX_SEEN_KEPT:])


def get_recent_incidents(days: int) -> list:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    recent = []
    for r in _load_json_list(INCIDENTS_FILE):
        try:
            dt = datetime.fromisoformat(r["date"])
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt >= cutoff:
                recent.append(r)
        except (KeyError, ValueError, TypeError):
            continue
    return recent


def record_incidents(message: str, structured_items: list | None = None) -> None:
    """Keep what we alerted on, for deduplication and the weekly digest."""
    now = now_local()
    kept = get_recent_incidents(INCIDENT_KEEP_DAYS)
    kept.append({
        "date": now.isoformat(timespec="seconds"),
        "text": message,
        "items": structured_items or [],
    })
    _save_json_list(INCIDENTS_FILE, kept[-MAX_INCIDENTS_KEPT:])


# --------------------------------------------------------------------------
# FETCH
# --------------------------------------------------------------------------
def fetch_items() -> list:
    items = []
    for name, url, assume_au in FEEDS:
        try:
            r = requests.get(url, headers=HEADERS, timeout=HTTP_TIMEOUT)
            r.raise_for_status()
            feed = feedparser.parse(r.content)
        except requests.RequestException as e:
            log(f"WARNING: feed '{name}' failed to download: {e}")
            continue
        if not feed.entries:
            log(f"WARNING: feed '{name}' returned 0 entries (URL changed or empty?)")
            continue
        for e in feed.entries[:MAX_ENTRIES_PER_FEED]:
            raw_link = e.get("link", "").strip()
            title = clean(e.get("title", ""))
            if not raw_link or not title:
                continue
            pub_dt = parse_entry_time(e)
            items.append({
                "source": name,
                "title": title,
                "summary": clean(e.get("summary", ""))[:600],
                "link": canonical_url(raw_link),
                "published": format_local_time(pub_dt, e.get("published", "")),
                "published_dt": pub_dt,
                "assume_au": assume_au,
            })
    return items


# --------------------------------------------------------------------------
# AI REVIEW
# --------------------------------------------------------------------------
def build_review_prompt(cands: list, recent_incidents: list) -> str:
    listing = "\n\n---\n\n".join(
        f"Title: {c['title']}\nSource: {c['source']}\nPublished (Australian Time): {c['published']}\n"
        f"Snippet: {c['summary']}\nURL: {c['link']}" for c in cands
    )

    if recent_incidents:
        history_lines = []
        for r in recent_incidents[-25:]:
            if r.get("items"):
                for it in r["items"]:
                    history_lines.append(
                        f"- [{r['date'][:10]}] {it.get('org', 'Unknown')}: {it.get('summary', '')}"
                    )
            else:
                history_lines.append(f"- [{r['date'][:10]}] {r['text'][:240].replace(chr(10), ' ')}")
        already_reported = "\n".join(history_lines)
    else:
        already_reported = "(None)"

    return (
        "You are filtering Australian cybersecurity news. Analyze the CANDIDATE ITEMS below.\n\n"
        "RULES:\n"
        "1. Keep ONLY confirmed, specific data breaches, cyber attacks, or ransomware incidents "
        "affecting an Australian organisation or Australians.\n"
        "2. Drop general security advice, policy/legislation news, opinions, vulnerability "
        "disclosures without an actual breach, and overseas-only incidents.\n"
        "3. Merge multiple articles covering the same incident into one entry.\n"
        "4. Compare against ALREADY REPORTED INCIDENTS below. If a candidate is just another "
        "article covering an already-reported incident with NO material new facts, DROP IT. "
        "Keep it ONLY if there is a major new development (e.g., confirmed data types stolen, "
        "victim count revealed, ransom note/leak confirmed) and set is_update=true.\n"
        "5. Set is_priority=true if the incident involves health, financial, government, or "
        "identity data, critical infrastructure, or roughly 10,000+ affected people.\n"
        "6. Use the Australian local date/time provided (never GMT/UTC) for the date field.\n"
        "7. Do not invent facts not present in the snippets.\n\n"
        "Return ONLY valid JSON with this exact schema (no markdown fences):\n"
        '{"incidents": [{"org": "Organisation Name", "date": "Australian local date/time", '
        '"summary": "1-2 concise sentences on what happened and what data was exposed", '
        '"url": "best URL from the candidates", "is_priority": false, "is_update": false}]}\n'
        'If nothing new qualifies, return: {"incidents": []}\n\n'
        f"ALREADY REPORTED INCIDENTS (last {RECENT_CONTEXT_DAYS} days):\n"
        f"{already_reported}\n\n"
        "CANDIDATE ITEMS:\n"
        f"{listing}"
    )


def _claude(prompt: str) -> str:
    from anthropic import Anthropic
    resp = Anthropic().messages.create(
        model=CLAUDE_MODEL,
        max_tokens=1500,
        temperature=0,
        messages=[{"role": "user", "content": prompt}],
    )
    return resp.content[0].text.strip()


def _gemini(prompt: str) -> str:
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{GEMINI_MODEL}:generateContent?key={os.environ['GEMINI_API_KEY']}"
    )
    r = requests.post(
        url,
        json={
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0,
                "maxOutputTokens": 1500,
                "responseMimeType": "application/json",
            },
        },
        timeout=60,
    )
    r.raise_for_status()
    return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()


def ai_complete(prompt: str, use_ai: bool = True):
    """Returns (text, provider) or (None, None) if no AI is available / all failed."""
    if not use_ai:
        return None, None
    chain = []
    if os.environ.get("ANTHROPIC_API_KEY"):
        chain.append(("Claude", _claude))
    if os.environ.get("GEMINI_API_KEY"):
        chain.append(("Gemini", _gemini))
    for name, fn in chain:
        try:
            return fn(prompt), name
        except Exception as e:
            log(f"{name} failed ({e}); trying next option.")
    return None, None


def parse_ai_incidents(raw_text: str) -> list:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip(), flags=re.I)
    data = json.loads(cleaned)
    incidents = data.get("incidents", [])
    return incidents if isinstance(incidents, list) else []


def format_ai_incidents(incidents: list) -> str:
    blocks = []
    for inc in incidents:
        dot = "🔴 " if inc.get("is_priority") else ""
        upd = "[UPDATE] " if inc.get("is_update") else ""
        org = inc.get("org", "Unknown Organisation").strip()
        when = inc.get("date", "").strip()
        header = f"{dot}{upd}**{org}**" + (f" - {when}" if when else "")
        summary = inc.get("summary", "").strip()
        url = inc.get("url", "").strip()
        link_line = f"[Read article](<{url}>)" if url else ""
        blocks.append("\n".join(line for line in (header, summary, link_line) if line))
    return "\n\n".join(blocks)


def format_plain(cands: list, recent_incidents: list) -> tuple[str, list]:
    """Keyword-only fallback with fuzzy deduplication against recent incidents."""
    recent_token_sets = []
    for r in recent_incidents:
        recent_token_sets.append(title_tokens(r.get("text", "")))
        for it in r.get("items", []):
            recent_token_sets.append(title_tokens(f"{it.get('org', '')} {it.get('summary', '')}"))

    blocks, kept_items = [], []
    for c in cands:
        ctok = title_tokens(c["title"])
        if any(is_similar_title(ctok, rtok, threshold=0.55) for rtok in recent_token_sets):
            continue
        recent_token_sets.append(ctok)
        when = f" - {c['published']}" if c["published"] else ""
        is_prio = bool(PRIORITY_RE.search(f"{c['title']} {c['summary']}"))
        dot = "🔴 " if is_prio else ""
        blocks.append(f"{dot}**{c['title']}**\n{c['source']}{when}\n[Read article](<{c['link']}>)")
        kept_items.append({
            "org": c["title"],
            "date": c["published"],
            "summary": c["summary"][:200],
            "url": c["link"],
            "is_priority": is_prio,
            "is_update": False,
        })
    return "\n\n".join(blocks), kept_items


# --------------------------------------------------------------------------
# NOTIFY
# --------------------------------------------------------------------------
def sanitize(text: str) -> str:
    """Stop article text from pinging the whole server by accident."""
    return text.replace("@everyone", "@\u200beveryone").replace("@here", "@\u200bhere")


def chunk(text: str, limit: int = 1850) -> list:
    parts, cur = [], ""
    for para in text.split("\n\n"):
        if len(cur) + len(para) + 2 > limit and cur:
            parts.append(cur)
            cur = ""
        while len(para) > limit:
            parts.append(para[:limit])
            para = para[limit:]
        cur = f"{cur}\n\n{para}" if cur else para
    if cur:
        parts.append(cur)
    return parts


def send_notifications(message: str, title="New Australian Cyber Breach Alert",
                       high_priority: bool = False) -> bool:
    if not (DISCORD_WEBHOOK_URL or SLACK_WEBHOOK_URL or NTFY_TOPIC_URL):
        log("No notification channel configured; printing only.")
        return True

    message = sanitize(message)
    parts = chunk(message)
    ok = False

    if DISCORD_WEBHOOK_URL:
        try:
            for i, p in enumerate(parts):
                head = f"🚨 **{title}**\n\n" if i == 0 else ""
                payload = {
                    "content": head + p,
                    "flags": 4,  # no big link previews
                    "allowed_mentions": {"parse": []},
                }
                r = requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=15)
                if r.status_code == 429:
                    time.sleep(float(r.json().get("retry_after", 2)))
                    r = requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=15)
                r.raise_for_status()
                time.sleep(0.5)
            ok = True
        except Exception as e:
            log(f"Discord notification failed: {e}")

    if SLACK_WEBHOOK_URL:
        try:
            for p in parts:
                requests.post(SLACK_WEBHOOK_URL, json={"text": p}, timeout=15).raise_for_status()
            ok = True
        except Exception as e:
            log(f"Slack notification failed: {e}")

    if NTFY_TOPIC_URL:
        try:
            requests.post(
                NTFY_TOPIC_URL,
                data=message[:3500].encode("utf-8"),
                headers={"Title": title, "Priority": "high" if high_priority else "default"},
                timeout=15,
            ).raise_for_status()
            ok = True
        except Exception as e:
            log(f"ntfy notification failed: {e}")

    return ok


# --------------------------------------------------------------------------
# WEEKLY DIGEST
# --------------------------------------------------------------------------
def run_digest(args) -> int:
    recent = [r["text"] for r in get_recent_incidents(7)]

    if not recent:
        log("Weekly digest: no incidents recorded in the last 7 days; staying silent.")
        if args.dry_run:
            print("\n=== DIGEST DRY RUN ===\n(nothing to post)")
        return 0

    raw = "\n\n".join(recent)
    prompt = (
        "Below are alerts posted over the past week about Australian data breaches and "
        "cyber incidents (may contain duplicates; 🔴 marks high-priority ones). Write a "
        "concise weekly digest: first a section 'Major' with the 🔴 incidents, then "
        "'Other'. Merge duplicates, one or two lines per incident, keep dates in Australian "
        "local time, and keep each [Read article](<URL>) link exactly as written. Do not "
        "invent anything. End with a one-line count.\n\n"
        + raw
    )
    message = None
    if not args.no_ai:
        if os.environ.get("ANTHROPIC_API_KEY"):
            try:
                message = _claude(prompt)
            except Exception as e:
                log(f"Claude digest failed ({e})")
        if not message and os.environ.get("GEMINI_API_KEY"):
            try:
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{GEMINI_MODEL}:generateContent?key={os.environ['GEMINI_API_KEY']}"
                )
                r = requests.post(
                    url,
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                    timeout=60,
                )
                r.raise_for_status()
                message = r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
            except Exception as e:
                log(f"Gemini digest failed ({e})")

    message = message or raw
    log(f"Digest built from {len(recent)} alert(s).")

    if args.dry_run:
        print("\n=== DIGEST DRY RUN ===\n" + message)
        return 0
    return 0 if send_notifications(message, "Weekly Australian Cyber Breach Digest") else 1


# --------------------------------------------------------------------------
# MAIN
# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--digest", action="store_true")
    ap.add_argument("--max-age", type=int, default=DEFAULT_MAX_AGE_MINUTES,
                    help="Only post articles published within this many minutes (default: 35)")
    args = ap.parse_args()

    if args.test:
        ok = send_notifications("Test message: the watcher can reach this channel.",
                                "Breach Watcher Test")
        print("Test sent." if ok else "Test FAILED - check the log.")
        return 0 if ok else 1

    if args.digest:
        return run_digest(args)

    seen_list = load_seen()
    seen = set(seen_list)

    items = fetch_items()
    if not items:
        log("No items fetched from any feed (network down?). Nothing saved.")
        return 1

    now_utc = datetime.now(timezone.utc)
    new_items, new_keys = [], []
    batch_titles, batch_token_sets = set(), []
    skipped_stale = 0

    for it in items:
        tkey = "t:" + norm_title(it["title"])
        if it["link"] in seen or tkey in seen or tkey in batch_titles:
            continue

        # Record all unseen items in seen_breaches so stale items aren't re-evaluated
        new_keys.extend([it["link"], tkey])

        # Enforce publication window (default 35m to cover a 30m scheduler with buffer)
        if not is_recent(it["published_dt"], args.max_age, now_utc):
            skipped_stale += 1
            continue

        # Collapse near-identical headlines across outlets within the same batch
        toks = title_tokens(it["title"])
        if any(is_similar_title(toks, prev) for prev in batch_token_sets):
            continue

        batch_titles.add(tkey)
        batch_token_sets.append(toks)
        new_items.append(it)

    log(f"Fetched {len(items)} items; {len(new_items)} within {args.max_age}m ({skipped_stale} older skipped).")

    if args.baseline:
        save_seen(seen_list + new_keys)
        log(f"Baseline saved ({len(new_keys) // 2} items marked as seen).")
        return 0

    cands = [i for i in new_items if is_candidate(i)][:MAX_CANDIDATES_PER_RUN]
    log(f"{len(cands)} look like fresh Australian breach/cyber incidents.")

    message = None
    structured_items = []
    if cands:
        recent_incidents = get_recent_incidents(RECENT_CONTEXT_DAYS)
        text, mode = ai_complete(build_review_prompt(cands, recent_incidents), not args.no_ai)
        if mode is not None and text:
            try:
                structured_items = parse_ai_incidents(text)
                message = format_ai_incidents(structured_items) if structured_items else None
            except Exception as e:
                log(f"AI JSON parse failed ({e}); falling back to keyword rules.")
                mode = None

        if mode is None:
            message, structured_items = format_plain(cands, recent_incidents)
            mode = "keyword"

        log(f"Review mode: {mode} -> {len(structured_items)} new incident(s) to post.")

    if args.dry_run:
        print("\n=== DRY RUN ===\n" + (message or "(nothing new within time window)"))
        return 0

    if message:
        print("\n=== NEW AUSTRALIAN BREACHES DETECTED ===\n" + message + "\n")
        if not send_notifications(message, high_priority=("🔴" in message)):
            log("Notification failed; NOT marking items seen so they retry next run.")
            return 1
        record_incidents(message, structured_items)
    else:
        log("Nothing new within time window; staying silent.")

    save_seen(seen_list + new_keys)
    return 0


if __name__ == "__main__":
    sys.exit(main())
