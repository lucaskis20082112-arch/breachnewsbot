#!/usr/bin/env python3
"""
Australian Cyber Breach Watcher
-------------------------------
Checks news/advisory RSS feeds for Australian data breaches, cyber attacks and
ransomware incidents, remembers what it has already seen, and notifies you on
Discord (and/or Slack / ntfy).

Modes
  * FREE mode  : local keyword filtering only (default if no ANTHROPIC_API_KEY)
  * AI review  : keyword pre-filter, then an AI keeps only confirmed Australian
                 incidents: Claude if ANTHROPIC_API_KEY is set, otherwise free
                 GitHub Models if GITHUB_TOKEN is set (use --no-ai to skip)

Usage
  python au_breach_watcher.py --test       # send a test message to Discord
  python au_breach_watcher.py --baseline   # mark everything currently in the feeds
                                           # as seen, WITHOUT alerting (run once first)
  python au_breach_watcher.py              # normal run (what the scheduler calls)
  python au_breach_watcher.py --dry-run    # show what would be sent, change nothing
"""

import argparse
import html
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import feedparser
import requests

# --------------------------------------------------------------------------
# CONFIG
# --------------------------------------------------------------------------
# Set these as environment variables (recommended) or paste them between the
# quotes. Leave blank to disable.
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
NTFY_TOPIC_URL = os.environ.get("NTFY_TOPIC_URL", "")  # e.g. https://ntfy.sh/my-secret-topic

CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-haiku-5-5")
# Free AI review via GitHub Models (uses the GITHUB_TOKEN GitHub Actions provides)
GH_MODEL = os.environ.get("GH_MODEL", "openai/gpt-4.1-mini")

# State lives next to the script so Task Scheduler's working directory doesn't matter.
BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = BASE_DIR / "seen_breaches.json"
LOG_FILE = BASE_DIR / "au_breach_watcher.log"

MAX_ALERTS_PER_RUN = 15      # safety cap so a first run can't flood you
MAX_SEEN_KEPT = 5000         # state file pruning
MAX_ENTRIES_PER_FEED = 40
HTTP_TIMEOUT = 20
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; AUBreachWatcher/1.0)"}


def gnews(query: str) -> str:
    """Google News RSS search, Australian edition (very reliable feed source)."""
    return (
        "https://news.google.com/rss/search?q="
        + quote(query)
        + "&hl=en-AU&gl=AU&ceid=AU:en"
    )


# (name, url, assume_australian)
# assume_australian=True means the source is Australian by nature, so the item
# doesn't need to mention Australia in its text.
FEEDS = [
    ("Google News: AU breaches",
     gnews("(\"data breach\" OR ransomware OR \"cyber attack\" OR hacked) Australia when:2d"), True),
    ("Google News: AU cyber incident",
     gnews("Australian company \"cyber incident\" OR \"data breach\" OR \"ransomware\" when:2d"), True),
    ("ITnews",            "https://www.itnews.com.au/RSS/rss.ashx", True),
    ("ABC News (top)",    "https://www.abc.net.au/news/feed/51120/rss.xml", False),
    # cyber.gov.au publishes alerts via RSS; if this URL ever changes the script
    # will warn you in the log rather than failing silently.
    ("cyber.gov.au",      "https://www.cyber.gov.au/rss/news", True),
]

# --------------------------------------------------------------------------
# FILTERING
# --------------------------------------------------------------------------
BREACH_RE = re.compile(
    r"\b(data breach(?:es)?|breach(?:ed)?|cyber ?attacks?|cyber ?incidents?|ransomware|"
    r"hack(?:ed|ers?|ing)|data leak(?:ed|s)?|leak(?:ed)? data|stolen data|"
    r"compromised|extortion|malware|infostealer|exposed (?:data|records)|"
    r"unauthori[sz]ed access)\b",
    re.I,
)

AU_RE = re.compile(
    r"\b(australia|australian|aussie|nsw|new south wales|victoria|victorian|queensland|"
    r"western australia|south australia|tasmania|northern territory|"
    r"sydney|melbourne|brisbane|perth|adelaide|canberra|darwin|hobart|"
    r"oaic|acsc|asd|medicare|centrelink|mygov)\b",
    re.I,
)

# Headlines that look like guidance/opinion rather than an actual incident.
NOISE_RE = re.compile(
    r"\b(how to|tips for|guide to|webinar|podcast|survey finds|report finds|"
    r"what is|explained|best practices?|opinion|sponsored)\b",
    re.I,
)


def clean(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def norm_title(title: str) -> str:
    # Google News appends " - Publisher"; strip that so syndicated copies dedupe.
    title = re.sub(r"\s+[-|–]\s+[^-|–]{2,40}$", "", title)
    return re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()


def is_candidate(item: dict) -> bool:
    text = f"{item['title']} {item['summary']}"
    if not BREACH_RE.search(text):
        return False
    if NOISE_RE.search(item["title"]):
        return False
    if not item["assume_au"] and not AU_RE.search(text):
        return False
    return True


# --------------------------------------------------------------------------
# STATE
# --------------------------------------------------------------------------
def log(msg: str) -> None:
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}"
    print(line)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def load_seen() -> list:
    if STATE_FILE.exists():
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            log("WARNING: seen_breaches.json unreadable, starting fresh.")
    return []


def save_seen(seen_list: list) -> None:
    seen_list = seen_list[-MAX_SEEN_KEPT:]
    tmp = STATE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(seen_list, f, indent=1)
    tmp.replace(STATE_FILE)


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
            log(f"WARNING: feed '{name}' returned 0 entries (URL changed or empty?): {url}")
            continue

        for e in feed.entries[:MAX_ENTRIES_PER_FEED]:
            link = e.get("link", "").strip()
            title = clean(e.get("title", ""))
            if not link or not title:
                continue
            items.append({
                "source": name,
                "title": title,
                "summary": clean(e.get("summary", ""))[:600],
                "link": link,
                "published": e.get("published", ""),
                "assume_au": assume_au,
            })
    return items


# --------------------------------------------------------------------------
# SUMMARISING
# --------------------------------------------------------------------------
def format_plain(cands: list) -> str:
    blocks = []
    for c in cands:
        when = f" - {c['published']}" if c["published"] else ""
        blocks.append(f"**{c['title']}**\n{c['source']}{when}\n[Read article](<{c['link']}>)")
    return "\n\n".join(blocks)


def build_review_prompt(cands: list) -> str:
    listing = "\n\n---\n\n".join(
        f"Title: {c['title']}\nSource: {c['source']}\nPublished: {c['published']}\n"
        f"Snippet: {c['summary']}\nURL: {c['link']}"
        for c in cands
    )
    return (
        "Below are recent news/advisory items. Keep ONLY items reporting an actual, "
        "confirmed data breach, cyber attack or ransomware incident affecting an "
        "Australian organisation or Australians. Drop general security news, opinion, "
        "advice, and overseas-only incidents. Merge duplicates of the same incident.\n\n"
        "If nothing qualifies, reply with exactly: NO_NEW_BREACHES\n\n"
        "Otherwise, for each incident output:\n"
        "**Organisation** - date\n"
        "What happened / what data was exposed (1-2 sentences, say 'not confirmed' if unknown)\n"
        "A link written exactly as [Read article](<URL>) using the item's URL\n\n"
        "Separate incidents with a blank line. "
        "Do not invent details that are not in the items.\n\n" + listing
    )


def summarise_with_claude(cands: list):
    """Paid option (needs ANTHROPIC_API_KEY). Returns text, or None if nothing qualifies."""
    from anthropic import Anthropic

    client = Anthropic()
    resp = client.messages.create(
        model=CLAUDE_MODEL,
        max_tokens=1500,
        messages=[{"role": "user", "content": build_review_prompt(cands)}],
    )
    text = resp.content[0].text.strip()
    return None if text.startswith("NO_NEW_BREACHES") else text


def review_with_github_models(cands: list):
    """Free option: GitHub Models via the workflow's GITHUB_TOKEN (needs models: read)."""
    r = requests.post(
        "https://models.github.ai/inference/chat/completions",
        headers={
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "Content-Type": "application/json",
        },
        json={
            "model": GH_MODEL,
            "messages": [{"role": "user", "content": build_review_prompt(cands)}],
            "temperature": 0,
            "max_tokens": 1500,
        },
        timeout=60,
    )
    r.raise_for_status()
    text = r.json()["choices"][0]["message"]["content"].strip()
    return None if text.startswith("NO_NEW_BREACHES") else text


# --------------------------------------------------------------------------
# NOTIFY
# --------------------------------------------------------------------------
def chunk(text: str, limit: int = 1900) -> list:
    parts, cur = [], ""
    for para in text.split("\n\n"):
        if len(cur) + len(para) + 2 > limit and cur:
            parts.append(cur)
            cur = ""
        while len(para) > limit:  # very long single paragraph
            parts.append(para[:limit])
            para = para[limit:]
        cur = f"{cur}\n\n{para}" if cur else para
    if cur:
        parts.append(cur)
    return parts


def send_notifications(message: str, title="New Australian Cyber Breach Alert") -> bool:
    """True if at least one configured channel succeeded (or none configured)."""
    channels = bool(DISCORD_WEBHOOK_URL or SLACK_WEBHOOK_URL or NTFY_TOPIC_URL)
    if not channels:
        log("No notification channel configured; printing only.")
        return True

    ok = False
    parts = chunk(message)

    if DISCORD_WEBHOOK_URL:
        try:
            for i, p in enumerate(parts):
                body = f"🚨 **{title}**\n\n{p}" if i == 0 else p
                r = requests.post(DISCORD_WEBHOOK_URL, json={"content": body, "flags": 4}, timeout=15)
                if r.status_code == 429:  # rate limited
                    time.sleep(float(r.json().get("retry_after", 2)))
                    r = requests.post(DISCORD_WEBHOOK_URL, json={"content": body, "flags": 4}, timeout=15)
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
                headers={"Title": title},
                timeout=15,
            ).raise_for_status()
            ok = True
        except Exception as e:
            log(f"ntfy notification failed: {e}")

    return ok


# --------------------------------------------------------------------------
# MAIN
# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true", help="send a test notification and exit")
    ap.add_argument("--baseline", action="store_true", help="mark current items seen, no alerts")
    ap.add_argument("--dry-run", action="store_true", help="print results, don't notify or save")
    ap.add_argument("--no-ai", action="store_true", help="force free keyword mode")
    args = ap.parse_args()

    if args.test:
        ok = send_notifications("Test message: the watcher can reach this channel.", "Breach Watcher Test")
        print("Test sent." if ok else "Test FAILED - check the log.")
        return 0 if ok else 1

    seen_list = load_seen()
    seen = set(seen_list)

    items = fetch_items()
    if not items:
        log("No items fetched from any feed (network down?). Nothing saved.")
        return 1

    # Find genuinely new items, deduping syndicated copies by link and title.
    new_items, new_keys = [], []
    batch_titles = set()
    for it in items:
        tkey = "t:" + norm_title(it["title"])
        if it["link"] in seen or tkey in seen or tkey in batch_titles:
            continue
        batch_titles.add(tkey)
        new_items.append(it)
        new_keys.extend([it["link"], tkey])

    log(f"Fetched {len(items)} items, {len(new_items)} new.")

    if args.baseline:
        save_seen(seen_list + new_keys)
        log(f"Baseline saved ({len(new_items)} items marked as seen). Alerts start from the next run.")
        return 0

    cands = [i for i in new_items if is_candidate(i)][:MAX_ALERTS_PER_RUN]
    log(f"{len(cands)} look like Australian breach/cyber incidents.")

    message = None
    if cands:
        reviewers = []
        if not args.no_ai:
            if os.environ.get("ANTHROPIC_API_KEY"):
                reviewers.append(("Claude", summarise_with_claude))
            if os.environ.get("GITHUB_TOKEN"):
                reviewers.append(("GitHub Models (free AI)", review_with_github_models))
        mode = None
        for name, fn in reviewers:
            try:
                message = fn(cands)
                mode = name
                break
            except Exception as e:
                log(f"{name} review failed ({e}); trying next option.")
        if mode is None:
            message, mode = format_plain(cands), "keyword"
        log(f"Review mode: {mode}")

    if args.dry_run:
        print("\n=== DRY RUN ===\n" + (message or "(nothing to report)"))
        return 0

    if message:
        print("\n=== NEW AUSTRALIAN BREACHES DETECTED ===\n" + message + "\n")
        if not send_notifications(message):
            log("Notification failed; NOT marking items seen so they retry next run.")
            return 1

    save_seen(seen_list + new_keys)
    return 0


if __name__ == "__main__":
    sys.exit(main())
