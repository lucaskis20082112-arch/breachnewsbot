#!/usr/bin/env python3
"""
Australian Cyber Breach Watcher
-------------------------------
Checks news/advisory feeds for Australian data breaches, cyber attacks and
ransomware incidents, remembers what it has already seen, and notifies you on
Discord (and/or Slack / ntfy).

AI review (optional, automatic):
  1. Claude          if ANTHROPIC_API_KEY is set
  2. GitHub Models   (free) if GITHUB_TOKEN is set, as it is inside GitHub Actions
  3. Keyword rules   otherwise, or if the AI call fails

Big incidents (health / financial / government / identity data, or very large
numbers of people) get a red dot and an @here ping. The rest post quietly.

Usage
  python au_breach_watcher.py --test       # send a test message
  python au_breach_watcher.py --baseline   # mark everything now in feeds as seen
  python au_breach_watcher.py              # normal run (what the scheduler calls)
  python au_breach_watcher.py --dry-run    # show what would be sent, change nothing
  python au_breach_watcher.py --digest     # post the weekly digest
"""

import argparse
import html
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import feedparser
import requests

# --------------------------------------------------------------------------
# CONFIG  (set secrets as environment variables; never hardcode them in a repo)
# --------------------------------------------------------------------------
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
NTFY_TOPIC_URL = os.environ.get("NTFY_TOPIC_URL", "")

CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-haiku-5-5")
GH_MODEL = os.environ.get("GH_MODEL", "openai/gpt-4.1-mini")

BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = BASE_DIR / "seen_breaches.json"
INCIDENTS_FILE = BASE_DIR / "incidents.json"   # record used for the weekly digest
LOG_FILE = BASE_DIR / "au_breach_watcher.log"

MAX_CANDIDATES_PER_RUN = 20
MAX_SEEN_KEPT = 6000
MAX_INCIDENTS_KEPT = 300
INCIDENT_KEEP_DAYS = 60
MAX_ENTRIES_PER_FEED = 40
HTTP_TIMEOUT = 20
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; AUBreachWatcher/1.0)"}


def gnews(query: str) -> str:
    """Google News RSS search, Australian edition."""
    return ("https://news.google.com/rss/search?q=" + quote(query)
            + "&hl=en-AU&gl=AU&ceid=AU:en")


# (name, url, assume_australian)
FEEDS = [
    ("Google News: AU breaches",
     gnews('("data breach" OR ransomware OR "cyber attack" OR hacked) Australia when:2d'), True),
    ("Google News: AU cyber incident",
     gnews('Australian company "cyber incident" OR "data breach" OR "ransomware" when:2d'), True),
    ("OAIC / notifiable breaches",
     gnews('OAIC ("data breach" OR "notifiable data breach") when:3d'), True),
    ("Cyber Daily",
     gnews('site:cyberdaily.au (breach OR ransomware OR "cyber attack") when:2d'), True),
    ("Cyber Security Connect",
     gnews('site:cybersecurityconnect.com.au (breach OR ransomware OR attack) when:2d'), True),
    ("cyber.gov.au",
     gnews('site:cyber.gov.au (alert OR advisory OR breach OR ransomware) when:7d'), True),
    ("Govt / councils / hospitals",
     gnews('(council OR "state government" OR department OR hospital OR university) '
           'Australia ("data breach" OR "cyber incident" OR ransomware) when:3d'), True),
    ("ITnews", "https://www.itnews.com.au/RSS/rss.ashx", True),
    ("ABC News (top)", "https://www.abc.net.au/news/feed/51120/rss.xml", False),
]

# --------------------------------------------------------------------------
# FILTERING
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
    r"what is|explained|best practices?|opinion|sponsored)\b", re.I)

# Used for the red-dot / @here fallback when no AI is available.
PRIORITY_RE = re.compile(
    r"\b(health|medical|hospital|patients?|medicare|ivf|clinic|bank|banking|financial|"
    r"superannuation|super fund|credit card|government|department|police|defence|"
    r"passport|driver'?s? licen[cs]e|identity|millions?|\d{2,3},\d{3}|hundreds of thousands)\b",
    re.I)


def clean(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def norm_title(title: str) -> str:
    title = re.sub(r"\s+[-|–]\s+[^-|–]{2,40}$", "", title)
    return re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()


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
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}"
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


def record_incidents(message: str) -> None:
    """Keep what we alerted on, for the weekly digest."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=INCIDENT_KEEP_DAYS)
    data = _load_json_list(INCIDENTS_FILE)
    data.append({"date": now.isoformat(timespec="seconds"), "text": message})
    kept = []
    for r in data:
        try:
            if datetime.fromisoformat(r["date"]) >= cutoff:
                kept.append(r)
        except (KeyError, ValueError, TypeError):
            continue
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
            link = e.get("link", "").strip()
            title = clean(e.get("title", ""))
            if not link or not title:
                continue
            items.append({
                "source": name, "title": title,
                "summary": clean(e.get("summary", ""))[:600],
                "link": link, "published": e.get("published", ""),
                "assume_au": assume_au,
            })
    return items


# --------------------------------------------------------------------------
# AI REVIEW
# --------------------------------------------------------------------------
def build_review_prompt(cands: list) -> str:
    listing = "\n\n---\n\n".join(
        f"Title: {c['title']}\nSource: {c['source']}\nPublished: {c['published']}\n"
        f"Snippet: {c['summary']}\nURL: {c['link']}" for c in cands)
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
        "If an incident involves health, financial, government or identity data, critical "
        "services, or a very large number of people (roughly 10,000+), start its first line "
        "with [PRIORITY]. Otherwise do not use that tag.\n"
        "Separate incidents with a blank line. Do not invent details that are not in the items.\n\n"
        + listing)


def _claude(prompt: str) -> str:
    from anthropic import Anthropic
    resp = Anthropic().messages.create(
        model=CLAUDE_MODEL, max_tokens=1500,
        messages=[{"role": "user", "content": prompt}])
    return resp.content[0].text.strip()


def _github_models(prompt: str) -> str:
    r = requests.post(
        "https://models.github.ai/inference/chat/completions",
        headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                 "Content-Type": "application/json"},
        json={"model": GH_MODEL, "temperature": 0, "max_tokens": 1500,
              "messages": [{"role": "user", "content": prompt}]},
        timeout=60)
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()


def ai_complete(prompt: str, use_ai: bool = True):
    """Returns (text, provider) or (None, None) if no AI is available / all failed."""
    if not use_ai:
        return None, None
    chain = []
    if os.environ.get("ANTHROPIC_API_KEY"):
        chain.append(("Claude", _claude))
    if os.environ.get("GITHUB_TOKEN"):
        chain.append(("GitHub Models (free AI)", _github_models))
    for name, fn in chain:
        try:
            return fn(prompt), name
        except Exception as e:
            log(f"{name} failed ({e}); trying next option.")
    return None, None


def format_plain(cands: list) -> str:
    blocks = []
    for c in cands:
        when = f" - {c['published']}" if c["published"] else ""
        dot = "🔴 " if PRIORITY_RE.search(f"{c['title']} {c['summary']}") else ""
        blocks.append(f"{dot}**{c['title']}**\n{c['source']}{when}\n[Read article](<{c['link']}>)")
    return "\n\n".join(blocks)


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
                       ping: bool = False) -> bool:
    if not (DISCORD_WEBHOOK_URL or SLACK_WEBHOOK_URL or NTFY_TOPIC_URL):
        log("No notification channel configured; printing only.")
        return True

    message = sanitize(message)
    parts = chunk(message)
    ok = False

    if DISCORD_WEBHOOK_URL:
        try:
            for i, p in enumerate(parts):
                head = f"{'@here ' if ping else ''}🚨 **{title}**\n\n" if i == 0 else ""
                payload = {
                    "content": head + p,
                    "flags": 4,  # no big link previews
                    "allowed_mentions": {"parse": ["everyone"] if (ping and i == 0) else []},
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
            requests.post(NTFY_TOPIC_URL, data=message[:3500].encode("utf-8"),
                          headers={"Title": title, "Priority": "high" if ping else "default"},
                          timeout=15).raise_for_status()
            ok = True
        except Exception as e:
            log(f"ntfy notification failed: {e}")

    return ok


# --------------------------------------------------------------------------
# WEEKLY DIGEST
# --------------------------------------------------------------------------
def run_digest(args) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    recent = []
    for r in _load_json_list(INCIDENTS_FILE):
        try:
            if datetime.fromisoformat(r["date"]) >= cutoff:
                recent.append(r["text"])
        except (KeyError, ValueError, TypeError):
            continue

    if not recent:
        message = ("Quiet week: no confirmed Australian breaches or cyber incidents "
                   "were recorded in the last 7 days. The watcher is still running.")
    else:
        raw = "\n\n".join(recent)
        prompt = (
            "Below are alerts posted over the past week about Australian data breaches and "
            "cyber incidents (may contain duplicates; 🔴 marks high-priority ones). Write a "
            "concise weekly digest: first a section 'Major' with the 🔴 incidents, then "
            "'Other'. Merge duplicates, one or two lines per incident, and keep each "
            "[Read article](<URL>) link exactly as written. Do not invent anything. End "
            "with a one-line count.\n\n" + raw)
        text, mode = ai_complete(prompt, not args.no_ai)
        message = text or raw
        log(f"Digest built from {len(recent)} alert(s) using {mode or 'raw list'}.")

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

    new_items, new_keys, batch_titles = [], [], set()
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
        log(f"Baseline saved ({len(new_items)} items marked as seen).")
        return 0

    cands = [i for i in new_items if is_candidate(i)][:MAX_CANDIDATES_PER_RUN]
    log(f"{len(cands)} look like Australian breach/cyber incidents.")

    message = None
    if cands:
        text, mode = ai_complete(build_review_prompt(cands), not args.no_ai)
        if mode is None:
            message, mode = format_plain(cands), "keyword"
        else:
            message = None if text.startswith("NO_NEW_BREACHES") else text.replace("[PRIORITY]", "🔴")
        log(f"Review mode: {mode}")

    if args.dry_run:
        print("\n=== DRY RUN ===\n" + (message or "(nothing to report)"))
        return 0

    if message:
        print("\n=== NEW AUSTRALIAN BREACHES DETECTED ===\n" + message + "\n")
        if not send_notifications(message, ping=("🔴" in message)):
            log("Notification failed; NOT marking items seen so they retry next run.")
            return 1
        record_incidents(message)

    save_seen(seen_list + new_keys)
    return 0


if __name__ == "__main__":
    sys.exit(main())
