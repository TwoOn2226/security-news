import os
import re
import html
import time
from datetime import datetime, timezone, date
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
import feedparser
import requests
from supabase import create_client

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)

MONTHS_BACK = 36  # 최근 36개월(3년)

QUERY_SETS = [
    ("데일리시큐", "site:dailysecu.com"),
    ("보안뉴스", "site:boannews.com"),
    ("구글뉴스", '(해킹 OR "개인정보 유출" OR 랜섬웨어 OR 취약점) -site:dailysecu.com -site:boannews.com'),
]

CATEGORY_RULES = [
    ("개인정보 유출", ["개인정보", "유출", "피싱", "스미싱"]),
    ("취약점", ["취약점", "제로데이", "cve", "kev", "패치", "rce", "보안 업데이트"]),
    ("해킹", ["해킹", "랜섬웨어", "침해", "악성코드", "북한", "apt", "디도스", "사이버 공격"]),
]


def clean_text(raw: str) -> str:
    text = re.sub(r"<[^>]+>", "", raw or "")
    return html.unescape(text).strip()


def normalize_url(url: str) -> str:
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return ""
        clean_query = [
            (k, v) for k, v in parse_qsl(parsed.query)
            if not k.lower().startswith("utm_") and k.lower() not in ("fbclid", "gclid")
        ]
        return urlunparse(parsed._replace(query=urlencode(clean_query), fragment=""))
    except Exception:
        return ""


def normalize_title_key(title: str) -> str:
    base = re.sub(r"\s+-\s+[^-]+$", "", title)
    return re.sub(r"[^0-9a-zA-Z가-힣]", "", base).lower()


def classify(title: str) -> str:
    lower = title.lower()
    for category, keywords in CATEGORY_RULES:
        if any(k in lower for k in keywords):
            return category
    return "보안 뉴스"


def parse_datetime(entry) -> datetime:
    t = entry.get("published_parsed") or entry.get("updated_parsed")
    if t:
        return datetime(*t[:6], tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def month_ranges(months: int):
    today = date.today()
    y, m = today.year, today.month
    ranges = []
    for _ in range(months):
        start = date(y, m, 1)
        end = date(y + 1, 1, 1) if m == 12 else date(y, m + 1, 1)
        ranges.append((start.isoformat(), end.isoformat()))
        m -= 1
        if m == 0:
            m = 12
            y -= 1
    return ranges


def run():
    headers = {"User-Agent": "Mozilla/5.0 (compatible; SecurityNewsBackfill/1.0)"}
    seen_urls = set()
    seen_titles = set()
    total_saved = 0

    for start_str, end_str in month_ranges(MONTHS_BACK):
        month_rows = []
        for label, base_q in QUERY_SETS:
            q = f"{base_q} after:{start_str} before:{end_str}"
            try:
                resp = requests.get(
                    "https://news.google.com/rss/search",
                    params={"q": q, "hl": "ko", "gl": "KR", "ceid": "KR:ko"},
                    headers=headers,
                    timeout=15,
                )
                resp.raise_for_status()
                parsed = feedparser.parse(resp.content)
            except Exception as e:
                print(f"[경고] {start_str} {label} 실패: {e}")
                time.sleep(2)
                continue

            for entry in parsed.entries:
                title = clean_text(entry.get("title", ""))
                url = normalize_url(entry.get("link") or "")
                if not title or not url:
                    continue

                title_key = normalize_title_key(title)
                if url in seen_urls or (title_key and title_key in seen_titles):
                    continue

                source_name = label
                if label == "구글뉴스" and isinstance(entry.get("source"), dict):
                    source_name = entry["source"].get("title") or "구글뉴스"
                else:
                    title = re.sub(r"\s+-\s+(데일리시큐|보안뉴스)$", "", title).strip()

                seen_urls.add(url)
                if title_key:
                    seen_titles.add(title_key)

                month_rows.append({
                    "title": title[:300],
                    "url": url,
                    "source": source_name[:100],
                    "category": classify(title),
                    "published_at": parse_datetime(entry).isoformat(),
                })

            time.sleep(2)

        if month_rows:
            supabase.table("articles").upsert(
                month_rows, on_conflict="url", ignore_duplicates=True
            ).execute()
            total_saved += len(month_rows)
            print(f"[진행] {start_str[:7]} 완료 (+{len(month_rows)}건 / 누적 {total_saved}건)")
        else:
            print(f"[진행] {start_str[:7]} 결과 없음")

    print(f"[최종 완료] 3년 치 과거 기사 총 {total_saved}건 적재 완료!")


if __name__ == "__main__":
    run()
