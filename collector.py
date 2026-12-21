import os
import re
import html
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
import feedparser
import requests
from supabase import create_client

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)

# 기간 설정
MAX_AGE_DAYS = 7       # 평상시 수집: 최근 7일 이내 신규 기사만 수집
KEEP_DAYS = 1095       # DB 보관 기간: 3년 (삭제 원치 않으면 None으로 변경)

# 국내 전용 보안 뉴스·기관 RSS 목록
FEEDS = [
    {"name": "데일리시큐", "url": "https://www.dailysecu.com/rss/allArticle.xml"},
    {"name": "보안뉴스", "url": "https://www.boannews.com/rss/allArticle.xml"},
    {"name": "KISA 보호나라", "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133"},
    {"name": "KISA 취약점정보", "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302"},
    {"name": "안랩 ASEC", "url": "https://asec.ahnlab.com/ko/feed/"},
    {"name": "이스트시큐리티", "url": "https://blog.alyac.co.kr/rss"},
    {
        "name": "구글뉴스",
        "url": "https://news.google.com/rss/search",
        "params": {
            "q": '(해킹 OR "개인정보 유출" OR 랜섬웨어 OR 보안 취약점) -site:dailysecu.com -site:boannews.com when:7d',
            "hl": "ko",
            "gl": "KR",
            "ceid": "KR:ko",
        },
    },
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


def classify(title: str, source_name: str) -> str:
    if source_name == "KISA 취약점정보":
        return "취약점"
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


def get_recent_title_keys(cutoff_iso: str) -> set:
    try:
        res = (
            supabase.table("articles")
            .select("title")
            .gte("published_at", cutoff_iso)
            .limit(2000)
            .execute()
        )
        return {normalize_title_key(row["title"]) for row in (res.data or [])}
    except Exception as e:
        print(f"[경고] 기존 제목 조회 실패: {e}")
        return set()


def run():
    now = datetime.now(timezone.utc)
    cutoff_dt = now - timedelta(days=MAX_AGE_DAYS)
    existing_title_keys = get_recent_title_keys((now - timedelta(days=MAX_AGE_DAYS + 3)).isoformat())

    rows = []
    seen_urls = set()
    headers = {"User-Agent": "Mozilla/5.0 (compatible; SecurityNewsAggregator/1.0)"}

    for feed_cfg in FEEDS:
        try:
            resp = requests.get(
                feed_cfg["url"],
                params=feed_cfg.get("params"),
                headers=headers,
                timeout=15,
            )
            resp.raise_for_status()
            parsed = feedparser.parse(resp.content)
        except Exception as e:
            print(f"[경고] {feed_cfg['name']} 수집 실패: {e}")
            continue

        for entry in parsed.entries[:30]:
            pub_dt = parse_datetime(entry)
            if pub_dt < cutoff_dt:
                continue
            if pub_dt > now + timedelta(minutes=10):
                pub_dt = now

            title = clean_text(entry.get("title", ""))
            url = normalize_url(entry.get("link") or "")
            if not title or not url:
                continue

            title_key = normalize_title_key(title)
            if url in seen_urls or (title_key and title_key in existing_title_keys):
                continue

            source_name = feed_cfg["name"]
            if feed_cfg["name"] == "구글뉴스" and isinstance(entry.get("source"), dict):
                source_name = entry["source"].get("title") or "구글뉴스"

            seen_urls.add(url)
            if title_key:
                existing_title_keys.add(title_key)

            rows.append({
                "title": title[:300],
                "url": url,
                "source": source_name[:100],
                "category": classify(title, source_name),
                "published_at": pub_dt.isoformat(),
            })

    if rows:
        supabase.table("articles").upsert(
            rows, on_conflict="url", ignore_duplicates=True
        ).execute()
        print(f"[완료] 신규 기사 {len(rows)}건 저장 완료")
    else:
        print("[안내] 새로 추가할 기사가 없습니다.")

    if KEEP_DAYS:
        expire_iso = (now - timedelta(days=KEEP_DAYS)).isoformat()
        supabase.table("articles").delete().lt("published_at", expire_iso).execute()
        print(f"[정리] {KEEP_DAYS}일 이전 기사 정리 완료")


if __name__ == "__main__":
    run()
