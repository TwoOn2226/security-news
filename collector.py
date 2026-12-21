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
MAX_AGE_DAYS = 7       # 평상시 수집: 최근 7일 이내 신규 기사만 확인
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

# 1차 차단: 홍보·행사·제품출시·인터뷰 등 제외 키워드 (하나라도 있으면 무조건 수집 제외)
EXCLUDE_KEYWORDS = [
    "mou", "업무협약", "협약", "세미나", "웨비나", "컨퍼런스", "콘퍼런스", "포럼",
    "심포지엄", "전시회", "박람회", "행사", "개막", "성료", "개최", "참가",
    "출시", "신제품", "론칭", "런칭", "수상", "표창", "인증 획득", "특허",
    "채용", "인사발령", "취임", "승진", "이벤트", "프로모션", "할인", "모집",
    "교육", "워크숍", "아카데미", "경진대회", "해커톤", "공모전", "캠페인",
    "기부", "후원", "인터뷰", "[기고]", "[칼럼]", "[사설]", "[인사]", "[부고]",
    "창립", "기념", "매출", "영업이익", "상장", "투자 유치", "총판", "조달",
    "위촉", "발대식",
]

# 2차 통과: 실제 보안사고·위협·취약점·제재 핵심 키워드 (하나라도 있어야 수집)
INCLUDE_KEYWORDS = [
    # 해킹·공격·악성코드
    "해킹", "해커", "랜섬웨어", "침해", "악성코드", "멀웨어", "트로이목마", "백도어",
    "피싱", "스미싱", "보이스피싱", "큐싱", "디도스", "ddos", "apt", "북한",
    "라자루스", "김수키", "다크웹", "탈취", "위변조", "변조", "무단", "감염",
    "사이버 공격", "사이버공격", "봇넷", "스파이웨어", "인포스틸러",
    # 정보유출·사고·과징금
    "유출", "노출", "개인정보", "보안사고", "보안 사고", "과징금", "과태료",
    "시정명령", "제재", "개보위", "개인정보위", "수사", "기소", "검거", "장애", "마비",
    # 취약점·패치·경보
    "취약점", "제로데이", "0-day", "0day", "cve", "kev", "패치",
    "보안 업데이트", "보안업데이트", "긴급 업데이트", "rce", "익스플로잇",
    "경보", "주의보", "권고", "결함",
]

# 위협 분석·공지 전용 출처 (홍보성 제외 필터만 통과하면 저장)
TRUSTED_ALERT_SOURCES = {"KISA 보호나라", "KISA 취약점정보", "안랩 ASEC"}

CATEGORY_RULES = [
    ("개인정보 유출", ["개인정보", "유출", "피싱", "스미싱", "보이스피싱", "개보위", "개인정보위", "과징금", "과태료"]),
    ("취약점", ["취약점", "제로데이", "0-day", "0day", "cve", "kev", "패치", "rce", "보안 업데이트", "보안업데이트", "익스플로잇", "결함"]),
    ("해킹", ["해킹", "해커", "랜섬웨어", "침해", "악성코드", "멀웨어", "북한", "라자루스", "김수키", "apt", "디도스", "ddos", "사이버 공격", "사이버공격", "다크웹", "탈취", "감염", "백도어"]),
]


def clean_text(raw: str) -> str:
    text = re.sub(r"<[^>]+>", "", raw or "")
    return html.unescape(text).strip()


def is_security_issue(title: str, source_name: str) -> bool:
    """홍보성 기사를 걸러내고 실제 보안사고·위협·취약점 이슈만 True 반환"""
    lower = title.lower()
    if any(k in lower for k in EXCLUDE_KEYWORDS):
        return False
    if source_name in TRUSTED_ALERT_SOURCES:
        return True
    return any(k in lower for k in INCLUDE_KEYWORDS)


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
    skipped_noise = 0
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

            source_name = feed_cfg["name"]
            if feed_cfg["name"] == "구글뉴스" and isinstance(entry.get("source"), dict):
                source_name = entry["source"].get("title") or "구글뉴스"

            # 보안사고·이슈 필터 적용
            if not is_security_issue(title, source_name):
                skipped_noise += 1
                continue

            title_key = normalize_title_key(title)
            if url in seen_urls or (title_key and title_key in existing_title_keys):
                continue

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
        print(f"[완료] 신규 보안이슈 {len(rows)}건 저장 / 홍보·일반기사 {skipped_noise}건 제외")
    else:
        print(f"[안내] 추가할 신규 보안이슈 없음 (홍보·일반기사 {skipped_noise}건 제외)")

    if KEEP_DAYS:
        expire_iso = (now - timedelta(days=KEEP_DAYS)).isoformat()
        supabase.table("articles").delete().lt("published_at", expire_iso).execute()
        print(f"[정리] {KEEP_DAYS}일 이전 기사 정리 완료")


if __name__ == "__main__":
    run()
