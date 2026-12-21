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
            "q": '(랜섬웨어 OR "개인정보 유출" OR 보안 취약점 OR (제약 해킹) OR (제약 유출)) -site:dailysecu.com -site:boannews.com when:7d',
            "hl": "ko",
            "gl": "KR",
            "ceid": "KR:ko",
        },
    },
]

# 홍보·행사·제품출시·실적 등 제외 키워드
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

# 4개 카테고리 분류 규칙 (위에서부터 우선 적용)
CATEGORY_RULES = [
    ("제약사", [
        # 1) 공통 접미사 (OO제약, OO약품, OO파마, OO바이오팜 등 국내 제약·바이오사 250여 곳 자동 포괄)
        "제약", "약품", "의약품", "약국", "신약", "파마",
        "바이오팜", "바이오로직스", "바이오사이언스", "바이오텍",
        "생명과학", "테라퓨틱", "제약바이오", "제약·바이오",

        # 2) 접미사가 없는 국내 전통·중견 제약사 및 지주사·계열사
        "유한양행", "유한화학", "종근당", "녹십자",
        "gc셀", "지씨셀", "gc지놈", "gc케어", "gc웰빙",
        "한미사이언스", "온라인팜", "제이브이엠",
        "대웅", "동아쏘시오", "동아에스티", "동아st", "에스티팜",
        "hk이노엔", "이노엔", "jw홀딩스", "jw중외", "jw메디칼",
        "휴온스", "휴메딕스", "일동홀딩스", "아이디언스",
        "보령홀딩스", "㈜보령", "한독", "일성아이에스",
        "제뉴원사이언스", "팜젠사이언스", "알보젠코리아",
        "한국콜마", "콜마비앤에이치", "한국코러스", "한국비엠아이", "한국비엔씨",
        "한국알콘", "메디카코리아", "풍림무약", "대봉엘에스",
        "디에이치피코리아", "우신라보타치", "비보존", "다임바이오",

        # 3) 국내 주요 바이오·백신·톡신·진단·원료의약품 기업
        "셀트리온", "삼성바이오", "sk케미칼", "sk플라즈마", "sk바사", "lg생명과학",
        "휴젤", "메디톡스", "알테오젠", "리가켐바이오", "레고켐바이오", "에이비엘바이오",
        "펩트론", "오스코텍", "유틸렉스", "바이넥스", "네이처셀", "메지온", "케어젠",
        "큐리언트", "코오롱티슈진", "바이오니아", "바이오플러스", "씨젠", "에스디바이오센서",
        "신라젠", "헬릭스미스", "제넥신", "에이프로젠", "지노믹트리", "박셀바이오",
        "브릿지바이오", "보로노이", "에이프릴바이오", "지아이이노베이션", "큐로셀",
        "인벤티지랩", "나이벡", "올릭스", "아이진", "큐라티스", "메디포스트", "셀론텍",
        "차백신연구소", "셀리드", "중앙백신", "대성미생물", "우진비앤지", "이글벳",
        "대한뉴팜", "코미팜", "하이텍팜", "나노팜", "극동에치팜",
        "테라젠이텍스", "크리스탈지노믹스", "프레스티지바이오", "드림씨아이에스",
        "삼양바이오", "에이치엘비",

        # 4) 국내 주요 의약품 도매·유통사
        "지오영", "복산나이스", "티제이팜", "엠제이팜",

        # 5) 글로벌·외국계 대기업 제약사 (미국·유럽·일본)
        "화이자", "pfizer", "노바티스", "novartis", "로슈", "roche",
        "머크", "한국msd", "merck", "아스트라제네카", "astrazeneca",
        "사노피", "sanofi", "얀센", "janssen", "존슨앤드존슨", "존슨앤존슨",
        "일라이릴리", "일라이 릴리", "한국릴리", "eli lilly",
        "노보노디스크", "노보 노디스크", "novo nordisk",
        "글락소스미스클라인", "한국gsk", "gsk", "애브비", "abbvie",
        "브리스톨마이어스", "브리스톨 마이어스", "한국bms",
        "암젠", "amgen", "길리어드", "gilead",
        "베링거인겔하임", "boehringer", "바이엘", "bayer",
        "모더나", "moderna", "바이오엔테크", "바이오엔텍",
        "애보트", "abbott", "바이오젠", "biogen", "리제네론",
        "비아트리스", "viatris", "오가논", "organon",
        "산도스", "박스터", "입센", "세르비에", "한국ucb",
        "메나리니", "페링", "한독테바", "csl베링",
        "다케다", "takeda", "아스텔라스", "다이이찌산쿄",
        "에자이", "오츠카", "쿄와기린", "미쓰비시다나베",
    ]),
    ("랜섬웨어", [
        "랜섬웨어", "ransomware", "락빗", "lockbit", "클롭", "clop",
        "킬린", "qilin", "몸값", "파일 암호화", "파일암호화",
    ]),
    ("개인정보 유출", [
        "개인정보", "정보유출", "정보 유출", "유출", "노출",
        "침해신고", "침해 신고", "개보위", "개인정보위",
        "과징금", "과태료", "고객정보", "고객 정보", "회원정보", "회원 정보",
    ]),
    ("취약점·패치", [
        "취약점", "제로데이", "0-day", "0day", "cve", "kev", "패치",
        "보안 업데이트", "보안업데이트", "긴급 업데이트", "rce",
        "익스플로잇", "결함", "원격코드", "원격 코드", "권고",
    ]),
]


def clean_text(raw: str) -> str:
    text = re.sub(r"<[^>]+>", "", raw or "")
    return html.unescape(text).strip()


def classify(title: str, source_name: str):
    """홍보성 기사를 제외하고 4개 카테고리 중 하나 반환 (해당 없으면 None)"""
    lower = title.lower()
    if any(k in lower for k in EXCLUDE_KEYWORDS):
        return None

    for category, keywords in CATEGORY_RULES:
        if any(k in lower for k in keywords):
            return category

    if source_name in ("KISA 취약점정보", "KISA 보호나라"):
        return "취약점·패치"

    return None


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
            .limit(500)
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
    skipped = 0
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

            category = classify(title, source_name)
            if not category:
                skipped += 1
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
                "category": category,
                "published_at": pub_dt.isoformat(),
            })

    if rows:
        supabase.table("articles").upsert(
            rows, on_conflict="url", ignore_duplicates=True
        ).execute()
        print(f"[완료] 신규 기사 {len(rows)}건 저장 / 미해당·홍보 {skipped}건 제외")
    else:
        print(f"[안내] 추가할 신규 기사 없음 (미해당·홍보 {skipped}건 제외)")

    if KEEP_DAYS:
        expire_iso = (now - timedelta(days=KEEP_DAYS)).isoformat()
        supabase.table("articles").delete().lt("published_at", expire_iso).execute()
        print(f"[정리] {KEEP_DAYS}일 이전 기사 정리 완료")


if __name__ == "__main__":
    run()
