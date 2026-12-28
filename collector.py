import os
import re
import html
import time
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, urlunparse, parse_qsl, parse_qs, urlencode
import feedparser
import requests
from supabase import create_client

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)

# 기간 설정
MAX_AGE_DAYS = 30      # 일반 RSS/Bing 수집 기간 (최근 30일)
KEEP_DAYS = 1095       # DB 보관 기간 및 CISA KEV 최초 수집 기간 (3년)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OFFICIAL_VULN_SOURCES = {"KISA 보호나라", "KISA 취약점정보", "CISA KEV"}

# 1) 국내 공식 직통 RSS 목록 (API 키 불필요 · 완전 무료)
FEEDS = [
    # --- 보안 전문 매체 & 기관 (전체 기사 모두 수집) ---
    {"name": "데일리시큐", "url": "https://www.dailysecu.com/rss/allArticle.xml", "security_only": True},
    {"name": "보안뉴스", "url": "https://www.boannews.com/rss/allArticle.xml", "security_only": True},
    {"name": "KISA 보호나라", "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133", "security_only": True},
    {"name": "KISA 취약점정보", "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302", "security_only": True},
    {"name": "안랩 ASEC", "url": "https://asec.ahnlab.com/ko/feed/", "security_only": True},
    {"name": "이스트시큐리티", "url": "https://blog.alyac.co.kr/rss", "security_only": True},

    # --- 주요 경제지 & 종합 언론 (보안 관련 기사 수집 + 주식/승계 블랙리스트 적용) ---
    {"name": "조선비즈", "url": "https://biz.chosun.com/arc/outboundfeeds/rss/?outputType=xml", "security_only": False},
    {"name": "조선일보", "url": "https://www.chosun.com/arc/outboundfeeds/rss/?outputType=xml", "security_only": False},
    {"name": "연합뉴스", "url": "https://www.yna.co.kr/rss/news.xml", "security_only": False},
    {"name": "한국경제", "url": "https://www.hankyung.com/feed/all-news", "security_only": False},
    {"name": "매일경제", "url": "https://www.mk.co.kr/rss/40300001/", "security_only": False},
    {"name": "내외경제TV", "url": "https://www.nbntv.co.kr/rss/allArticle.xml", "security_only": False},

    # --- IT 전문 매체 ---
    {"name": "전자신문", "url": "https://rss.etnews.com/Section901.xml", "security_only": False},
    {"name": "지디넷코리아", "url": "https://feeds.feedburner.com/zdkorea", "security_only": False},
    {"name": "아이뉴스24", "url": "https://www.inews24.com/rss/news_all.xml", "security_only": False},
    {"name": "바이라인네트워크", "url": "https://byline.network/feed/", "security_only": False},
    {"name": "IT동아", "url": "https://it.donga.com/feeds/rss/", "security_only": False},

    # --- 제약·의약 전문 매체 ---
    {"name": "히트뉴스", "url": "https://www.hitnews.co.kr/rss/allArticle.xml", "security_only": False},
    {"name": "의학신문", "url": "https://www.bosa.co.kr/rss/allArticle.xml", "security_only": False},
    {"name": "헬스경향", "url": "https://www.k-health.com/rss/allArticle.xml", "security_only": False},

    # --- 주요 방송사 ---
    {"name": "SBS", "url": "https://news.sbs.co.kr/news/newsflashRssFeed.do?plink=RSSREADER", "security_only": False},
    {"name": "SBS", "url": "https://news.sbs.co.kr/news/SectionRssFeed.do?sectionId=07&plink=RSSREADER", "security_only": False},
    {"name": "MBC", "url": "https://imnews.imbc.com/rss/news/news_00.xml", "security_only": False},
    {"name": "JTBC", "url": "https://fs.jtbc.co.kr/RSS/newsflash.xml", "security_only": False},
]

# 2) Bing 뉴스 검색 RSS (무료·무인증 보완 수집 + 종근당 그룹 11개 계열사 보안이슈 전용 쿼리)
BING_QUERIES = [
    # 일반 보안이슈
    "해킹",
    "해킹 피해",
    "사이버 공격",
    "개인정보 유출",
    "랜섬웨어 피해",
    "제약 개인정보 유출",
    "제약 해킹 침해",
    "비인가 접근 유출",
    "단독 해킹",
    "단독 개인정보 유출",
    "속보 해킹",
    # 종근당 그룹 11개 계열사 보안이슈 전용 (모호한 단독어 대신 보안 복합어 사용)
    "(종근당 OR 종근당홀딩스 OR 종근당바이오) (해킹 OR 개인정보유출 OR 랜섬웨어 OR 침해사고 OR 비인가접근 OR 보안사고)",
    "(경보제약 OR 종근당건강 OR 종근당산업) (해킹 OR 개인정보유출 OR 랜섬웨어 OR 침해사고 OR 비인가접근 OR 보안사고)",
    "(벨아이앤에스 OR 벨이앤씨 OR 벨에스엠 OR 벨컴) (해킹 OR 개인정보유출 OR 랜섬웨어 OR 침해사고 OR 비인가접근 OR 보안사고)",
    "디지털데일리 (해킹 OR 개인정보유출 OR 랜섬웨어 OR 침해사고 OR 디도스)",
]

DOMAIN_TO_PRESS = {
    "dailysecu.com": "데일리시큐",
    "boannews.com": "보안뉴스",
    "biz.chosun.com": "조선비즈",
    "chosun.com": "조선일보",
    "it.chosun.com": "IT조선",
    "nbntv.co.kr": "내외경제TV",
    "yna.co.kr": "연합뉴스",
    "newsis.com": "뉴시스",
    "news1.kr": "뉴스1",
    "hankyung.com": "한국경제",
    "mk.co.kr": "매일경제",
    "sedaily.com": "서울경제",
    "mt.co.kr": "머니투데이",
    "edaily.co.kr": "이데일리",
    "asiae.co.kr": "아시아경제",
    "fnnews.com": "파이낸셜뉴스",
    "heraldcorp.com": "헤럴드경제",
    "etnews.com": "전자신문",
    "zdnet.co.kr": "지디넷코리아",
    "ddaily.co.kr": "디지털데일리",
    "dt.co.kr": "디지털타임스",
    "inews24.com": "아이뉴스24",
    "bloter.net": "블로터",
    "byline.network": "바이라인네트워크",
    "it.donga.com": "IT동아",
    "joongang.co.kr": "중앙일보",
    "donga.com": "동아일보",
    "hani.co.kr": "한겨레",
    "khan.co.kr": "경향신문",
    "hankookilbo.com": "한국일보",
    "sbs.co.kr": "SBS",
    "kbs.co.kr": "KBS",
    "imbc.com": "MBC",
    "jtbc.co.kr": "JTBC",
    "ytn.co.kr": "YTN",
    "mbn.co.kr": "MBN",
    "dailypharm.com": "데일리팜",
    "medipana.com": "메디파나뉴스",
    "yakup.com": "약업신문",
    "hitnews.co.kr": "히트뉴스",
    "k-health.com": "헬스경향",
    "bosa.co.kr": "의학신문",
}

# 종근당 그룹 모니터링 대상 계열사 (11개사 한정)
CKD_AFFILIATES = [
    "종근당홀딩스",  # 홀딩스
    "종근당",        # 헬스케어
    "종근당바이오",  # 헬스케어
    "경보제약",      # 헬스케어
    "종근당건강",    # 헬스케어
    "종근당산업",    # 부동산임대
    "벨이앤씨",      # 건설/환경
    "벨에스엠",      # 용역/운송
    "벨아이앤에스",  # IT
]

CKD_BELCOM_RE = re.compile(r"(?:^|[^가-힣a-zA-Z0-9])벨컴(?!퍼니|퓨터)")
DDAILY_BYLINE_RE = re.compile(
    r"(\[\s*디지털데일리[^\]]*\]|\(\s*디지털데일리[^)]*\)|\s*[-|·]\s*디지털데일리\s*$)"
)

# 일반 언론 전용 블랙리스트: 제목에 이 단어가 있으면 제외 (단, 아래 핵심 보안어가 제목에 함께 있으면 살림)
CORP_BLACKLIST_KEYWORDS = [
    "주식", "지분", "청산", "승계", "장녀", "장남", "차남", "경영권",
    "배당", "유상증자", "무상증자", "전환사채", "주총", "주주총회",
    "손자회사", "자사주", "실탄",
]

# 블랙리스트 예외(Override) 키워드: 제목에 함께 있으면 실제 보안 이슈로 인정해 통과
CORE_SECURITY_OVERRIDE_KEYWORDS = [
    "해킹", "해커", "랜섬웨어", "ransomware", "개인정보",
    "정보유출", "정보 유출", "유출", "침해", "침입", "비인가",
    "악성코드", "멀웨어", "디도스", "ddos", "다크웹", "피싱", "스미싱",
    "취약점", "제로데이", "0-day", "0day", "cve",
    "사이버 공격", "사이버공격", "보안사고", "보안 사고", "과징금", "개보위",
]

# 종근당 그룹 계열사에 동반되어야 하는 보안이슈 키워드 (모호한 단독어 제외)
CKD_SECURITY_WORDS = [
    "해킹", "해커", "랜섬웨어", "ransomware",
    "개인정보", "정보유출", "정보 유출", "고객정보", "회원정보", "계정 유출", "계정 탈취",
    "침해사고", "침해 사고", "전산 침해", "서버 침해", "시스템 침해",
    "비인가 접근", "비인가접근", "외부 침입", "무단 접근",
    "악성코드", "멀웨어", "피싱", "스미싱", "사칭 문자", "사칭 메일",
    "디도스", "ddos", "사이버 공격", "사이버공격", "다크웹",
    "보안 취약점", "제로데이", "0-day", "cve-", "긴급 업데이트", "보안 패치",
    "개보위", "개인정보위", "보안사고", "보안 사고", "보안 비상",
    "전산 마비", "서버 마비", "전산 장애", "서버 장애", "시스템 장애",
    "홈페이지 변조", "홈페이지 해킹",
]

# 일반 언론에서 '보안 관련 기사'인지 판별하는 기존 기준 유지
GENERAL_SECURITY_WORDS = [
    "해킹", "해커", "랜섬웨어", "악성코드", "멀웨어", "사이버 공격", "사이버공격",
    "사이버 보안", "사이버보안", "정보보안", "정보보호", "보안사고", "보안 사고",
    "개인정보", "정보유출", "정보 유출", "침해사고", "침해 사고", "비인가 접근",
    "피싱", "스미싱", "디도스", "ddos", "다크웹", "보안 취약점", "제로데이",
    "0-day", "cve-", "개보위", "개인정보위", "kisa", "한국인터넷진흥원",
    "보안 패치", "긴급 패치", "보안 업데이트", "보안 비상", "전산 침해", "서버 침해",
]

# 홍보·행사·인증 획득·실적 등 (태그 부여 시 제외 — 보안 전문지 기사는 '전체'에는 남음)
PROMO_KEYWORDS = [
    "mou", "업무협약", "협약", "세미나", "웨비나", "컨퍼런스", "콘퍼런스", "포럼",
    "심포지엄", "전시회", "박람회", "행사", "개막", "성료", "개최", "참가",
    "출시", "신제품", "론칭", "런칭", "수상", "표창", "특허",
    "인증 획득", "인증 취득", "인증 동시", "정보보호 인증", "국제표준", "최초로",
    "채용", "인사발령", "취임", "승진", "이벤트", "프로모션", "할인", "모집",
    "교육", "워크숍", "아카데미", "경진대회", "해커톤", "공모전", "캠페인",
    "기부", "후원", "인터뷰", "[기고]", "[칼럼]", "[사설]", "[인사]", "[부고]",
    "창립", "기념", "매출", "영업이익", "상장", "투자 유치", "총판", "조달",
    "위촉", "발대식", "주가", "목표가", "실적", "임상", "허가", "승인", "품목허가",
    "처리방침",
]

# 랜섬웨어·개인정보 유출 태그 제외용 (예방·동향·솔루션·법안 기사)
NON_INCIDENT_KEYWORDS = [
    "예방", "방지", "방어", "대응 방안", "대응방안", "대응 전략", "대응전략",
    "대응 가이드", "보안 수칙", "수칙", "동향", "보고서", "리포트", "전망", "트렌드",
    "설문", "실태조사", "인식조사", "모의훈련", "대응훈련", "솔루션", "백신",
    "가이드라인", "안내서", "매뉴얼", "법안", "개정안", "입법예고", "보험", "특약",
    "체크리스트", "총정리", "주의 당부", "막는 법", "막으려면", "어떻게 막",
    "대비해야", "강화해야",
]

# 실제 사고 발생·피해·제재 증거 시그널
INCIDENT_EVIDENCE_KEYWORDS = [
    "피해", "감염", "뚫려", "뚫린", "털려", "털린", "당해", "당한",
    "공격당", "공격받", "공격으로", "침해", "침입", "비인가", "탈취",
    "마비", "중단", "장애", "암호화", "협박", "몸값", "다크웹", "명단", "배후",
    "유출돼", "유출된", "유출 사고", "유출사고", "유출 확인", "유출 정황",
    "유출 가능성", "유출 의혹", "유출 통지", "유출 공지", "유출 사태",
    "유출 파장", "유출 논란", "유출 신고", "노출돼", "노출된", "노출 사고",
    "과징금", "과태료", "시정명령", "제재", "처분",
    "수사", "조사 착수", "압수수색", "검거", "기소", "고발", "피소",
    "소송", "배상", "사과", "자진신고", "사태", "파장", "발생", "해킹",
]

INCIDENT_SCALE_RE = re.compile(
    r"[0-9]+(만|천|억)?[0-9,]*\s*(건|명|여건|여명|원|달러|gb|tb)", re.IGNORECASE
)

# 단독·속보 판별 패턴
BREAKING_RE = re.compile(
    r"(\[\s*단독\s*\]|\(\s*단독\s*\)|【\s*단독\s*】|〈\s*단독\s*〉|<\s*단독\s*>|"
    r"단독\s*[:|]|^단독\s|단독\s*보도|단독\s*입수|단독\s*확인|"
    r"\[\s*속보\s*\]|\(\s*속보\s*\)|【\s*속보\s*】|〈\s*속보\s*〉|<\s*속보\s*>|"
    r"속보\s*[:|]|^속보\s)"
)

PHARMA_KEYWORDS = [
    # 1) 공통 접미사
    "제약", "약품", "의약품", "약국", "신약", "파마",
    "바이오팜", "바이오로직스", "바이오사이언스", "바이오텍",
    "생명과학", "테라퓨틱", "제약바이오", "제약·바이오",
    # 2) 국내 전통·중견 제약사 및 지주사·계열사
    "유한양행", "유한화학", "종근당", "녹십자",
    "gc셀", "지씨셀", "gc지놈", "gc케어", "gc웰빙",
    "한미사이언스", "한미그룹", "온라인팜", "제이브이엠",
    "대웅", "동아쏘시오", "동아에스티", "동아st", "에스티팜",
    "hk이노엔", "이노엔", "jw홀딩스", "jw중외", "jw메디칼",
    "휴온스", "휴메딕스", "일동홀딩스", "아이디언스",
    "보령홀딩스", "㈜보령", "한독", "일성아이에스",
    "제뉴원사이언스", "팜젠사이언스", "알보젠코리아",
    "한국콜마", "콜마비앤에이치", "한국코러스", "한국비엠아이", "한국비엔씨",
    "한국알콘", "메디카코리아", "풍림무약", "대봉엘에스",
    "디에이치피코리아", "우신라보타치", "비보존", "다임바이오", "힐리언스",
    # 3) 국내 바이오·백신·진단·원료 기업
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
    # 4) 의약품 유통사
    "지오영", "복산나이스", "티제이팜", "엠제이팜",
    # 5) 글로벌·외국계 대기업 제약사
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
]

RANSOM_KEYWORDS = [
    "랜섬웨어", "ransomware", "락빗", "lockbit", "클롭", "clop",
    "킬린", "qilin", "몸값", "파일 암호화", "파일암호화",
]

LEAK_KEYWORDS = [
    "개인정보", "정보유출", "정보 유출", "유출", "노출",
    "침해신고", "침해 신고", "비인가 접근", "개보위", "개인정보위",
    "과징금", "과태료", "고객정보", "고객 정보", "회원정보", "회원 정보",
]


def clean_text(raw: str) -> str:
    text = re.sub(r"<[^>]+>", "", raw or "")
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def unwrap_bing_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        if "bing.com" in parsed.netloc.lower() and "apiclick" in parsed.path.lower():
            qs = parse_qs(parsed.query)
            if "url" in qs and qs["url"]:
                return qs["url"][0]
    except Exception:
        pass
    return url


def normalize_url(url: str) -> str:
    try:
        url = unwrap_bing_url(url.strip())
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return ""
        clean_query = [
            (k, v) for k, v in parse_qsl(parsed.query)
            if not k.lower().startswith("utm_") and k.lower() not in ("fbclid", "gclid")
        ]
        return urlunparse(parsed._replace(query=urlencode(clean_query), fragment=""))
    except Exception:
        return ""


def resolve_press_name(url: str, fallback: str = "국내 언론") -> str:
    try:
        host = urlparse(url).netloc.lower()
        if host.startswith("www."):
            host = host[4:]
        for domain, name in DOMAIN_TO_PRESS.items():
            if host == domain or host.endswith("." + domain):
                return name
        return fallback or host or "국내 언론"
    except Exception:
        return fallback or "국내 언론"


def normalize_title_key(title: str) -> str:
    base = re.sub(r"\s+-\s+[^-]+$", "", title)
    return re.sub(r"[^0-9a-zA-Z가-힣]", "", base).lower()


def match_ckd_affiliate(title: str) -> bool:
    """종근당 그룹 11개 계열사가 제목의 주제로 언급되었는지 판별 (디지털데일리 바이라인·벨컴 오탐 제외)"""
    cleaned = DDAILY_BYLINE_RE.sub("", title)
    lower_cleaned = cleaned.lower()
    if any(corp in lower_cleaned for corp in CKD_AFFILIATES):
        return True
    if CKD_BELCOM_RE.search(cleaned):
        return True
    if "디지털데일리" in lower_cleaned:
        return True
    return False


def is_blacklisted_corp_article(lower_title: str) -> bool:
    """제목에 주식·지분·승계 계열 단어가 있으면서 핵심 보안 사고 단어가 없는 경우 True"""
    if not any(k in lower_title for k in CORP_BLACKLIST_KEYWORDS):
        return False
    if any(k in lower_title for k in CORE_SECURITY_OVERRIDE_KEYWORDS):
        return False
    return True


def is_real_incident(lower_title: str, combined_lower: str) -> bool:
    if any(k in lower_title for k in NON_INCIDENT_KEYWORDS):
        return False
    if INCIDENT_SCALE_RE.search(combined_lower):
        return True
    return any(k in combined_lower for k in INCIDENT_EVIDENCE_KEYWORDS)


def evaluate_article(title: str, source_name: str, security_only: bool, context_text: str = ""):
    """
    - 보안 전문지(security_only=True): 전체 기사 모두 수집
    - 일반/제약/방송 언론(security_only=False):
        1) 주식·지분·승계 블랙리스트 차단 (단, 제목에 핵심 보안어가 있으면 예외 통과)
        2) 기존 보안 관련 기사 수집 기준 유지
    - '종근당 그룹' 태그: 11개 계열사 한정 + 보안이슈 키워드 동반 + 홍보성 제외
    - '취약점·패치' 태그: 공식 출처(KISA 보호나라, KISA 취약점정보, CISA KEV) 전용
    """
    lower_title = title.lower()
    lower_ctx = context_text.lower()
    combined_lower = f"{lower_title} {lower_ctx}"

    is_ckd_corp = match_ckd_affiliate(title)
    has_ckd_security = any(w in combined_lower for w in CKD_SECURITY_WORDS)

    # 1. 일반 언론 필터: 블랙리스트 우선 차단 + 기존 보안 컨텍스트 유지
    if not security_only:
        if is_blacklisted_corp_article(lower_title):
            return None
        has_security_context = any(w in combined_lower for w in GENERAL_SECURITY_WORDS)
        if not has_security_context and not (is_ckd_corp and has_ckd_security):
            return None

    # 2. 홍보·행사·인증 획득 여부 확인 (보안 전문지라면 '전체'에는 저장하되 필터 태그는 제외)
    is_promo = any(k in lower_title for k in PROMO_KEYWORDS)
    tags = []

    if not is_promo:
        # ① 종근당 그룹 (11개 계열사 + 보안이슈 한정)
        if is_ckd_corp and has_ckd_security:
            tags.append("종근당 그룹")

        # ② 단독·속보
        if BREAKING_RE.search(title):
            tags.append("단독·속보")

        # ③ 제약사
        if any(k in lower_title for k in PHARMA_KEYWORDS):
            tags.append("제약사")

        # ④ 랜섬웨어 (실제 사고만)
        if any(k in lower_title for k in RANSOM_KEYWORDS) and is_real_incident(lower_title, combined_lower):
            tags.append("랜섬웨어")

        # ⑤ 개인정보 유출 (제목 유출 또는 해킹 제목 + 요약문 개인정보 유출)
        has_leak_in_title = any(k in lower_title for k in LEAK_KEYWORDS)
        has_leak_in_summary = (
            any(k in lower_title for k in ("해킹", "침해", "침입", "비인가", "사이버 공격", "사이버공격"))
            and "개인정보" in lower_ctx
            and ("유출" in lower_ctx or "노출" in lower_ctx)
        )
        if (has_leak_in_title or has_leak_in_summary) and is_real_incident(lower_title, combined_lower):
            tags.append("개인정보 유출")

        # ⑥ 취약점·패치 (공식 출처인 KISA 보호나라 / KISA 취약점정보 / CISA KEV 전용)
        if source_name in OFFICIAL_VULN_SOURCES:
            tags.append("취약점·패치")

    return tags


def parse_rss_datetime(entry) -> datetime:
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
            .limit(1500)
            .execute()
        )
        return {normalize_title_key(row["title"]) for row in (res.data or [])}
    except Exception as e:
        print(f"[경고] 기존 제목 조회 실패: {e}")
        return set()


def get_existing_cisa_urls() -> set:
    urls = set()
    try:
        offset = 0
        while True:
            res = (
                supabase.table("articles")
                .select("url")
                .eq("source", "CISA KEV")
                .range(offset, offset + 999)
                .execute()
            )
            batch = res.data or []
            for row in batch:
                urls.add(row["url"])
            if len(batch) < 1000:
                break
            offset += 1000
    except Exception as e:
        print(f"[경고] 기존 CISA KEV 조회 실패: {e}")
    return urls


def fetch_cisa_kev(now: datetime, headers: dict, seen_urls: set) -> list:
    """미국 CISA KEV 공식 JSON 카탈로그 수집 (최초 실행 시 3년 치 자동 적재, 이후 신규만 추가)"""
    rows = []
    cutoff_dt = now - timedelta(days=KEEP_DAYS if KEEP_DAYS else 1095)
    existing_cisa_urls = get_existing_cisa_urls()

    try:
        resp = requests.get(CISA_KEV_URL, headers=headers, timeout=20)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
    except Exception as e:
        print(f"[경고] CISA KEV 수집 실패: {e}")
        return []

    for item in vulns:
        cve_id = (item.get("cveID") or "").strip()
        date_added = (item.get("dateAdded") or "").strip()
        if not cve_id or not date_added:
            continue

        try:
            pub_dt = datetime.strptime(date_added, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            continue

        if pub_dt < cutoff_dt:
            continue
        if pub_dt > now:
            pub_dt = now

        url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        if url in existing_cisa_urls or url in seen_urls:
            continue

        vendor = clean_text(item.get("vendorProject") or "")
        product = clean_text(item.get("product") or "")
        vuln_name = clean_text(item.get("vulnerabilityName") or "")
        ransom_use = (item.get("knownRansomwareCampaignUse") or "").strip().lower()

        if vendor and product and product.lower().startswith(vendor.lower()):
            target = product
        else:
            target = f"{vendor} {product}".strip()

        title = f"[{cve_id}] {target} - {vuln_name}" if target else f"[{cve_id}] {vuln_name}"
        if ransom_use == "known":
            title += " (랜섬웨어 악용)"

        seen_urls.add(url)
        rows.append({
            "title": title[:300],
            "url": url,
            "source": "CISA KEV",
            "category": "취약점·패치",
            "tags": ["취약점·패치"],
            "published_at": pub_dt.isoformat(),
        })

    print(f"[CISA KEV] 신규 {len(rows)}건 확보")
    return rows


def run():
    now = datetime.now(timezone.utc)
    cutoff_dt = now - timedelta(days=MAX_AGE_DAYS)
    existing_title_keys = get_recent_title_keys((now - timedelta(days=MAX_AGE_DAYS + 3)).isoformat())

    rows = []
    skipped = 0
    seen_urls = set()
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "ko-KR,ko;q=0.9",
    }

    # 1. 미국 CISA KEV 공식 피드 수집
    cisa_rows = fetch_cisa_kev(now, headers, seen_urls)
    rows.extend(cisa_rows)

    # 2. 국내 공식 직통 RSS 24곳 수집
    for feed_cfg in FEEDS:
        try:
            resp = requests.get(feed_cfg["url"], headers=headers, timeout=15)
            resp.raise_for_status()
            parsed = feedparser.parse(resp.content)
        except Exception as e:
            print(f"[경고] {feed_cfg['name']} RSS 실패: {e}")
            continue

        limit = 30 if feed_cfg["security_only"] else 80
        for entry in parsed.entries[:limit]:
            pub_dt = parse_rss_datetime(entry)
            if pub_dt < cutoff_dt:
                continue
            if pub_dt > now + timedelta(minutes=10):
                pub_dt = now

            title = clean_text(entry.get("title", ""))
            summary = clean_text(entry.get("summary") or entry.get("description") or "")
            url = normalize_url(entry.get("link") or "")
            if not title or not url:
                continue

            source_name = feed_cfg["name"]
            tags = evaluate_article(title, source_name, feed_cfg["security_only"], context_text=summary)
            if tags is None:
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
                "category": tags[0] if tags else "보안 뉴스",
                "tags": tags,
                "published_at": pub_dt.isoformat(),
            })

    # 3. Bing 뉴스 검색 RSS (일반 보안이슈 + 종근당 그룹 11개 계열사 보안이슈)
    bing_added = 0
    for q in BING_QUERIES:
        try:
            resp = requests.get(
                "https://www.bing.com/news/search",
                params={"q": q, "format": "rss", "mkt": "ko-KR", "setlang": "ko-KR"},
                headers=headers,
                timeout=15,
            )
            resp.raise_for_status()
            parsed = feedparser.parse(resp.content)
        except Exception as e:
            print(f"[경고] Bing 뉴스('{q}') 실패: {e}")
            continue

        for entry in parsed.entries[:30]:
            pub_dt = parse_rss_datetime(entry)
            if pub_dt < cutoff_dt:
                continue
            if pub_dt > now + timedelta(minutes=10):
                pub_dt = now

            title = clean_text(entry.get("title", ""))
            summary = clean_text(entry.get("summary") or entry.get("description") or "")
            url = normalize_url(entry.get("link") or "")
            if not title or not url:
                continue

            if any(bad in url.lower() for bad in ("fmkorea.com", "dcinside.com", "clien.net", "ruliweb.com", "ppomppu.co.kr")):
                continue

            fallback_source = clean_text(entry.get("news_source") or "")
            source_name = resolve_press_name(url, fallback=fallback_source)
            is_sec = source_name in ("데일리시큐", "보안뉴스")

            tags = evaluate_article(title, source_name, is_sec, context_text=summary)
            if tags is None:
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
                "category": tags[0] if tags else "보안 뉴스",
                "tags": tags,
                "published_at": pub_dt.isoformat(),
            })
            bing_added += 1

        time.sleep(0.4)

    print(f"[Bing RSS] 신규 {bing_added}건 확보")

    if rows:
        for i in range(0, len(rows), 200):
            supabase.table("articles").upsert(
                rows[i : i + 200], on_conflict="url", ignore_duplicates=True
            ).execute()
        print(f"[완료] 총 신규 기사 {len(rows)}건 저장 / 비보안 기사 {skipped}건 제외")
    else:
        print(f"[안내] 추가할 신규 기사 없음 (비보안 기사 {skipped}건 제외)")

    if KEEP_DAYS:
        expire_iso = (now - timedelta(days=KEEP_DAYS)).isoformat()
        supabase.table("articles").delete().lt("published_at", expire_iso).execute()
        print(f"[정리] {KEEP_DAYS}일 이전 기사 정리 완료")


if __name__ == "__main__":
    run()
