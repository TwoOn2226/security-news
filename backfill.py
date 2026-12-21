import os
import re
import html
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin
import requests
from bs4 import BeautifulSoup
from supabase import create_client

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)

KST = timezone(timedelta(hours=9))
NOW_UTC = datetime.now(timezone.utc)
NOW_KST = NOW_UTC.astimezone(KST)
CUTOFF_UTC = NOW_UTC - timedelta(days=365 * 3)  # 최근 3년 기준
MAX_PAGES_NEWS = 1500  # 매체당 최대 탐색 페이지 수 (약 3만 건 커버)

# 이미 1,316건 수집 완료된 KISA는 건너뜀 (다시 수집하려면 True로 변경)
RUN_KISA = False

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8",
}

CATEGORY_RULES = [
    ("개인정보 유출", ["개인정보", "유출", "피싱", "스미싱"]),
    ("취약점", ["취약점", "제로데이", "cve", "kev", "패치", "rce", "보안 업데이트"]),
    ("해킹", ["해킹", "랜섬웨어", "침해", "악성코드", "북한", "apt", "디도스", "사이버 공격"]),
]

session = requests.Session()
session.headers.update(HEADERS)


def clean_text(raw: str) -> str:
    text = re.sub(r"<[^>]+>", "", raw or "")
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def classify(title: str, source_name: str = "") -> str:
    if source_name == "KISA 취약점정보":
        return "취약점"
    lower = title.lower()
    for category, keywords in CATEGORY_RULES:
        if any(k in lower for k in keywords):
            return category
    return "보안 뉴스"


def decode_html(content: bytes) -> str:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("cp949", errors="replace")


def parse_date_text(text: str):
    """YYYY-MM-DD, YYYY.MM.DD, YYYY년 M월 D일, 그리고 올해 기사 표기인 MM-DD HH:MM 모두 추출"""
    if not text:
        return None

    # 1. 연도 4자리가 포함된 형식 (2025-12-31 15:20 / 2025.12.31 / 2025년 12월 31일)
    full_patterns = [
        r"(20\d{2})[.\-/](\d{1,2})[.\-/](\d{1,2})(?:\s+(\d{1,2}):(\d{2}))?",
        r"(20\d{2})년\s*(\d{1,2})월\s*(\d{1,2})일(?:\s*(\d{1,2}):(\d{2}))?",
    ]
    for pat in full_patterns:
        m = re.search(pat, text)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            hh = int(m.group(4)) if m.group(4) else 9
            mm = int(m.group(5)) if m.group(5) else 0
            try:
                return datetime(y, mo, d, hh, mm, tzinfo=KST).astimezone(timezone.utc)
            except ValueError:
                continue

    # 2. 연도 없이 'MM-DD HH:MM' 또는 'MM.DD HH:MM' 형식 (데일리시큐/보안뉴스 올해 기사 표기)
    m_short = re.search(r"(?<![\d.\-/])(\d{2})[.\-](\d{2})\s+(\d{1,2}):(\d{2})(?!\d)", text)
    if m_short:
        mo, d = int(m_short.group(1)), int(m_short.group(2))
        hh, mm = int(m_short.group(3)), int(m_short.group(4))
        y = NOW_KST.year
        try:
            dt_kst = datetime(y, mo, d, hh, mm, tzinfo=KST)
            if dt_kst > NOW_KST + timedelta(days=2):
                dt_kst = datetime(y - 1, mo, d, hh, mm, tzinfo=KST)
            return dt_kst.astimezone(timezone.utc)
        except ValueError:
            pass

    return None


def save_batch(rows: list) -> int:
    if not rows:
        return 0
    unique = list({r["url"]: r for r in rows}.values())
    saved = 0
    for i in range(0, len(unique), 200):
        chunk = unique[i : i + 200]
        try:
            supabase.table("articles").upsert(
                chunk, on_conflict="url", ignore_duplicates=True
            ).execute()
            saved += len(chunk)
        except Exception as e:
            print(f"[경고] DB 저장 중 오류: {e}")
    return saved


def collect_asec() -> int:
    """1. 안랩 ASEC: RSS 페이지네이션 우선 시도, 미지원 시 블로그 HTML 목록 자동 전환"""
    print("=== [1/3] 안랩 ASEC 수집 시작 ===")
    total = 0
    seen_urls = set()
    batch = []

    # 방법 A: 워드프레스 RSS 페이지네이션 (/ko/feed/?paged=N)
    for page in range(1, 200):
        url = f"https://asec.ahnlab.com/ko/feed/?paged={page}"
        try:
            resp = session.get(url, timeout=15)
            if resp.status_code == 404:
                break
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
        except Exception as e:
            print(f"[안랩 ASEC] RSS {page}페이지 종료/실패: {e}")
            break

        items = root.findall(".//item")
        if not items:
            break

        new_in_page = 0
        stop = False
        for item in items:
            title = clean_text(item.findtext("title") or "")
            link = (item.findtext("link") or "").strip()
            pub_raw = (item.findtext("pubDate") or "").strip()
            if not title or not link or link in seen_urls:
                continue

            try:
                pub_dt = parsedate_to_datetime(pub_raw)
                if pub_dt.tzinfo is None:
                    pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                else:
                    pub_dt = pub_dt.astimezone(timezone.utc)
            except Exception:
                continue

            seen_urls.add(link)
            new_in_page += 1

            if pub_dt < CUTOFF_UTC:
                stop = True
                continue

            batch.append({
                "title": title[:300],
                "url": link,
                "source": "안랩 ASEC",
                "category": classify(title, "안랩 ASEC"),
                "published_at": pub_dt.isoformat(),
            })

        if page % 10 == 0 or stop or new_in_page == 0:
            total += save_batch(batch)
            batch = []
            print(f"[안랩 ASEC] RSS {page}페이지 완료 (누적 {total}건)")

        if stop or new_in_page == 0:
            break
        time.sleep(0.3)

    total += save_batch(batch)
    batch = []

    # 방법 B: 만약 RSS 페이지네이션이 1페이지만 주고 막혔다면 HTML 목록(/ko/page/N/)으로 보완
    if total < 30:
        print("[안랩 ASEC] HTML 목록 방식으로 전환합니다...")
        for page in range(1, 150):
            url = "https://asec.ahnlab.com/ko/" if page == 1 else f"https://asec.ahnlab.com/ko/page/{page}/"
            try:
                resp = session.get(url, timeout=15)
                if resp.status_code == 404:
                    break
                resp.raise_for_status()
                soup = BeautifulSoup(decode_html(resp.content), "html.parser")
            except Exception as e:
                print(f"[안랩 ASEC] HTML {page}페이지 실패: {e}")
                break

            articles = soup.select("article")
            if not articles:
                break

            found_dates = []
            for art in articles:
                a = art.select_one("h2 a, h3 a, .entry-title a")
                if not a:
                    continue
                title = clean_text(a.get_text(" ", strip=True))
                link = (a.get("href") or "").strip()
                if not title or not link or link in seen_urls:
                    continue

                pub_dt = None
                time_tag = art.select_one("time[datetime]")
                if time_tag and time_tag.get("datetime"):
                    try:
                        pub_dt = datetime.fromisoformat(time_tag["datetime"].replace("Z", "+00:00")).astimezone(timezone.utc)
                    except Exception:
                        pub_dt = None
                if not pub_dt:
                    meta_text = art.get_text(" ", strip=True).replace(title, "")
                    pub_dt = parse_date_text(meta_text)
                if not pub_dt:
                    continue

                seen_urls.add(link)
                found_dates.append(pub_dt)
                if pub_dt < CUTOFF_UTC:
                    continue

                batch.append({
                    "title": title[:300],
                    "url": link,
                    "source": "안랩 ASEC",
                    "category": classify(title, "안랩 ASEC"),
                    "published_at": pub_dt.isoformat(),
                })

            if page % 10 == 0:
                total += save_batch(batch)
                batch = []
                print(f"[안랩 ASEC] HTML {page}페이지 완료 (누적 {total}건)")

            if not found_dates or max(found_dates) < CUTOFF_UTC:
                break
            time.sleep(0.3)

        total += save_batch(batch)

    print(f"[안랩 ASEC] 최종 완료: {total}건")
    return total


def extract_ndsoft_articles(soup: BeautifulSoup, source_name: str, base_url: str, global_seen: set):
    """데일리시큐·보안뉴스 공통 NDSoft 기사 목록 파싱"""
    rows = []
    found_dates = []

    # 1차: 표준 리스트 항목(li) 단위로 정확히 파싱
    items = soup.select("#section-list li, ul.type2 > li, .article-list li")
    for li in items:
        a = li.select_one("h4.titles a, h2.titles a, .titles a, h4 a, h2 a")
        if not a:
            for cand in li.select('a[href*="articleView.html?idxno="]'):
                if len(clean_text(cand.get_text(" ", strip=True))) >= 6:
                    a = cand
                    break
        if not a:
            continue

        href = a.get("href") or ""
        m = re.search(r"idxno=(\d+)", href)
        if not m:
            continue
        idxno = m.group(1)
        if idxno in global_seen:
            continue

        title = clean_text(a.get_text(" ", strip=True))
        if len(title) < 5:
            continue

        # 날짜는 byline/em 영역을 최우선 탐색 (기사 제목 속 날짜 오인식 방지)
        pub_dt = None
        for meta in li.select(".byline, .dated, em.info, em"):
            pub_dt = parse_date_text(meta.get_text(" ", strip=True))
            if pub_dt:
                break
        if not pub_dt:
            fallback_text = li.get_text(" ", strip=True).replace(title, "")
            pub_dt = parse_date_text(fallback_text)
        if not pub_dt:
            continue

        global_seen.add(idxno)
        found_dates.append(pub_dt)
        if pub_dt < CUTOFF_UTC:
            continue

        rows.append({
            "title": title[:300],
            "url": f"{base_url}/news/articleView.html?idxno={idxno}",
            "source": source_name,
            "category": classify(title, source_name),
            "published_at": pub_dt.isoformat(),
        })

    # 2차: 만약 li 구조가 달라 0건이면 전체 a 태그 기반 보조 파싱
    if not found_dates:
        for a in soup.select('a[href*="articleView.html?idxno="]'):
            href = a.get("href") or ""
            m = re.search(r"idxno=(\d+)", href)
            if not m:
                continue
            idxno = m.group(1)
            if idxno in global_seen:
                continue

            title = clean_text(a.get_text(" ", strip=True))
            if len(title) < 6:
                continue

            pub_dt = None
            cur = a
            for _ in range(3):
                cur = cur.parent
                if cur is None:
                    break
                text_wo_title = cur.get_text(" ", strip=True).replace(title, "")
                pub_dt = parse_date_text(text_wo_title)
                if pub_dt:
                    break
            if not pub_dt:
                continue

            global_seen.add(idxno)
            found_dates.append(pub_dt)
            if pub_dt < CUTOFF_UTC:
                continue

            rows.append({
                "title": title[:300],
                "url": f"{base_url}/news/articleView.html?idxno={idxno}",
                "source": source_name,
                "category": classify(title, source_name),
                "published_at": pub_dt.isoformat(),
            })

    return rows, found_dates


def collect_ndsoft_site(source_name: str, base_url: str, step_label: str) -> int:
    """데일리시큐 / 보안뉴스 3년 치 직접 수집"""
    print(f"=== {step_label} {source_name} 수집 시작 ===")
    total = 0
    batch = []
    global_seen = set()
    empty_streak = 0

    for page in range(1, MAX_PAGES_NEWS + 1):
        url = f"{base_url}/news/articleList.html?page={page}&view_type=sm"
        try:
            resp = session.get(url, timeout=15)
            resp.raise_for_status()
            soup = BeautifulSoup(decode_html(resp.content), "html.parser")
        except Exception as e:
            print(f"[경고] {source_name} {page}페이지 요청 실패: {e}")
            empty_streak += 1
            if empty_streak >= 3:
                break
            time.sleep(1.5)
            continue

        page_rows, found_dates = extract_ndsoft_articles(soup, source_name, base_url, global_seen)

        if not found_dates:
            if page == 1:
                links_cnt = len(soup.select('a[href*="articleView.html"]'))
                print(f"[진단] {source_name} 1페이지 응답코드={resp.status_code}, 기사링크수={links_cnt}")
            empty_streak += 1
            if empty_streak >= 3:
                print(f"[{source_name}] {page}페이지에서 더 이상 기사가 없어 종료합니다.")
                break
        else:
            empty_streak = 0

        batch.extend(page_rows)

        if page % 10 == 0:
            total += save_batch(batch)
            batch = []
            oldest_str = min(found_dates).strftime("%Y-%m-%d") if found_dates else "-"
            print(f"[{source_name}] {page}페이지 완료 (누적 {total}건 / 현재 날짜 {oldest_str})")

        if found_dates and max(found_dates) < CUTOFF_UTC:
            print(f"[{source_name}] 3년 이전 기사에 도달하여 종료합니다. ({page}페이지)")
            break

        time.sleep(0.25)

    total += save_batch(batch)
    print(f"[{source_name}] 최종 완료: {total}건")
    return total


def collect_kisa() -> int:
    print("=== [추가] KISA 보호나라 수집 시작 ===")
    total = 0
    batch = []
    for page in range(1, 100):
        url = f"https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020&pageIndex={page}"
        try:
            resp = session.get(url, timeout=15)
            resp.raise_for_status()
            soup = BeautifulSoup(decode_html(resp.content), "html.parser")
        except Exception as e:
            print(f"[경고] KISA {page}페이지 실패: {e}")
            break

        found_dates = []
        page_rows = []
        for tr in soup.select("tbody tr"):
            a = tr.select_one('a[href*="view.do"]')
            if not a:
                continue
            title = clean_text(a.get_text(" ", strip=True))
            href = a.get("href") or ""
            if len(title) < 4 or not href:
                continue
            pub_dt = parse_date_text(tr.get_text(" ", strip=True).replace(title, ""))
            if not pub_dt:
                continue
            found_dates.append(pub_dt)
            if pub_dt < CUTOFF_UTC:
                continue
            page_rows.append({
                "title": title[:300],
                "url": urljoin("https://www.boho.or.kr", href),
                "source": "KISA 보호나라",
                "category": classify(title, "KISA 보호나라"),
                "published_at": pub_dt.isoformat(),
            })

        if not found_dates:
            break
        batch.extend(page_rows)
        if page % 10 == 0:
            total += save_batch(batch)
            batch = []
        if max(found_dates) < CUTOFF_UTC:
            break
        time.sleep(0.3)

    total += save_batch(batch)
    print(f"[KISA 보호나라] 최종 완료: {total}건")
    return total


def run():
    grand_total = 0
    grand_total += collect_asec()
    grand_total += collect_ndsoft_site("데일리시큐", "https://www.dailysecu.com", "[2/3]")
    grand_total += collect_ndsoft_site("보안뉴스", "https://www.boannews.com", "[3/3]")
    if RUN_KISA:
        grand_total += collect_kisa()
    print(f"[최종 완료] 3년 치 과거 기사 총 {grand_total}건 추가 적재 완료!")


if __name__ == "__main__":
    run()
