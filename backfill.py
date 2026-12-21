import os
import re
import html
import time
from datetime import datetime, timezone, timedelta
from urllib.parse import urljoin
import requests
from bs4 import BeautifulSoup
from supabase import create_client

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
supabase = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)

KST = timezone(timedelta(hours=9))
NOW_UTC = datetime.now(timezone.utc)
CUTOFF_UTC = NOW_UTC - timedelta(days=365 * 3)  # 최근 3년 기준
MAX_PAGES_NEWS = 700  # 매체당 최대 탐색 페이지 수 (무한 루프 방지)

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


def parse_korean_date(text: str):
    """'2026년 12월 21일 14:30' 또는 '2026.12.21 14:30' 형식의 날짜 추출"""
    patterns = [
        r"(20\d{2})년\s*(\d{1,2})월\s*(\d{1,2})일(?:\s*(\d{1,2}):(\d{2}))?",
        r"(20\d{2})[.\-/](\d{1,2})[.\-/](\d{1,2})(?:\s+(\d{1,2}):(\d{2}))?",
    ]
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            hh = int(m.group(4)) if m.group(4) else 9
            mm = int(m.group(5)) if m.group(5) else 0
            try:
                return datetime(y, mo, d, hh, mm, tzinfo=KST).astimezone(timezone.utc)
            except ValueError:
                continue
    return None


def find_date_near(tag):
    """링크 태그의 상위 요소에서 날짜 텍스트 탐색"""
    cur = tag
    for _ in range(4):
        cur = cur.parent
        if cur is None:
            break
        dt = parse_korean_date(cur.get_text(" ", strip=True))
        if dt:
            return dt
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
    """1. 안랩 ASEC 블로그 (공식 WordPress JSON API로 최근 3년 수집)"""
    print("=== [1/4] 안랩 ASEC 수집 시작 ===")
    total = 0
    batch = []

    for page in range(1, 50):
        try:
            resp = session.get(
                "https://asec.ahnlab.com/ko/wp-json/wp/v2/posts",
                params={"per_page": 100, "page": page},
                timeout=15,
            )
            if resp.status_code == 400:
                break
            resp.raise_for_status()
            posts = resp.json()
        except Exception as e:
            print(f"[경고] 안랩 ASEC {page}페이지 실패: {e}")
            break

        if not posts:
            break

        stop = False
        for item in posts:
            raw_date = item.get("date_gmt") or item.get("date") or ""
            try:
                pub_dt = datetime.fromisoformat(raw_date.replace("Z", "")).replace(tzinfo=timezone.utc)
            except Exception:
                continue

            if pub_dt < CUTOFF_UTC:
                stop = True
                continue

            title = clean_text((item.get("title") or {}).get("rendered", ""))
            url = (item.get("link") or "").strip()
            if not title or not url:
                continue

            batch.append({
                "title": title[:300],
                "url": url,
                "source": "안랩 ASEC",
                "category": classify(title, "안랩 ASEC"),
                "published_at": pub_dt.isoformat(),
            })

        total += save_batch(batch)
        batch = []
        print(f"[안랩 ASEC] {page}페이지 완료 (누적 {total}건)")
        if stop:
            break
        time.sleep(0.3)

    return total


def collect_dailysecu() -> int:
    """2. 데일리시큐 전체 기사 목록 직접 수집"""
    print("=== [2/4] 데일리시큐 수집 시작 ===")
    total = 0
    batch = []
    empty_streak = 0

    for page in range(1, MAX_PAGES_NEWS + 1):
        url = f"https://www.dailysecu.com/news/articleList.html?page={page}&view_type=sm"
        try:
            resp = session.get(url, timeout=15)
            resp.raise_for_status()
            soup = BeautifulSoup(decode_html(resp.content), "html.parser")
        except Exception as e:
            print(f"[경고] 데일리시큐 {page}페이지 실패: {e}")
            empty_streak += 1
            if empty_streak >= 3:
                break
            time.sleep(1)
            continue

        page_rows = []
        seen_idx = set()
        found_dates = []

        for a in soup.select('a[href*="articleView.html?idxno="]'):
            href = a.get("href") or ""
            m = re.search(r"idxno=(\d+)", href)
            if not m:
                continue
            idxno = m.group(1)
            if idxno in seen_idx:
                continue

            title = clean_text(a.get_text(" ", strip=True))
            if len(title) < 6:
                continue

            pub_dt = find_date_near(a)
            if not pub_dt:
                continue

            seen_idx.add(idxno)
            found_dates.append(pub_dt)

            if pub_dt < CUTOFF_UTC:
                continue

            article_url = f"https://www.dailysecu.com/news/articleView.html?idxno={idxno}"
            page_rows.append({
                "title": title[:300],
                "url": article_url,
                "source": "데일리시큐",
                "category": classify(title, "데일리시큐"),
                "published_at": pub_dt.isoformat(),
            })

        if not found_dates:
            empty_streak += 1
            if empty_streak >= 3:
                print(f"[데일리시큐] {page}페이지에서 더 이상 기사를 찾을 수 없어 종료합니다.")
                break
        else:
            empty_streak = 0

        batch.extend(page_rows)

        if page % 10 == 0:
            total += save_batch(batch)
            batch = []
            oldest_str = min(found_dates).strftime("%Y-%m-%d") if found_dates else "-"
            print(f"[데일리시큐] {page}페이지 완료 (누적 {total}건 / 현재 날짜 {oldest_str})")

        if found_dates and max(found_dates) < CUTOFF_UTC:
            print(f"[데일리시큐] 3년 이전 기사에 도달하여 종료합니다. ({page}페이지)")
            break

        time.sleep(0.35)

    total += save_batch(batch)
    print(f"[데일리시큐] 최종 완료: {total}건")
    return total


def collect_boannews() -> int:
    """3. 보안뉴스 전체 기사 목록 직접 수집"""
    print("=== [3/4] 보안뉴스 수집 시작 ===")
    total = 0
    batch = []
    empty_streak = 0

    for page in range(1, MAX_PAGES_NEWS + 1):
        url = f"https://www.boannews.com/media/t_list.asp?Page={page}"
        try:
            resp = session.get(url, timeout=15)
            resp.raise_for_status()
            soup = BeautifulSoup(decode_html(resp.content), "html.parser")
        except Exception as e:
            print(f"[경고] 보안뉴스 {page}페이지 실패: {e}")
            empty_streak += 1
            if empty_streak >= 3:
                break
            time.sleep(1)
            continue

        page_rows = []
        seen_idx = set()
        found_dates = []

        for a in soup.select('a[href*="view.asp?idx="]'):
            href = a.get("href") or ""
            m = re.search(r"idx=(\d+)", href)
            if not m:
                continue
            idx = m.group(1)
            if idx in seen_idx:
                continue

            title = clean_text(a.get_text(" ", strip=True))
            if len(title) < 6:
                continue

            pub_dt = find_date_near(a)
            if not pub_dt:
                continue

            seen_idx.add(idx)
            found_dates.append(pub_dt)

            if pub_dt < CUTOFF_UTC:
                continue

            article_url = f"https://www.boannews.com/media/view.asp?idx={idx}"
            page_rows.append({
                "title": title[:300],
                "url": article_url,
                "source": "보안뉴스",
                "category": classify(title, "보안뉴스"),
                "published_at": pub_dt.isoformat(),
            })

        if not found_dates:
            empty_streak += 1
            if empty_streak >= 3:
                print(f"[보안뉴스] {page}페이지에서 더 이상 기사를 찾을 수 없어 종료합니다.")
                break
        else:
            empty_streak = 0

        batch.extend(page_rows)

        if page % 10 == 0:
            total += save_batch(batch)
            batch = []
            oldest_str = min(found_dates).strftime("%Y-%m-%d") if found_dates else "-"
            print(f"[보안뉴스] {page}페이지 완료 (누적 {total}건 / 현재 날짜 {oldest_str})")

        if found_dates and max(found_dates) < CUTOFF_UTC:
            print(f"[보안뉴스] 3년 이전 기사에 도달하여 종료합니다. ({page}페이지)")
            break

        time.sleep(0.35)

    total += save_batch(batch)
    print(f"[보안뉴스] 최종 완료: {total}건")
    return total


def collect_kisa() -> int:
    """4. KISA 보호나라 보안공지 직접 수집"""
    print("=== [4/4] KISA 보호나라 수집 시작 ===")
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

            pub_dt = parse_korean_date(tr.get_text(" ", strip=True))
            if not pub_dt:
                continue

            found_dates.append(pub_dt)
            if pub_dt < CUTOFF_UTC:
                continue

            full_url = urljoin("https://www.boho.or.kr", href)
            page_rows.append({
                "title": title[:300],
                "url": full_url,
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
            print(f"[KISA 보호나라] {page}페이지 완료 (누적 {total}건)")

        if max(found_dates) < CUTOFF_UTC:
            break

        time.sleep(0.35)

    total += save_batch(batch)
    print(f"[KISA 보호나라] 최종 완료: {total}건")
    return total


def run():
    grand_total = 0
    grand_total += collect_asec()
    grand_total += collect_dailysecu()
    grand_total += collect_boannews()
    grand_total += collect_kisa()
    print(f"[최종 완료] 국내 보안 사이트 3년 치 과거 기사 총 {grand_total}건 적재 완료!")


if __name__ == "__main__":
    run()
