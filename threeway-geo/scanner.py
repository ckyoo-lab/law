# -*- coding: utf-8 -*-
"""
scanner.py
-----------
쓰리웨이 AI 노출 진단 엔진.

홈페이지 URL 하나를 입력받아
  - GEO (Generative Engine Optimization) : AI가 이 사이트를 "읽고 학습"할 수 있는가
  - SEO (Search Engine Optimization)      : 검색엔진 기본기가 되어 있는가
  - AEO (Answer Engine Optimization)      : AI가 답변으로 바로 인용하기 좋은 구조인가
세 가지 점수(0~100)와 등급(A~D)을 계산한다.

v2: 각 점수는 "항목별 배점표"로 계산된다. 즉 GEO 점수 하나가 아니라
"HTTPS 적용 10/10", "AI 크롤러 허용 24/30" 처럼 항목마다 배점과 실제 감지값,
그리고 통과하지 못했을 때의 개선 방법(코드 포함)을 함께 반환한다.
이 items 리스트가 있어야 결과 페이지에서 "항목별 점수표", "우선순위 개선 액션",
"경영자용 요약" 등을 만들 수 있다.

실제로 대상 홈페이지에 HTTP 요청을 보내서 robots.txt, sitemap.xml, llms.txt,
HTML의 메타태그/구조화데이터/제목구조 등을 직접 읽어서 판정하는
"진짜" 진단 로직이다. (겉모습만 흉내낸 목업이 아님)
"""

import re
import time
import socket
import ipaddress
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# IPv6 외부 연결이 불안정한 서버(도커 컨테이너 등) 대응
# ---------------------------------------------------------------------------
# 일부 서버 환경은 IPv6 주소가 DNS에 응답은 되지만 실제로는 밖으로 나가는
# 경로(라우팅)가 없다. 이런 환경에서 requests가 우연히 IPv6 주소를 먼저
# 고르면 "Network is unreachable" 오류로 접속이 간헐적으로 실패한다(같은
# 사이트인데도 될 때와 안 될 때가 생김). 그래서 진단 요청은 항상 IPv4로만
# 나가도록 고정한다. 실제 서비스 대상은 거의 대부분 IPv4로도 정상 접속되는
# 일반 홈페이지이므로 진단 정확도에는 영향이 없다.
try:
    import urllib3.util.connection as _urllib3_conn

    def _allowed_gai_family():
        return socket.AF_INET

    _urllib3_conn.allowed_gai_family = _allowed_gai_family
except Exception:
    pass

# ---------------------------------------------------------------------------
# 공통 설정
# ---------------------------------------------------------------------------

REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 ThreewayGEO-Diagnostic/1.0"
    )
}

REQUEST_TIMEOUT = 8  # 초 단위. 응답이 느린 사이트 때문에 진단 전체가 멈추지 않도록.

# 최신 AI 서비스들이 실제로 사용하는 크롤러 User-Agent 목록.
# "counts": 점수에 직접 반영되는 핵심 봇인지(True), 참고용으로만 보여줄지(False).
AI_CRAWLERS = [
    ("GPTBot", "OpenAI", "ChatGPT 학습용 크롤러", True),
    ("ChatGPT-User", "OpenAI", "ChatGPT 브라우징(실시간 검색) 크롤러", True),
    ("OAI-SearchBot", "OpenAI", "ChatGPT 검색 기능용 크롤러", True),
    ("ClaudeBot", "Anthropic", "Claude 학습용 크롤러", True),
    ("anthropic-ai", "Anthropic", "Claude 관련 크롤러", True),
    ("PerplexityBot", "Perplexity", "Perplexity AI 검색용 크롤러", True),
    ("Google-Extended", "Google", "제미나이(Gemini)·AI 개요 학습용 크롤러", True),
    ("Applebot-Extended", "Apple", "Apple AI 기능용 크롤러", False),
    ("FacebookBot", "Meta", "Meta AI 관련 크롤러", False),
    ("meta-externalagent", "Meta", "Meta 외부 에이전트", False),
    ("CCBot", "Common Crawl", "다수 AI 모델의 학습 데이터 출처", True),
    ("Bytespider", "ByteDance", "틱톡/바이트댄스 AI 관련 크롤러", False),
    ("Amazonbot", "Amazon", "Amazon Alexa 관련 크롤러", False),
    ("cohere-ai", "Cohere", "Cohere AI 크롤러", False),
]
CORE_BOTS = [b[0] for b in AI_CRAWLERS if b[3]]
ALL_BOTS = [b[0] for b in AI_CRAWLERS]
BOT_INFO = {b[0]: {"vendor": b[1], "desc": b[2], "counts": b[3]} for b in AI_CRAWLERS}


def _is_public_host(hostname: str) -> bool:
    """SSRF(내부망 스캔 악용) 방지를 위해 private/loopback 대역은 차단한다."""
    # 도커 컨테이너 등 IPv6 외부 연결이 안 되는 환경에서는 AAAA(IPv6) 조회가
    # 걸리면서 전체 조회(getaddrinfo)가 실패로 처리되는 경우가 있다. 그래서
    # IPv4(A) 조회를 먼저 시도하고, 그게 실패할 때만(IPv6 전용 사이트 등)
    # 전체(AF_UNSPEC) 조회를 한 번 더 시도한다.
    infos = None
    for family in (socket.AF_INET, socket.AF_UNSPEC):
        try:
            infos = socket.getaddrinfo(hostname, None, family)
            break
        except socket.gaierror:
            continue
    if infos is None:
        return False
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return False
    return True


def normalize_url(raw_url: str) -> str:
    """사용자가 'example.com' 처럼 프로토콜 없이 입력해도 되도록 보정."""
    raw_url = raw_url.strip()
    if not raw_url:
        raise ValueError("URL이 비어 있습니다.")
    if not re.match(r"^https?://", raw_url, re.IGNORECASE):
        raw_url = "https://" + raw_url
    parsed = urlparse(raw_url)
    if not parsed.netloc:
        raise ValueError("올바른 웹사이트 주소가 아닙니다.")
    return raw_url


class ScanError(Exception):
    pass


def _item(key, label, detected, points, max_points, status, why="", fix="", source=""):
    """항목별 점수 하나를 표현하는 표준 딕셔너리.

    source: 이 항목의 판정 기준이 어디에 근거하는지 밝히는 출처 문구.
    (예: "Google Search Central 공식 가이드", "schema.org 표준", 각 AI사의
    공식 크롤러 문서 등) 고객사에 진단 결과를 제시할 때 "왜 이 기준으로
    평가했는지"를 객관적으로 설명하기 위해 반드시 채운다.
    """
    return {
        "key": key,
        "label": label,
        "detected": detected,
        "points": points,
        "max": max_points,
        "status": status,  # "pass" | "warn" | "fail"
        "why": why,
        "fix": fix,
        "source": source,
    }


# ---------------------------------------------------------------------------
# 개별 점검 항목들
# ---------------------------------------------------------------------------

def fetch_page(url: str):
    t0 = time.time()
    resp = requests.get(
        url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT, allow_redirects=True
    )
    resp_ms = round((time.time() - t0) * 1000)
    return resp, resp_ms


def fetch_page_with_fallback(url: str):
    """HTTPS로 접속을 시도하다 실패하면, 순수 HTTP로 한 번 더 시도한다.

    아직 SSL 인증서를 적용하지 않은 소규모 홈페이지들은 443 포트 자체가
    닫혀있거나(ConnectionError·ConnectTimeout), 인증서 문제로 TLS 핸드셰이크가
    실패하거나(SSLError), 서버가 TLS 요청 자체를 그냥 끊어버리는(이 역시
    ConnectionError로 나타남) 등 실패 형태가 다양하다. 이 중 어떤 경우든
    "그 주소로는 접속이 안 됐다"는 뜻이므로, HTTPS 시도가 이 셋 중 하나로
    실패하면 순수 HTTP로 한 번 더 시도한다.

    HTTPS 적용 여부는 이후 https_ok 판정에서 이미 감점 항목으로 반영되므로,
    여기서는 그냥 HTTP로 접속해 나머지 GEO/SEO/AEO 항목은 정상적으로 진단할
    수 있게 한다.
    """
    try:
        return fetch_page(url)
    except (
        requests.exceptions.SSLError,
        requests.exceptions.ConnectionError,
        requests.exceptions.ConnectTimeout,
    ):
        if url.lower().startswith("https://"):
            http_url = "http://" + url[len("https://"):]
            return fetch_page(http_url)
        raise


_ENCODING_ALIASES = {
    "ks-c-5601-1987": "cp949",
    "ksc5601": "cp949",
    "ksc-5601": "cp949",
    "x-windows-949": "cp949",
    "ms949": "cp949",
    "iso-8859-1": None,  # requests의 기본 폴백 인코딩 — 실제 한글 사이트일 확률이 높아 후보에서 제외
}


def decode_html(resp) -> str:
    """
    응답 바이트를 최대한 정확한 인코딩으로 디코딩한다.

    구형 홈페이지(특히 EUC-KR/CP949로 만든 국내 사이트)는 Content-Type 헤더에
    charset을 명시하지 않는 경우가 많다. 이때 requests는 RFC 2616 기본값인
    ISO-8859-1로 잘못 디코딩해서 한글이 다 깨진 문자열(예: "ì¹´í ˜")을 돌려준다.
    그래서 resp.text를 그대로 쓰지 않고, 아래 순서로 인코딩을 직접 추정한다.
      1) HTML <meta charset> / <meta http-equiv="Content-Type"> 태그에 명시된 값
      2) HTTP 헤더 Content-Type의 charset 값
      3) requests(charset-normalizer)가 바이트를 분석해 추정한 apparent_encoding
      4) 최종 폴백으로 UTF-8 (그래도 깨지는 바이트는 손실 없이 대체 문자로 표시)
    """
    raw = resp.content
    head = raw[:4096]

    candidates = []

    meta_match = re.search(
        rb'<meta[^>]+charset=["\']?\s*([a-zA-Z0-9_\-]+)', head, re.IGNORECASE
    )
    if meta_match:
        candidates.append(meta_match.group(1).decode("ascii", "ignore"))

    ctype = resp.headers.get("Content-Type", "")
    ctype_match = re.search(r"charset=([a-zA-Z0-9_\-]+)", ctype, re.IGNORECASE)
    if ctype_match:
        candidates.append(ctype_match.group(1))

    if resp.apparent_encoding:
        candidates.append(resp.apparent_encoding)

    candidates.append("utf-8")

    tried = set()
    for enc in candidates:
        enc_norm = enc.strip().lower()
        mapped = _ENCODING_ALIASES.get(enc_norm, enc_norm)
        if mapped is None or mapped in tried:
            continue
        tried.add(mapped)
        try:
            return raw.decode(mapped)
        except (LookupError, UnicodeDecodeError):
            continue

    return raw.decode("utf-8", errors="replace")


def check_robots_txt(base_url: str):
    """robots.txt에서 AI 크롤러를 막고 있는지 확인."""
    result = {
        "exists": False,
        "blocked_bots": [],
        "allowed_bots": [],
        "raw_snippet": "",
    }
    robots_url = urljoin(base_url, "/robots.txt")
    try:
        resp = requests.get(robots_url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
    except requests.RequestException:
        return result

    if resp.status_code != 200 or not resp.text.strip():
        return result

    result["exists"] = True
    text = resp.text
    result["raw_snippet"] = text[:1500]

    lines = [l.strip() for l in text.splitlines()]
    blanket_disallow = False  # User-agent: * 에 Disallow: / 가 있는 경우

    blocks = []
    cur_block_agents = []
    cur_block_disallows = []
    for line in lines:
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if cur_block_disallows:
                blocks.append((cur_block_agents, cur_block_disallows))
                cur_block_agents = []
                cur_block_disallows = []
            cur_block_agents.append(value)
        elif key == "disallow":
            cur_block_disallows.append(value)
    if cur_block_agents:
        blocks.append((cur_block_agents, cur_block_disallows))

    for agents, disallows in blocks:
        is_blanket_block = "/" in [d.strip() for d in disallows]
        for agent in agents:
            if agent == "*" and is_blanket_block:
                blanket_disallow = True

    for bot in ALL_BOTS:
        bot_lower = bot.lower()
        specifically_blocked = False
        specifically_allowed = False
        for agents, disallows in blocks:
            for agent in agents:
                if agent.lower() == bot_lower:
                    if "/" in [d.strip() for d in disallows]:
                        specifically_blocked = True
                    elif any(d.strip() == "" for d in disallows) or not disallows:
                        specifically_allowed = True
        if specifically_blocked:
            result["blocked_bots"].append(bot)
        elif specifically_allowed:
            result["allowed_bots"].append(bot)
        elif blanket_disallow:
            result["blocked_bots"].append(bot)
        else:
            result["allowed_bots"].append(bot)

    return result


def check_sitemap(base_url: str):
    for path in ("/sitemap.xml", "/sitemap_index.xml"):
        try:
            resp = requests.get(
                urljoin(base_url, path), headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT
            )
            if resp.status_code == 200 and (
                "<urlset" in resp.text or "<sitemapindex" in resp.text
            ):
                return {"exists": True, "path": path}
        except requests.RequestException:
            continue
    return {"exists": False, "path": None}


def check_llms_txt(base_url: str):
    """llms.txt: AI가 사이트를 빠르게 이해하도록 돕는 신생 표준 파일."""
    try:
        resp = requests.get(
            urljoin(base_url, "/llms.txt"), headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT
        )
        if resp.status_code == 200 and resp.text.strip():
            return {"exists": True}
    except requests.RequestException:
        pass
    return {"exists": False}


def analyze_html(html: str, base_url: str):
    soup = BeautifulSoup(html, "lxml")
    data = {}

    # 텍스트 추출 전용 사본 (원본 soup는 JSON-LD 탐색을 위해 그대로 둔다)
    text_soup = BeautifulSoup(html, "lxml")
    for tag in text_soup(["script", "style", "noscript"]):
        tag.decompose()
    visible_text = text_soup.get_text(separator=" ", strip=True)
    text_len = len(visible_text)
    html_len = max(len(html), 1)
    data["text_length"] = text_len
    data["text_to_html_ratio"] = round(text_len / html_len, 4)

    title_tag = soup.find("title")
    data["title"] = title_tag.get_text(strip=True) if title_tag else ""

    desc_tag = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
    data["meta_description"] = desc_tag.get("content", "").strip() if desc_tag else ""

    viewport_tag = soup.find("meta", attrs={"name": re.compile("^viewport$", re.I)})
    data["has_viewport"] = viewport_tag is not None

    canonical_tag = soup.find("link", attrs={"rel": re.compile("canonical", re.I)})
    data["has_canonical"] = canonical_tag is not None
    data["canonical_href"] = canonical_tag.get("href", "") if canonical_tag else ""

    charset_tag = soup.find("meta", attrs={"charset": True})
    if charset_tag:
        data["charset"] = charset_tag.get("charset", "")
    else:
        # <meta charset="..."> 대신 구형 <meta http-equiv="Content-Type" content="...charset=..."> 방식을 쓰는 사이트도 인식
        http_equiv_tag = soup.find(
            "meta", attrs={"http-equiv": re.compile("^content-type$", re.I)}
        )
        content_val = http_equiv_tag.get("content", "") if http_equiv_tag else ""
        cs_match = re.search(r"charset=([a-zA-Z0-9_\-]+)", content_val, re.IGNORECASE)
        data["charset"] = cs_match.group(1) if cs_match else ""

    og_title = soup.find("meta", attrs={"property": "og:title"})
    og_desc = soup.find("meta", attrs={"property": "og:description"})
    og_image = soup.find("meta", attrs={"property": "og:image"})
    data["has_og_title"] = og_title is not None
    data["has_og_desc"] = og_desc is not None
    data["has_og_image"] = og_image is not None
    data["og_count"] = sum([data["has_og_title"], data["has_og_desc"], data["has_og_image"]])

    h1_list = soup.find_all("h1")
    h2_list = soup.find_all("h2")
    h3_list = soup.find_all("h3")
    data["h1_count"] = len(h1_list)
    data["h2_count"] = len(h2_list)
    data["h3_count"] = len(h3_list)

    question_markers = ("?", "？", "무엇", "어떻게", "왜", "어디", "언제", "얼마", "누가")
    q_headings = []
    for h in h2_list + h3_list:
        txt = h.get_text(strip=True)
        if txt and any(m in txt for m in question_markers):
            q_headings.append(txt)
    data["question_heading_count"] = len(q_headings)
    data["question_heading_samples"] = q_headings[:5]

    jsonld_scripts = soup.find_all("script", attrs={"type": "application/ld+json"})
    schema_types = []
    has_faq_schema = False
    for script in jsonld_scripts:
        content = script.string or script.get_text() or ""
        types_found = re.findall(r'"@type"\s*:\s*"([A-Za-z]+)"', content)
        schema_types.extend(types_found)
        if any(t.lower() == "faqpage" for t in types_found):
            has_faq_schema = True
    data["jsonld_count"] = len(jsonld_scripts)
    data["schema_types"] = list(dict.fromkeys(schema_types))
    data["has_faq_schema"] = has_faq_schema

    images = soup.find_all("img")
    if images:
        with_alt = sum(1 for img in images if img.get("alt", "").strip())
        data["image_alt_ratio"] = round(with_alt / len(images), 2)
    else:
        data["image_alt_ratio"] = 1.0
    data["image_count"] = len(images)

    data["table_count"] = len(soup.find_all("table"))
    data["list_count"] = len(soup.find_all(["ul", "ol"]))

    return data


# ---------------------------------------------------------------------------
# 점수 계산 (항목별 배점표)
# ---------------------------------------------------------------------------

def _clamp(value, lo=0, hi=100):
    return max(lo, min(hi, value))


def score_geo(https_ok, robots, sitemap, llms, page_data):
    """GEO 100점 = HTTPS10 + robots10 + AI크롤러허용30 + sitemap10 + 실텍스트15 + 구조화데이터15 + llms.txt10"""
    items = []

    items.append(_item(
        "https", "HTTPS 적용", "적용" if https_ok else "미적용",
        10 if https_ok else 0, 10, "pass" if https_ok else "fail",
        why="비보안(HTTP) 사이트는 일부 AI 크롤러가 낮게 평가하거나 접근을 꺼립니다.",
        fix="호스팅사·Let's Encrypt 등을 통해 무료 SSL 인증서를 적용하세요.",
        source="Google Search Central 공식 가이드 — HTTPS를 랭킹 신호로 사용",
    ))

    items.append(_item(
        "robots", "robots.txt 존재", "있음" if robots["exists"] else "없음",
        10 if robots["exists"] else 0, 10, "pass" if robots["exists"] else "fail",
        why="robots.txt가 없으면 AI 크롤러가 접근 규칙을 확인할 방법이 없습니다.",
        fix="사이트 루트(/robots.txt)에 아래처럼 기본 파일을 만드세요.\n\nUser-agent: *\nAllow: /\nSitemap: https://내도메인/sitemap.xml",
        source="robots.txt 국제표준 RFC 9309",
    ))

    total_bots = len(CORE_BOTS)
    allowed = len([b for b in robots["allowed_bots"] if b in CORE_BOTS]) if robots["exists"] else total_bots
    blocked = [b for b in robots["blocked_bots"] if b in CORE_BOTS]
    bot_points = round(30 * (allowed / total_bots)) if total_bots else 0
    bot_source = "OpenAI(GPTBot)·Anthropic(ClaudeBot)·Perplexity(PerplexityBot) 등 각 AI사 공식 크롤러 문서"
    if blocked:
        names = ", ".join(blocked[:6])
        items.append(_item(
            "ai_bots", "AI 크롤러 허용", f"{len(blocked)}개 차단됨 ({names})",
            bot_points, 30, "fail",
            why="차단된 크롤러의 AI는 이 사이트 콘텐츠를 학습하거나 답변에 인용할 수 없습니다.",
            fix="robots.txt에서 해당 User-agent의 Disallow 규칙을 지우거나 Allow: / 로 바꾸세요.\n\nUser-agent: GPTBot\nAllow: /",
            source=bot_source,
        ))
    else:
        items.append(_item(
            "ai_bots", "AI 크롤러 허용", "주요 AI 봇 전부 허용",
            bot_points, 30, "pass",
            why="GPTBot·ClaudeBot·PerplexityBot 등 핵심 크롤러가 모두 접근 가능합니다.",
            source=bot_source,
        ))

    items.append(_item(
        "sitemap", "sitemap.xml", sitemap["path"] or "없음",
        10 if sitemap["exists"] else 0, 10, "pass" if sitemap["exists"] else "fail",
        why="sitemap.xml이 없으면 크롤러가 전체 페이지 구조를 파악하기 어렵습니다.",
        fix="사이트맵을 생성해 /sitemap.xml 경로에 올리고 robots.txt에도 위치를 명시하세요.",
        source="sitemaps.org 국제표준 / Google Search Central 사이트맵 가이드",
    ))

    text_len = page_data["text_length"]
    ratio = page_data["text_to_html_ratio"]
    text_source = "Google Search Central — 자바스크립트 렌더링 콘텐츠 색인 가이드"
    if text_len < 200:
        items.append(_item(
            "text_content", "실제 텍스트 콘텐츠", f"{text_len}자 (매우 적음)",
            0, 15, "fail",
            why="콘텐츠가 자바스크립트로만 렌더링되면 AI가 내용을 전혀 읽지 못할 수 있습니다.",
            fix="핵심 텍스트(회사소개, 서비스 설명 등)는 서버에서 렌더링되는 순수 HTML 안에 반드시 포함하세요 (SSR 또는 정적 콘텐츠).",
            source=text_source,
        ))
    elif ratio < 0.05:
        items.append(_item(
            "text_content", "실제 텍스트 콘텐츠", f"{text_len}자 (비율 {ratio*100:.1f}%)",
            8, 15, "warn",
            why="코드량 대비 실제 읽을 텍스트가 적은 편입니다.",
            fix="이미지·아이콘 대신 설명 텍스트를 늘리고, 불필요한 스크립트를 정리하세요.",
            source=text_source,
        ))
    else:
        items.append(_item(
            "text_content", "실제 텍스트 콘텐츠", f"{text_len}자 (비율 {ratio*100:.1f}%)",
            15, 15, "pass",
            why="AI가 읽을 수 있는 실제 텍스트 콘텐츠가 충분합니다.",
            source=text_source,
        ))

    schema_source = "schema.org 공식 어휘(vocabulary) 표준"
    if page_data["jsonld_count"] > 0:
        types = ", ".join(page_data["schema_types"][:5]) or "타입 미상"
        items.append(_item(
            "schema_geo", "구조화 데이터(JSON-LD)", f"{page_data['jsonld_count']}개: {types}",
            15, 15, "pass",
            why="구조화 데이터가 있으면 AI가 회사 정보를 기계적으로 정확히 이해합니다.",
            source=schema_source,
        ))
    else:
        items.append(_item(
            "schema_geo", "구조화 데이터(JSON-LD)", "없음",
            0, 15, "fail",
            why="구조화 데이터가 없으면 AI가 회사명·주소·서비스 등을 텍스트에서 추측해야 합니다.",
            fix='<script type="application/ld+json">\n{"@context":"https://schema.org","@type":"Organization","name":"회사명","url":"https://내도메인"}\n</script>',
            source=schema_source,
        ))

    llms_source = "llms.txt 제안 표준 (llmstxt.org)"
    if llms["exists"]:
        items.append(_item(
            "llms_txt", "llms.txt", "있음",
            10, 10, "pass",
            why="llms.txt는 LLM을 위한 사이트 요약본으로, AI가 빠르고 정확하게 브랜드를 파악하게 돕습니다.",
            source=llms_source,
        ))
    else:
        items.append(_item(
            "llms_txt", "llms.txt", "없음",
            0, 10, "fail",
            why="아직 널리 쓰이진 않지만, 점점 더 많은 AI 서비스가 참고하는 신생 표준입니다.",
            fix="사이트 루트(/llms.txt)에 아래 형식으로 파일을 올리세요.\n\n# 회사명\n\n> 한 줄 브랜드 소개\n\n## 핵심 페이지\n- [서비스 소개](/service)\n- [문의](/contact)",
            source=llms_source,
        ))

    score = _clamp(sum(i["points"] for i in items))
    return score, items


def score_seo(https_ok, page_data, sitemap, resp_ms):
    """SEO 100점 = 메타설명14 + title12 + H1 8 + canonical8 + 이미지alt10 + OG9 + HTTPS11 + 모바일11 + 사이트맵7 + 응답속도10"""
    items = []

    desc = page_data["meta_description"]
    meta_source = "Google Search Central — 메타 설명(스니펫) 작성 가이드"
    if desc and 50 <= len(desc) <= 160:
        items.append(_item("meta_desc", "메타 설명", f"{len(desc)}자", 14, 14, "pass",
                            why="검색 결과·AI 요약에 노출되는 핵심 소개 문구입니다.", source=meta_source))
    elif desc:
        items.append(_item("meta_desc", "메타 설명", f"{len(desc)}자 (권장 50~160자)", 7, 14, "warn",
                            why="길이가 권장 범위를 벗어나면 검색결과에서 잘리거나 짧게 표시됩니다.",
                            fix="50~160자 사이로 핵심 소개 문구를 다듬으세요.", source=meta_source))
    else:
        items.append(_item("meta_desc", "메타 설명", "없음", 0, 14, "fail",
                            why="meta description이 없으면 AI·검색엔진이 임의로 본문 일부를 발췌해 보여줍니다.",
                            fix='<meta name="description" content="회사·서비스를 한두 문장으로 소개하는 50~160자 문구">',
                            source=meta_source))

    title = page_data["title"]
    title_source = "Google Search Central — 제목 링크(title link) 작성 가이드"
    if title and 10 <= len(title) <= 60:
        items.append(_item("title", "title 태그", f"{len(title)}자", 12, 12, "pass",
                            why="검색 결과 제목과 브라우저 탭에 그대로 노출됩니다.", source=title_source))
    elif title:
        items.append(_item("title", "title 태그", f"{len(title)}자 (권장 10~60자)", 6, 12, "warn",
                            fix="10~60자 사이로 핵심 키워드를 포함해 다듬으세요.", source=title_source))
    else:
        items.append(_item("title", "title 태그", "없음", 0, 12, "fail",
                            fix="<title>회사명 - 핵심 서비스 소개</title>", source=title_source))

    h1_source = "W3C HTML 표준 — 문서 개요(outline) 권장사항"
    if page_data["h1_count"] == 1:
        items.append(_item("h1", "H1 제목", "1개", 8, 8, "pass", source=h1_source))
    elif page_data["h1_count"] == 0:
        items.append(_item("h1", "H1 제목", "없음", 0, 8, "fail",
                            why="H1은 페이지의 핵심 주제를 알리는 가장 중요한 제목입니다.",
                            fix="페이지당 <h1>을 정확히 1개, 핵심 주제를 담아 넣으세요.", source=h1_source))
    else:
        items.append(_item("h1", "H1 제목", f"{page_data['h1_count']}개 (1개 권장)", 4, 8, "warn", source=h1_source))

    canonical_source = "Google Search Central — 표준(canonical) URL 통합 가이드"
    if page_data["has_canonical"]:
        items.append(_item("canonical", "canonical 태그", page_data["canonical_href"] or "있음", 8, 8, "pass", source=canonical_source))
    else:
        items.append(_item("canonical", "canonical 태그", "없음", 0, 8, "fail",
                            why="중복 콘텐츠로 판정되면 검색·AI 노출에 불리합니다.",
                            fix='<link rel="canonical" href="https://내도메인/현재페이지경로">', source=canonical_source))

    alt_source = "WCAG 2.1 성공기준 1.1.1(비텍스트 콘텐츠) — 웹 접근성 국제표준"
    if page_data["image_count"] == 0:
        items.append(_item("img_alt", "이미지 alt 속성", "이미지 없음", 10, 10, "pass", source=alt_source))
    elif page_data["image_alt_ratio"] >= 0.8:
        items.append(_item("img_alt", "이미지 alt 속성", f"{int(page_data['image_alt_ratio']*100)}% 채움", 10, 10, "pass", source=alt_source))
    else:
        pct = int(page_data["image_alt_ratio"] * 100)
        items.append(_item("img_alt", "이미지 alt 속성", f"{pct}% 채움", round(10 * page_data["image_alt_ratio"]), 10, "warn",
                            why="alt 속성은 시각장애인 스크린리더와 이미지 검색·AI 이해에 모두 쓰입니다.",
                            fix='<img src="..." alt="이미지 내용을 설명하는 짧은 문구">', source=alt_source))

    og_source = "Open Graph Protocol 공식 표준 (ogp.me)"
    if page_data["og_count"] >= 3:
        items.append(_item("og", "Open Graph 태그", "og:title·description·image 모두 있음", 9, 9, "pass", source=og_source))
    elif page_data["og_count"] >= 1:
        items.append(_item("og", "Open Graph 태그", f"{page_data['og_count']}/3개만 있음", 4, 9, "warn",
                            fix='<meta property="og:title" content="..."><meta property="og:description" content="..."><meta property="og:image" content="...">',
                            source=og_source))
    else:
        items.append(_item("og", "Open Graph 태그", "없음", 0, 9, "fail",
                            why="OG 태그가 없으면 카카오톡·SNS 공유 시 미리보기가 비어 보입니다.",
                            fix='<meta property="og:title" content="..."><meta property="og:description" content="..."><meta property="og:image" content="...">',
                            source=og_source))

    items.append(_item("https_seo", "HTTPS 적용", "적용" if https_ok else "미적용",
                        11 if https_ok else 0, 11, "pass" if https_ok else "fail",
                        source="Google Search Central 공식 가이드 — HTTPS를 랭킹 신호로 사용"))

    items.append(_item("mobile", "모바일 대응(viewport)", "적용" if page_data["has_viewport"] else "미적용",
                        11 if page_data["has_viewport"] else 0, 11, "pass" if page_data["has_viewport"] else "fail",
                        fix='<meta name="viewport" content="width=device-width, initial-scale=1">',
                        source="Google — 모바일 우선 색인(Mobile-First Indexing) 가이드"))

    items.append(_item("sitemap_seo", "사이트맵", sitemap["path"] or "없음",
                        7 if sitemap["exists"] else 0, 7, "pass" if sitemap["exists"] else "fail",
                        source="sitemaps.org 국제표준 / Google Search Central 사이트맵 가이드"))

    speed_source = "Google Core Web Vitals / PageSpeed Insights 기준"
    if resp_ms <= 500:
        items.append(_item("speed", "응답 속도", f"{resp_ms}ms", 10, 10, "pass", source=speed_source))
    elif resp_ms <= 1500:
        items.append(_item("speed", "응답 속도", f"{resp_ms}ms", 6, 10, "warn",
                            why="응답이 느리면 검색엔진 순위와 이탈률에 불리합니다.", source=speed_source))
    else:
        items.append(_item("speed", "응답 속도", f"{resp_ms}ms (느림)", 2, 10, "fail",
                            why="1.5초 이상 걸리는 응답은 사용자 이탈과 검색엔진 감점으로 이어집니다.",
                            fix="이미지 최적화, 캐시 적용, 서버/호스팅 성능 점검을 검토하세요.", source=speed_source))

    score = _clamp(sum(i["points"] for i in items))
    return score, items


def score_aeo(page_data):
    """AEO 100점 = FAQ스키마30 + 질문형소제목25 + 제목계층15 + 목록표구조15 + 구조화데이터15"""
    items = []

    faq_source = "schema.org FAQPage / Google 리치결과(Rich Results) 가이드"
    if page_data["has_faq_schema"]:
        items.append(_item("faq_schema", "FAQPage 스키마", "있음", 30, 30, "pass",
                            why="AI 답변의 대부분은 질문→답변 형태이므로, FAQPage가 있으면 그대로 인용 후보가 됩니다.",
                            source=faq_source))
    else:
        items.append(_item("faq_schema", "FAQPage 스키마", "없음", 0, 30, "fail",
                            why="FAQ 콘텐츠가 있어도 스키마가 없으면 AI가 '질문에 대한 답'으로 인식하지 못합니다.",
                            fix='<script type="application/ld+json">\n{"@context":"https://schema.org","@type":"FAQPage","mainEntity":[{"@type":"Question","name":"자주 묻는 질문","acceptedAnswer":{"@type":"Answer","text":"답변 내용"}}]}\n</script>',
                            source=faq_source))

    qc = page_data["question_heading_count"]
    q_source = "AEO(Answer Engine Optimization) 모범사례 — 질문-답변형 콘텐츠 구조"
    if qc >= 3:
        sample = ", ".join(page_data["question_heading_samples"][:2])
        items.append(_item("q_headings", "질문형 소제목", f"{qc}개 (예: {sample})", 25, 25, "pass", source=q_source))
    elif qc >= 1:
        items.append(_item("q_headings", "질문형 소제목", f"{qc}개 (3개 이상 권장)", 12, 25, "warn",
                            fix="자주 묻는 질문을 소제목(H2/H3)으로 만들고 바로 아래 짧은 답을 붙이세요.", source=q_source))
    else:
        items.append(_item("q_headings", "질문형 소제목", "없음", 0, 25, "fail",
                            why="질문형 소제목이 없으면 AI가 '바로 답할 단락'을 찾기 어렵습니다.",
                            fix="예: <h2>서비스 비용은 얼마인가요?</h2><p>...짧고 명확한 답변...</p>", source=q_source))

    heading_source = "W3C 웹 접근성 이니셔티브(WAI) — 제목 구조 가이드"
    if page_data["h1_count"] >= 1 and page_data["h2_count"] >= 2:
        items.append(_item("heading_hierarchy", "제목 계층(H1→H2)", f"H1 {page_data['h1_count']}개, H2 {page_data['h2_count']}개", 15, 15, "pass", source=heading_source))
    else:
        items.append(_item("heading_hierarchy", "제목 계층(H1→H2)", f"H1 {page_data['h1_count']}개, H2 {page_data['h2_count']}개", 5, 15, "warn",
                            fix="H1 아래 H2 소제목을 최소 2개 이상 체계적으로 구성하세요.", source=heading_source))

    structured_source = "구조화된 콘텐츠(목록·표)가 AI 요약/스니펫으로 추출되기 쉽다는 다수 GEO 사례 연구"
    if page_data["list_count"] >= 2 or page_data["table_count"] >= 1:
        items.append(_item("structured_content", "목록/표 구조", f"목록 {page_data['list_count']}개, 표 {page_data['table_count']}개", 15, 15, "pass", source=structured_source))
    else:
        items.append(_item("structured_content", "목록/표 구조", f"목록 {page_data['list_count']}개, 표 {page_data['table_count']}개", 5, 15, "warn",
                            fix="가격표·비교·절차 등은 <ul>/<table>로 구조화하면 AI가 추출하기 쉽습니다.", source=structured_source))

    schema_aeo_source = "schema.org 공식 어휘(vocabulary) 표준"
    if page_data["jsonld_count"] > 0:
        items.append(_item("schema_aeo", "구조화 데이터", "있음", 15, 15, "pass", source=schema_aeo_source))
    else:
        items.append(_item("schema_aeo", "구조화 데이터", "없음", 0, 15, "warn",
                            fix="Organization·WebSite 등 기본 스키마부터 추가하세요.", source=schema_aeo_source))

    score = _clamp(sum(i["points"] for i in items))
    return score, items


def grade_from_score(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 65:
        return "B"
    if score >= 40:
        return "C"
    return "D"


# ---------------------------------------------------------------------------
# 메인 진입점
# ---------------------------------------------------------------------------

def run_diagnosis(raw_url: str) -> dict:
    """
    사이트 진단을 실행하고 결과 dict를 반환한다.
    실패 시 ScanError를 발생시킨다 (호출부에서 사용자에게 안내 메시지로 노출).
    """
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        raise ScanError("올바른 웹사이트 주소를 입력해주세요.")

    if not _is_public_host(hostname):
        raise ScanError("공개된 인터넷 주소가 아닙니다. 실제 서비스 중인 홈페이지 주소를 입력해주세요.")

    started = time.time()

    try:
        resp, resp_ms = fetch_page_with_fallback(url)
    except requests.exceptions.SSLError:
        raise ScanError("SSL 인증서 오류로 접속할 수 없습니다. 사이트의 HTTPS 설정을 확인해주세요.")
    except requests.exceptions.ConnectTimeout:
        raise ScanError("사이트 접속 시간이 초과되었습니다. 주소가 올바른지 확인해주세요.")
    except requests.exceptions.ConnectionError:
        raise ScanError("사이트에 접속할 수 없습니다. 주소가 올바른지, 사이트가 운영 중인지 확인해주세요.")
    except requests.RequestException as e:
        raise ScanError(f"사이트 접속 중 오류가 발생했습니다: {e}")

    if resp.status_code >= 400:
        raise ScanError(f"사이트에서 오류 응답({resp.status_code})을 반환했습니다.")

    final_url = resp.url
    https_ok = urlparse(final_url).scheme == "https"

    robots = check_robots_txt(final_url)
    sitemap = check_sitemap(final_url)
    llms = check_llms_txt(final_url)
    page_data = analyze_html(decode_html(resp), final_url)

    geo_score, geo_items = score_geo(https_ok, robots, sitemap, llms, page_data)
    seo_score, seo_items = score_seo(https_ok, page_data, sitemap, resp_ms)
    aeo_score, aeo_items = score_aeo(page_data)

    overall = round((geo_score + seo_score + aeo_score) / 3)
    grade = grade_from_score(overall)

    elapsed = round(time.time() - started, 1)

    return {
        "input_url": raw_url,
        "final_url": final_url,
        "hostname": hostname,
        "page_title": page_data["title"] or hostname,
        "https_ok": https_ok,
        "resp_ms": resp_ms,
        "geo_score": geo_score,
        "seo_score": seo_score,
        "aeo_score": aeo_score,
        "overall_score": overall,
        "grade": grade,
        "geo_items": geo_items,
        "seo_items": seo_items,
        "aeo_items": aeo_items,
        "ai_bots_blocked": robots["blocked_bots"],
        "ai_bots_allowed": robots["allowed_bots"],
        "bot_info": BOT_INFO,
        "robots_exists": robots["exists"],
        "sitemap_exists": sitemap["exists"],
        "llms_txt_exists": llms["exists"],
        "schema_types": page_data["schema_types"],
        "has_faq_schema": page_data["has_faq_schema"],
        "meta_description": page_data["meta_description"],
        "has_canonical": page_data["has_canonical"],
        "has_og_title": page_data["has_og_title"],
        "has_og_desc": page_data["has_og_desc"],
        "has_og_image": page_data["has_og_image"],
        "charset": page_data["charset"],
        "elapsed_sec": elapsed,
    }
