# -*- coding: utf-8 -*-
"""
db.py
-----
아주 단순한 SQLite 저장소.
- 진단 결과 이력 (홈페이지 메인의 "실시간 진단 피드"에 사용)
- 리드(회사명/이메일) 저장

별도의 DB 서버 설치 없이 파일 하나(threeway_geo.db)로 동작한다.
"""

import os
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash, check_password_hash

# 최초 배포 시 자동으로 만들어지는 기본 관리자 계정.
# 보안을 위해 로그인 후 "비밀번호 변경"에서 꼭 바꾸는 것을 권장합니다.
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "a6685860"

# 최초 배포 시 자동으로 채워지는 기본 FAQ 목록. (관리자 페이지에서 자유롭게
# 추가/수정/삭제할 수 있으며, 이 목록은 DB가 비어 있을 때 한 번만 씨딩된다.)
DEFAULT_FAQS = [
    (
        "GEO 최적화가 정확히 무엇인가요?",
        "GEO(Generative Engine Optimization)는 ChatGPT·Claude·Gemini·Perplexity 등 AI가 질문에 답변할 때 특정 브랜드를 추천하도록 최적화하는 기술입니다. 기존 SEO가 검색엔진 노출이라면, GEO는 AI 답변 노출을 목표로 합니다.",
    ),
    (
        "무료 진단은 어떻게 이루어지나요?",
        "홈페이지 주소를 입력하면 robots.txt의 AI 크롤러 허용 여부, 구조화 데이터, 메타태그, 질문-답변 구조 등을 실제로 확인해 GEO·SEO·AEO 점수를 자동으로 계산합니다. 진단 결과는 무료로 제공됩니다.",
    ),
    (
        "기존 SEO와 병행할 수 있나요?",
        "가능합니다. 쓰리웨이는 SEO·AEO·GEO 통합 패키지를 제공하며, 세 채널을 동시에 최적화할 때 시너지 효과가 가장 큽니다.",
    ),
    (
        "효과가 나타나기까지 얼마나 걸리나요?",
        "온라인 GEO(홈페이지 내부 개선)는 2~4주면 반영됩니다. 오프라인 GEO(외부 언급 축적)는 보통 2~3개월 내 AI 답변 내 언급이 시작되며, 최소 6개월 운영을 권장합니다.",
    ),
]

# 도커(Container Manager) 환경에서는 DB_PATH 환경변수로 진단 이력 파일 위치를
# 지정한다 (컨테이너를 지우고 새로 만들어도 이력이 남도록, 나스의 실제 폴더와
# 연결해서 씀). 환경변수가 없으면 기존과 동일하게 앱 폴더 바로 아래에 저장한다.
DB_PATH = Path(os.environ.get("DB_PATH", str(Path(__file__).parent / "threeway_geo.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS diagnoses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_url TEXT NOT NULL,
            final_url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            page_title TEXT,
            company_name TEXT,
            email TEXT,
            geo_score INTEGER,
            seo_score INTEGER,
            aeo_score INTEGER,
            overall_score INTEGER,
            grade TEXT,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_by TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS faqs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question TEXT NOT NULL UNIQUE,
            answer TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.commit()

    # 관리자 계정이 하나도 없으면(최초 배포) 기본 관리자를 만들어둔다.
    # 참고: gunicorn이 여러 워커 프로세스로 동시에 뜨면서 각 워커가 동시에
    # init_db()를 실행할 수 있다. "0이면 넣는다" 식의 확인-후-삽입은 두 워커가
    # 동시에 0을 볼 경우 하나는 UNIQUE 제약 위반으로 죽는 경쟁 상태(race
    # condition)가 생길 수 있으므로, INSERT OR IGNORE로 안전하게 처리한다.
    try:
        conn.execute(
            "INSERT OR IGNORE INTO admins (username, password_hash, created_by, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                DEFAULT_ADMIN_USERNAME,
                generate_password_hash(DEFAULT_ADMIN_PASSWORD),
                "system",
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        # 다른 워커가 이미 같은 순간에 만들었을 경우 - 무시하고 넘어간다.
        conn.rollback()

    # FAQ도 마찬가지로 비어 있을 때만 기본 문항을 씨딩한다. question 컬럼에
    # UNIQUE 제약을 걸어두었기 때문에, 여러 워커가 동시에 실행돼도
    # INSERT OR IGNORE로 안전하게 중복 없이 처리된다.
    now_iso = datetime.now(timezone.utc).isoformat()
    for i, (q, a) in enumerate(DEFAULT_FAQS):
        try:
            conn.execute(
                "INSERT OR IGNORE INTO faqs (question, answer, sort_order, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (q, a, i, now_iso, now_iso),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()

    conn.close()


# ---------------------------------------------------------------------------
# 관리자 계정
# ---------------------------------------------------------------------------

def get_admin(admin_id: int):
    conn = get_conn()
    row = conn.execute(
        "SELECT id, username, created_at FROM admins WHERE id = ?", (admin_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def verify_admin(username: str, password: str):
    """아이디/비밀번호가 맞으면 관리자 정보(dict, 해시 제외)를, 아니면 None을 반환."""
    conn = get_conn()
    row = conn.execute(
        "SELECT id, username, password_hash FROM admins WHERE username = ?",
        (username.strip(),),
    ).fetchone()
    conn.close()
    if not row:
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    return {"id": row["id"], "username": row["username"]}


def list_admins():
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, username, created_by, created_at FROM admins ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_admin(username: str, password: str, created_by: str = ""):
    """관리자를 새로 추가한다. 아이디가 이미 있으면 ValueError."""
    username = username.strip()
    if not username:
        raise ValueError("아이디를 입력해주세요.")
    if not password or len(password) < 4:
        raise ValueError("비밀번호는 4자 이상으로 입력해주세요.")
    conn = get_conn()
    existing = conn.execute(
        "SELECT id FROM admins WHERE username = ?", (username,)
    ).fetchone()
    if existing:
        conn.close()
        raise ValueError(f"이미 사용 중인 아이디입니다: {username}")
    conn.execute(
        "INSERT INTO admins (username, password_hash, created_by, created_at) VALUES (?, ?, ?, ?)",
        (username, generate_password_hash(password), created_by, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()


def change_admin_password(admin_id: int, new_password: str):
    if not new_password or len(new_password) < 4:
        raise ValueError("비밀번호는 4자 이상으로 입력해주세요.")
    conn = get_conn()
    conn.execute(
        "UPDATE admins SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), admin_id),
    )
    conn.commit()
    conn.close()


def verify_admin_password(admin_id: int, password: str) -> bool:
    conn = get_conn()
    row = conn.execute("SELECT password_hash FROM admins WHERE id = ?", (admin_id,)).fetchone()
    conn.close()
    if not row:
        return False
    return check_password_hash(row["password_hash"], password)


def save_diagnosis(result: dict, company_name: str = "", email: str = "") -> int:
    conn = get_conn()
    cur = conn.execute(
        """
        INSERT INTO diagnoses
            (input_url, final_url, hostname, page_title, company_name, email,
             geo_score, seo_score, aeo_score, overall_score, grade,
             result_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result["input_url"],
            result["final_url"],
            result["hostname"],
            result["page_title"],
            company_name.strip(),
            email.strip(),
            result["geo_score"],
            result["seo_score"],
            result["aeo_score"],
            result["overall_score"],
            result["grade"],
            json.dumps(result, ensure_ascii=False),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return new_id


def get_diagnosis(diag_id: int):
    conn = get_conn()
    row = conn.execute("SELECT * FROM diagnoses WHERE id = ?", (diag_id,)).fetchone()
    conn.close()
    if not row:
        return None
    result = json.loads(row["result_json"])
    result["id"] = row["id"]
    result["company_name"] = row["company_name"]
    result["created_at"] = row["created_at"]
    return result


def recent_diagnoses(limit: int = 20):
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, hostname, page_title, geo_score, seo_score, aeo_score, "
        "overall_score, grade, created_at FROM diagnoses ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_diagnoses(limit: int = 50, offset: int = 0):
    """관리자 페이지용 진단 이력 목록 (페이지네이션 지원)."""
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, hostname, page_title, company_name, email, geo_score, seo_score, "
        "aeo_score, overall_score, grade, created_at FROM diagnoses "
        "ORDER BY id DESC LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def find_diagnoses(hostname: str, company_name: str, email: str):
    """'진단내용 조회' - 사이트 주소(호스트명)·회사명·이메일이 모두 일치하는 진단 이력을 찾는다."""
    def _norm_host(h):
        h = (h or "").strip().lower()
        if h.startswith("www."):
            h = h[4:]
        return h

    target_host = _norm_host(hostname)
    target_company = (company_name or "").strip().lower()
    target_email = (email or "").strip().lower()

    conn = get_conn()
    rows = conn.execute(
        "SELECT id, hostname, page_title, company_name, email, geo_score, seo_score, "
        "aeo_score, overall_score, grade, created_at FROM diagnoses ORDER BY id DESC"
    ).fetchall()
    conn.close()

    matches = []
    for row in rows:
        if (
            _norm_host(row["hostname"]) == target_host
            and (row["company_name"] or "").strip().lower() == target_company
            and (row["email"] or "").strip().lower() == target_email
        ):
            matches.append(dict(row))
    return matches


def count_diagnoses() -> int:
    conn = get_conn()
    n = conn.execute("SELECT COUNT(*) AS n FROM diagnoses").fetchone()["n"]
    conn.close()
    return n


def count_distinct_hosts() -> int:
    conn = get_conn()
    n = conn.execute("SELECT COUNT(DISTINCT hostname) AS n FROM diagnoses").fetchone()["n"]
    conn.close()
    return n


def average_scores(exclude_id: int = None):
    """지금까지 쌓인 모든 진단의 평균 GEO/SEO/AEO 점수 ("업계 평균" 벤치마크용)."""
    conn = get_conn()
    if exclude_id is not None:
        row = conn.execute(
            "SELECT AVG(geo_score) AS geo, AVG(seo_score) AS seo, AVG(aeo_score) AS aeo, "
            "COUNT(*) AS n FROM diagnoses WHERE id != ?",
            (exclude_id,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT AVG(geo_score) AS geo, AVG(seo_score) AS seo, AVG(aeo_score) AS aeo, "
            "COUNT(*) AS n FROM diagnoses"
        ).fetchone()
    conn.close()
    if not row or not row["n"]:
        return None
    return {
        "geo": round(row["geo"] or 0),
        "seo": round(row["seo"] or 0),
        "aeo": round(row["aeo"] or 0),
        "n": row["n"],
    }


# ---------------------------------------------------------------------------
# 자주 묻는 질문 (FAQ) - 관리자 페이지에서 추가/수정/삭제/순서변경
# ---------------------------------------------------------------------------

def list_faqs():
    """공개 홈페이지·관리자 페이지에서 모두 사용. 정해진 순서(sort_order)대로 반환."""
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, question, answer, sort_order FROM faqs ORDER BY sort_order ASC, id ASC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_faq(faq_id: int):
    conn = get_conn()
    row = conn.execute(
        "SELECT id, question, answer, sort_order FROM faqs WHERE id = ?", (faq_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def add_faq(question: str, answer: str):
    question = question.strip()
    answer = answer.strip()
    if not question:
        raise ValueError("질문을 입력해주세요.")
    if not answer:
        raise ValueError("답변을 입력해주세요.")
    conn = get_conn()
    max_order = conn.execute("SELECT MAX(sort_order) AS m FROM faqs").fetchone()["m"]
    next_order = (max_order or 0) + 1
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        conn.execute(
            "INSERT INTO faqs (question, answer, sort_order, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (question, answer, next_order, now_iso, now_iso),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        raise ValueError("이미 등록된 질문입니다.")
    conn.close()


def update_faq(faq_id: int, question: str, answer: str):
    question = question.strip()
    answer = answer.strip()
    if not question:
        raise ValueError("질문을 입력해주세요.")
    if not answer:
        raise ValueError("답변을 입력해주세요.")
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE faqs SET question = ?, answer = ?, updated_at = ? WHERE id = ?",
            (question, answer, datetime.now(timezone.utc).isoformat(), faq_id),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        raise ValueError("이미 등록된 질문입니다.")
    conn.close()


def delete_faq(faq_id: int):
    conn = get_conn()
    conn.execute("DELETE FROM faqs WHERE id = ?", (faq_id,))
    conn.commit()
    conn.close()


def move_faq(faq_id: int, direction: str):
    """FAQ 표시 순서를 한 칸 위/아래로 옮긴다 (바로 이웃한 FAQ와 순서를 맞바꾼다)."""
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, sort_order FROM faqs ORDER BY sort_order ASC, id ASC"
    ).fetchall()
    ids = [r["id"] for r in rows]
    if faq_id not in ids:
        conn.close()
        return
    idx = ids.index(faq_id)
    neighbor_idx = idx - 1 if direction == "up" else idx + 1
    if neighbor_idx < 0 or neighbor_idx >= len(rows):
        conn.close()
        return  # 이미 맨 위/맨 아래
    this_order = rows[idx]["sort_order"]
    neighbor_order = rows[neighbor_idx]["sort_order"]
    neighbor_id = rows[neighbor_idx]["id"]
    conn.execute("UPDATE faqs SET sort_order = ? WHERE id = ?", (neighbor_order, faq_id))
    conn.execute("UPDATE faqs SET sort_order = ? WHERE id = ?", (this_order, neighbor_id))
    conn.commit()
    conn.close()
