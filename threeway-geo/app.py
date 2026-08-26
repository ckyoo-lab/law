# -*- coding: utf-8 -*-
"""
app.py
------
㈜쓰리웨이 AI 노출 진단 서비스 - Flask 메인 애플리케이션.

실행 방법 (로컬 테스트):
    pip install -r requirements.txt
    python app.py
    → http://127.0.0.1:5000 접속

운영 서버에 올릴 때는 README.md의 "프록시목스 서버 배포 가이드"를 참고하세요.
"""

import os
import re
import time
import functools
from collections import defaultdict
from urllib.parse import urlparse

from flask import (
    Flask, render_template, request, redirect, url_for, flash, jsonify,
    session, send_file,
)

import db
import scanner
import report
import admin_report

app = Flask(__name__)
# SECRET_KEY는 외부에 공개하는 서버에서는 반드시 환경변수로 지정해주세요.
# (Plesk: Python 앱 화면의 "환경 변수"에서 SECRET_KEY를 추가)
# 환경변수가 없으면 아래 기본값이 쓰이지만, 운영에서는 위험합니다.
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "threeway-geo-diagnostic-change-this-secret-key",
)

# 서버가 켜질 때 DB 테이블이 없으면 자동으로 만든다.
db.init_db()

# ---------------------------------------------------------------------------
# 아주 단순한 요청 속도 제한 (같은 IP가 진단을 너무 자주 요청하는 것을 방지)
# 별도 프로그램(Redis 등) 없이 메모리에서만 처리하는 간단한 버전입니다.
# ---------------------------------------------------------------------------
_last_request_at = defaultdict(float)
MIN_INTERVAL_SEC = 8  # 같은 IP는 8초에 한 번만 진단 가능


def _client_ip():
    # 리버스 프록시(Nginx) 뒤에서 실행할 경우 X-Forwarded-For를 우선 사용
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ---------------------------------------------------------------------------
# 관리자 로그인 무차별 대입(brute-force) 방지용 아주 단순한 속도 제한
# ---------------------------------------------------------------------------
_last_login_attempt_at = defaultdict(float)
LOGIN_MIN_INTERVAL_SEC = 2  # 같은 IP는 2초에 한 번만 로그인 시도 가능


def admin_required(view):
    """관리자 로그인이 되어 있어야 접근 가능한 라우트에 붙이는 데코레이터."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_id"):
            flash("관리자 로그인이 필요합니다.", "error")
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------------------
# 라우트
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    feed = db.recent_diagnoses(limit=24)
    stats = {
        "total": db.count_diagnoses(),
        "sites": db.count_distinct_hosts(),
    }
    faqs = db.list_faqs()
    return render_template("index.html", feed=feed, stats=stats, faqs=faqs)


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.route("/diagnose", methods=["POST"])
def diagnose():
    raw_url = request.form.get("url", "").strip()
    company_name = request.form.get("company_name", "").strip()
    email = request.form.get("email", "").strip()

    # 도메인 / 회사명 / 이메일 모두 필수 입력입니다.
    if not raw_url:
        flash("홈페이지 주소를 입력해주세요.", "error")
        return redirect(url_for("index"))
    if not company_name:
        flash("회사명을 입력해주세요.", "error")
        return redirect(url_for("index"))
    if not email:
        flash("이메일 주소를 입력해주세요.", "error")
        return redirect(url_for("index"))
    if not _EMAIL_RE.match(email):
        flash("이메일 주소 형식이 올바르지 않습니다.", "error")
        return redirect(url_for("index"))

    ip = _client_ip()
    now = time.time()
    if now - _last_request_at[ip] < MIN_INTERVAL_SEC:
        flash("잠시 후 다시 시도해주세요. (너무 자주 요청되었습니다)", "error")
        return redirect(url_for("index"))
    _last_request_at[ip] = now

    try:
        result = scanner.run_diagnosis(raw_url)
    except scanner.ScanError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))
    except Exception:
        flash("진단 중 예상치 못한 오류가 발생했습니다. 잠시 후 다시 시도해주세요.", "error")
        return redirect(url_for("index"))

    diag_id = db.save_diagnosis(result, company_name=company_name, email=email)
    return redirect(url_for("result", diag_id=diag_id))


def _build_report(data):
    """단일 진단 결과(dict)로부터 화면에 필요한 리포트 조각들을 만들어 합쳐 반환."""
    priority_actions = report.build_priority_actions(
        data["geo_items"], data["seo_items"], data["aeo_items"], top_n=5
    )
    projection = report.build_score_projection(
        data["geo_score"], data["seo_score"], data["aeo_score"], priority_actions, apply_top=3
    )
    brief = report.build_executive_brief(
        data["hostname"], data["geo_score"], data["seo_score"], data["aeo_score"],
        data["overall_score"], data["grade"], priority_actions,
    )
    ai_mock = report.build_ai_engine_mock(
        data["hostname"], data["geo_score"], data["aeo_score"], data["ai_bots_blocked"]
    )
    plan_30day = report.build_30day_plan(priority_actions)
    benchmark = db.average_scores(exclude_id=data.get("id"))

    return {
        "priority_actions": priority_actions,
        "projection": projection,
        "brief": brief,
        "ai_mock": ai_mock,
        "plan_30day": plan_30day,
        "benchmark": benchmark,
    }


@app.route("/result/<int:diag_id>")
def result(diag_id):
    data = db.get_diagnosis(diag_id)
    if not data:
        flash("존재하지 않는 진단 결과입니다.", "error")
        return redirect(url_for("index"))
    rep = _build_report(data)
    return render_template("result.html", r=data, rep=rep, competitors=None)


@app.route("/result/<int:diag_id>/compare", methods=["POST"])
def compare(diag_id):
    """경쟁사 도메인 최대 2개를 추가로 진단해 나란히 비교. 비교 대상은 DB에 저장하지 않는다."""
    data = db.get_diagnosis(diag_id)
    if not data:
        flash("존재하지 않는 진단 결과입니다.", "error")
        return redirect(url_for("index"))

    ip = _client_ip()
    now = time.time()
    if now - _last_request_at[ip] < MIN_INTERVAL_SEC:
        flash("잠시 후 다시 시도해주세요. (너무 자주 요청되었습니다)", "error")
        rep = _build_report(data)
        return render_template("result.html", r=data, rep=rep, competitors=None)
    _last_request_at[ip] = now

    competitor_urls = [
        request.form.get("competitor1", "").strip(),
        request.form.get("competitor2", "").strip(),
    ]
    competitors = []
    for url in competitor_urls:
        if not url:
            continue
        try:
            comp_result = scanner.run_diagnosis(url)
            competitors.append(comp_result)
        except scanner.ScanError as e:
            flash(f"{url} 진단 실패: {e}", "error")
        except Exception:
            flash(f"{url} 진단 중 오류가 발생했습니다.", "error")

    rep = _build_report(data)
    return render_template("result.html", r=data, rep=rep, competitors=competitors)


@app.route("/lookup", methods=["POST"])
def lookup():
    """'진단내용 조회' - 사이트 주소·회사명·이메일이 모두 일치할 때만 그 회사가 진단했던
    사이트 목록을 보여주고, 그때만 상세보기(result 페이지) 접근을 허용한다."""
    raw_url = request.form.get("url", "").strip()
    company_name = request.form.get("company_name", "").strip()
    email = request.form.get("email", "").strip()

    if not raw_url or not company_name or not email:
        flash("사이트 주소, 회사명, 이메일을 모두 입력해주세요.", "error")
        return redirect(url_for("index"))

    try:
        normalized_url = scanner.normalize_url(raw_url)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))

    hostname = urlparse(normalized_url).hostname or ""
    matches = db.find_diagnoses(hostname=hostname, company_name=company_name, email=email)

    if not matches:
        flash("입력하신 정보와 일치하는 진단 내역을 찾을 수 없습니다. 사이트 주소·회사명·이메일을 다시 확인해주세요.", "error")
        return redirect(url_for("index"))

    return render_template("lookup_result.html", feed=matches, hostname=hostname)


@app.route("/feed")
def feed_all():
    """'전체 진단 목록 보기' 페이지."""
    all_feed = db.recent_diagnoses(limit=500)
    return render_template("feed.html", feed=all_feed)


# ---------------------------------------------------------------------------
# 관리자 페이지
# ---------------------------------------------------------------------------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin_id"):
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":
        ip = _client_ip()
        now = time.time()
        if now - _last_login_attempt_at[ip] < LOGIN_MIN_INTERVAL_SEC:
            flash("잠시 후 다시 시도해주세요.", "error")
            return render_template("admin/login.html")
        _last_login_attempt_at[ip] = now

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        admin = db.verify_admin(username, password)
        if not admin:
            flash("아이디 또는 비밀번호가 올바르지 않습니다.", "error")
            return render_template("admin/login.html")

        session.clear()
        session["admin_id"] = admin["id"]
        session["admin_username"] = admin["username"]
        flash(f"{admin['username']}님, 환영합니다.", "success")
        next_url = request.args.get("next") or url_for("admin_dashboard")
        return redirect(next_url)

    return render_template("admin/login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    flash("로그아웃되었습니다.", "success")
    return redirect(url_for("admin_login"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 20
    total = db.count_diagnoses()
    diagnoses = db.list_diagnoses(limit=per_page, offset=(page - 1) * per_page)
    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template(
        "admin/dashboard.html",
        diagnoses=diagnoses,
        page=page,
        total_pages=total_pages,
        total=total,
    )


@app.route("/admin/admins", methods=["GET", "POST"])
@admin_required
def admin_admins():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        try:
            db.add_admin(username, password, created_by=session.get("admin_username", ""))
            flash(f"관리자 '{username}'님을 추가했습니다.", "success")
            return redirect(url_for("admin_admins"))
        except ValueError as e:
            flash(str(e), "error")

    admins = db.list_admins()
    return render_template("admin/admins.html", admins=admins)


@app.route("/admin/admins/<int:admin_id>/reset-password", methods=["POST"])
@admin_required
def admin_reset_password(admin_id):
    """다른 관리자의 비밀번호를 재설정 (예: 잊어버렸을 때)."""
    new_password = request.form.get("new_password", "")
    target = db.get_admin(admin_id)
    if not target:
        flash("존재하지 않는 관리자입니다.", "error")
        return redirect(url_for("admin_admins"))
    try:
        db.change_admin_password(admin_id, new_password)
        flash(f"'{target['username']}'님의 비밀번호를 재설정했습니다.", "success")
    except ValueError as e:
        flash(str(e), "error")
    return redirect(url_for("admin_admins"))


@app.route("/admin/change-password", methods=["GET", "POST"])
@admin_required
def admin_change_password():
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        new_password_confirm = request.form.get("new_password_confirm", "")

        if not db.verify_admin_password(session["admin_id"], current_password):
            flash("현재 비밀번호가 올바르지 않습니다.", "error")
        elif new_password != new_password_confirm:
            flash("새 비밀번호가 서로 일치하지 않습니다.", "error")
        else:
            try:
                db.change_admin_password(session["admin_id"], new_password)
                flash("비밀번호가 변경되었습니다.", "success")
                return redirect(url_for("admin_dashboard"))
            except ValueError as e:
                flash(str(e), "error")

    return render_template("admin/change_password.html")


# ---------------------------------------------------------------------------
# 관리자 - 자주 묻는 질문(FAQ) 관리
# ---------------------------------------------------------------------------

@app.route("/admin/faqs", methods=["GET", "POST"])
@admin_required
def admin_faqs():
    if request.method == "POST":
        question = request.form.get("question", "").strip()
        answer = request.form.get("answer", "").strip()
        try:
            db.add_faq(question, answer)
            flash("FAQ를 추가했습니다.", "success")
        except ValueError as e:
            flash(str(e), "error")
        return redirect(url_for("admin_faqs"))

    faqs = db.list_faqs()
    return render_template("admin/faqs.html", faqs=faqs)


@app.route("/admin/faqs/<int:faq_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_faq_edit(faq_id):
    faq = db.get_faq(faq_id)
    if not faq:
        flash("존재하지 않는 FAQ입니다.", "error")
        return redirect(url_for("admin_faqs"))

    if request.method == "POST":
        question = request.form.get("question", "").strip()
        answer = request.form.get("answer", "").strip()
        try:
            db.update_faq(faq_id, question, answer)
            flash("FAQ를 수정했습니다.", "success")
            return redirect(url_for("admin_faqs"))
        except ValueError as e:
            flash(str(e), "error")
            faq = {"id": faq_id, "question": question, "answer": answer}

    return render_template("admin/faq_edit.html", faq=faq)


@app.route("/admin/faqs/<int:faq_id>/delete", methods=["POST"])
@admin_required
def admin_faq_delete(faq_id):
    db.delete_faq(faq_id)
    flash("FAQ를 삭제했습니다.", "success")
    return redirect(url_for("admin_faqs"))


@app.route("/admin/faqs/<int:faq_id>/move/<direction>", methods=["POST"])
@admin_required
def admin_faq_move(faq_id, direction):
    if direction not in ("up", "down"):
        flash("잘못된 요청입니다.", "error")
    else:
        db.move_faq(faq_id, direction)
    return redirect(url_for("admin_faqs"))


@app.route("/admin/report/<int:diag_id>/download")
@admin_required
def admin_report_download(diag_id):
    data = db.get_diagnosis(diag_id)
    if not data:
        flash("존재하지 않는 진단 결과입니다.", "error")
        return redirect(url_for("admin_dashboard"))

    rep = _build_report(data)
    buf = admin_report.build_docx_report(data, rep)
    filename = f"AI노출진단_{data['hostname']}_{data['id']}.docx"
    return send_file(
        buf,
        as_attachment=True,
        download_name=filename,
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )


# 헬스체크 (서버가 잘 떠 있는지 확인용, 모니터링 도구에서 사용 가능)
@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    # 로컬 개발/테스트용. 운영 배포 시에는 gunicorn 등을 사용합니다 (README 참고).
    app.run(host="0.0.0.0", port=5000, debug=True)
