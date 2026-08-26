# -*- coding: utf-8 -*-
"""
report.py
----------
scanner.py가 계산한 "항목별 점수(items)"를 받아서, 사람이 읽는 리포트로
번역하는 모듈. 여기 있는 함수들은 전부 이미 계산된 숫자를 조합·정렬·문장으로
바꾸는 것이지, 새로 사이트에 접속하거나 외부 AI를 호출하지 않는다.

포함 기능:
  - build_priority_actions : 감점이 큰 순서로 "우선순위 개선 액션" 목록 생성
  - build_score_projection : 우선순위 액션을 적용했을 때의 예상 점수
  - build_executive_brief  : 경영자용 3~4문장 요약
  - build_ai_engine_mock   : ChatGPT/Perplexity/Gemini 예상 답변 "추정 예시"
                             (실제 AI를 호출하지 않으며, 화면에도 추정치임을 명시한다)
  - build_30day_plan       : 우선순위 액션을 4주 실행 계획으로 배치
"""

from scanner import grade_from_score

# 항목 key별 난이도/소요시간 (대략적인 가이드용 고정값)
FIX_META = {
    "https": {"difficulty": "낮음", "time": "1~2시간 (호스팅사 SSL 설정)"},
    "robots": {"difficulty": "낮음", "time": "10분"},
    "ai_bots": {"difficulty": "낮음", "time": "10분"},
    "sitemap": {"difficulty": "중간", "time": "30분~1시간"},
    "text_content": {"difficulty": "높음", "time": "1~2주 (콘텐츠/구조 개편)"},
    "schema_geo": {"difficulty": "중간", "time": "1~2시간"},
    "llms_txt": {"difficulty": "낮음", "time": "30분"},
    "meta_desc": {"difficulty": "낮음", "time": "10분"},
    "title": {"difficulty": "낮음", "time": "10분"},
    "h1": {"difficulty": "낮음", "time": "10분"},
    "canonical": {"difficulty": "낮음", "time": "10분"},
    "img_alt": {"difficulty": "중간", "time": "이미지 수에 따라 1~3시간"},
    "og": {"difficulty": "낮음", "time": "20분"},
    "https_seo": {"difficulty": "낮음", "time": "1~2시간"},
    "mobile": {"difficulty": "낮음", "time": "10분"},
    "sitemap_seo": {"difficulty": "중간", "time": "30분~1시간"},
    "speed": {"difficulty": "높음", "time": "서버/이미지 최적화, 반나절~"},
    "faq_schema": {"difficulty": "중간", "time": "1~2시간"},
    "q_headings": {"difficulty": "중간", "time": "콘텐츠 작성 반나절~"},
    "heading_hierarchy": {"difficulty": "낮음", "time": "1시간"},
    "structured_content": {"difficulty": "중간", "time": "반나절"},
    "schema_aeo": {"difficulty": "중간", "time": "1~2시간"},
}

AXIS_LABEL = {"GEO": "GEO", "SEO": "SEO", "AEO": "AEO"}


def _flatten_items(geo_items, seo_items, aeo_items):
    flat = []
    for axis, items in (("GEO", geo_items), ("SEO", seo_items), ("AEO", aeo_items)):
        for it in items:
            flat.append({**it, "axis": axis})
    return flat


def build_priority_actions(geo_items, seo_items, aeo_items, top_n=5):
    """감점(max - points)이 큰 순서로 상위 top_n개 액션을 만든다."""
    flat = _flatten_items(geo_items, seo_items, aeo_items)
    losers = [it for it in flat if it["max"] - it["points"] > 0]
    losers.sort(key=lambda it: (it["max"] - it["points"]), reverse=True)

    actions = []
    for rank, it in enumerate(losers[:top_n], start=1):
        lost = it["max"] - it["points"]
        meta = FIX_META.get(it["key"], {"difficulty": "중간", "time": "별도 확인 필요"})
        if lost >= 20:
            impact = "높음"
        elif lost >= 10:
            impact = "중간"
        else:
            impact = "낮음"
        actions.append({
            "rank": rank,
            "axis": it["axis"],
            "label": it["label"],
            "detected": it["detected"],
            "why": it["why"],
            "fix": it["fix"],
            "source": it.get("source", ""),
            "lost_points": lost,
            "impact": impact,
            "difficulty": meta["difficulty"],
            "time_estimate": meta["time"],
        })
    return actions


def build_score_projection(geo_score, seo_score, aeo_score, priority_actions, apply_top=3):
    """우선순위 액션 상위 apply_top개를 적용했다고 가정했을 때의 예상 점수."""
    proj = {"GEO": geo_score, "SEO": seo_score, "AEO": aeo_score}
    for action in priority_actions[:apply_top]:
        axis = action["axis"]
        proj[axis] = min(100, proj[axis] + action["lost_points"])

    before_overall = round((geo_score + seo_score + aeo_score) / 3)
    after_overall = round((proj["GEO"] + proj["SEO"] + proj["AEO"]) / 3)

    return {
        "before": {"geo": geo_score, "seo": seo_score, "aeo": aeo_score,
                   "overall": before_overall, "grade": grade_from_score(before_overall)},
        "after": {"geo": proj["GEO"], "seo": proj["SEO"], "aeo": proj["AEO"],
                  "overall": after_overall, "grade": grade_from_score(after_overall)},
        "delta": after_overall - before_overall,
        "applied_count": min(apply_top, len(priority_actions)),
    }


def build_executive_brief(hostname, geo_score, seo_score, aeo_score, overall, grade, priority_actions):
    """경영자(비개발자)가 30초 안에 읽을 수 있는 요약 문단."""
    axes = [("GEO(생성형 AI)", geo_score), ("SEO(검색엔진)", seo_score), ("AEO(답변엔진)", aeo_score)]
    strongest = max(axes, key=lambda a: a[1])
    weakest = min(axes, key=lambda a: a[1])

    weak_reasons = [a for a in priority_actions if AXIS_LABEL.get(a["axis"]) and a["axis"] in weakest[0]]
    # weakest[0] 문자열에 axis 코드가 포함되어 있는지로 매칭 (예: "AEO(답변엔진)" 안에 "AEO")
    weak_reasons = [a for a in priority_actions if a["axis"] in weakest[0]]
    reason_labels = ", ".join(a["label"] for a in weak_reasons[:3]) if weak_reasons else "세부 항목 점검 필요"

    if grade in ("A",):
        risk_text = "현재 수준을 유지하면서, 남은 항목을 마저 채우면 A등급 상위권으로 올라갈 수 있습니다."
    elif grade == "B":
        risk_text = "AI 답변에 등장할 기본기는 갖췄지만, 경쟁사가 먼저 상위 항목을 채우면 순위가 밀릴 수 있습니다."
    elif grade == "C":
        risk_text = "지금 상태로는 AI 답변에 등장하더라도 경쟁사와 함께 언급되거나, 우선순위에서 밀릴 가능성이 큽니다."
    else:
        risk_text = "지금 상태로는 AI 답변에 노출되기 어렵습니다. 방치할수록 경쟁사가 그 자리를 먼저 차지합니다."

    return {
        "headline": f"디지털 존재감 {overall}/100 — {hostname}",
        "strongest_label": strongest[0],
        "strongest_score": strongest[1],
        "weakest_label": weakest[0],
        "weakest_score": weakest[1],
        "weakest_reasons": reason_labels,
        "risk_text": risk_text,
    }


def build_ai_engine_mock(hostname, geo_score, aeo_score, bots_blocked):
    """
    ChatGPT / Perplexity / Gemini가 어떻게 답할 가능성이 높은지에 대한 "추정 예시".
    실제로 그 AI들에 질문을 보내지 않으며, 진단 점수와 크롤러 허용 여부만으로
    조건 충족 여부를 추정한다. (masstige도 동일한 방식 — 실제 응답이 아님을 명시)
    """
    bots_ok = len(bots_blocked) == 0

    if aeo_score >= 65 and bots_ok:
        chatgpt_status, chatgpt_reply = "언급 가능성 있음", (
            f"{hostname}은(는) 구조화된 정보를 갖추고 있어 추천 후보로 고려될 수 있습니다."
        )
    elif bots_ok:
        chatgpt_status, chatgpt_reply = "미언급 가능성 높음", (
            f"{hostname}의 구조화된 정보를 찾지 못해 다른 후보를 추천할 가능성이 높습니다."
        )
    else:
        chatgpt_status, chatgpt_reply = "학습 불가", (
            f"{hostname}은(는) AI 크롤러 접근이 차단되어 있어 답변 후보에 오르기 어렵습니다."
        )

    if geo_score >= 65 and bots_ok:
        perplexity_status, perplexity_reply = "인용 가능성 있음", (
            f"{hostname}을(를) 크롤링해 출처로 인용할 수 있는 조건입니다."
        )
    elif bots_ok:
        perplexity_status, perplexity_reply = "인용 불안정", (
            f"{hostname}을(를) 크롤링했으나 구조화 정보 부족으로 인용 출처에서 제외될 수 있습니다."
        )
    else:
        perplexity_status, perplexity_reply = "인용 불가", (
            f"{hostname}은(는) 크롤러 접근이 차단되어 있어 인용 출처가 될 수 없습니다."
        )

    google_extended_blocked = "Google-Extended" in bots_blocked
    if aeo_score >= 65 and not google_extended_blocked:
        gemini_status, gemini_reply = "노출 가능성 있음", (
            f"Google-Extended 접근이 허용되고 구조화 데이터도 있어 요약 카드에 노출될 조건을 갖췄습니다."
        )
    elif not google_extended_blocked:
        gemini_status, gemini_reply = "노출 제한", (
            "Google-Extended 접근은 허용되나 FAQPage·구조화 데이터가 부족해 요약 카드 노출이 제한됩니다."
        )
    else:
        gemini_status, gemini_reply = "학습 불가", (
            "Google-Extended 접근이 차단되어 있어 AI 개요 학습 대상에서 제외됩니다."
        )

    return [
        {"engine": "ChatGPT", "mode": "브랜드 추천", "status": chatgpt_status, "reply": chatgpt_reply},
        {"engine": "Perplexity", "mode": "출처 인용", "status": perplexity_status, "reply": perplexity_reply},
        {"engine": "Gemini", "mode": "AI 개요", "status": gemini_status, "reply": gemini_reply},
    ]


def build_30day_plan(priority_actions):
    """우선순위 액션을 4주 실행 계획으로 배치 (최대 4개 액션 사용)."""
    weeks = [
        {"week": 1, "phase": "즉시 새는 곳 막기"},
        {"week": 2, "phase": "AI가 이해하는 구조 만들기"},
        {"week": 3, "phase": "AI가 이해하는 구조 만들기"},
        {"week": 4, "phase": "측정·재설정"},
    ]
    plan = []
    for i, w in enumerate(weeks[:3]):
        if i < len(priority_actions):
            action = priority_actions[i]
            plan.append({
                "week": w["week"],
                "phase": w["phase"],
                "task": action["label"],
                "detail": action["fix"] or action["why"],
            })
        else:
            plan.append({
                "week": w["week"],
                "phase": w["phase"],
                "task": "추가로 새는 곳 없음",
                "detail": "현재 발견된 항목이 모두 반영되었습니다. 다음 진단으로 유지 상태를 확인하세요.",
            })
    plan.append({
        "week": 4,
        "phase": "측정·재설정",
        "task": "30일 성과 재진단",
        "detail": "GEO/SEO/AEO를 다시 진단해 개선폭을 확인하고, 다음 30일 우선순위를 재설정하세요.",
    })
    return plan
