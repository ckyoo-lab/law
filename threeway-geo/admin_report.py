# -*- coding: utf-8 -*-
"""
admin_report.py
----------------
관리자 페이지에서 다운로드하는 "AI 노출 진단 보고서" 워드(.docx) 문서를 만든다.

scanner.py가 계산한 항목별 점수(items)와 report.py가 만드는 우선순위 액션을
그대로 재사용해서, 화면에 보이는 내용과 워드 문서 내용이 서로 다르지 않게 한다.
새로 사이트에 접속하거나 점수를 다시 계산하지 않고, 이미 저장된 진단 결과
(dict)만 가지고 문서를 조립한다.
"""

import io
from datetime import datetime

from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn

import report as report_mod

NAVY = RGBColor(0x00, 0x4B, 0x9B)
DIM = RGBColor(0x66, 0x70, 0x85)
PASS_COLOR = RGBColor(0x15, 0x80, 0x3D)
WARN_COLOR = RGBColor(0xC2, 0x57, 0x0B)
FAIL_COLOR = RGBColor(0xDC, 0x26, 0x26)

STATUS_LABEL = {"pass": "통과", "warn": "보완 필요", "fail": "미달"}
STATUS_COLOR = {"pass": PASS_COLOR, "warn": WARN_COLOR, "fail": FAIL_COLOR}
AXIS_KOR = {"GEO": "GEO (생성형 AI)", "SEO": "SEO (검색엔진)", "AEO": "AEO (답변엔진)"}


def _set_korean_font(run, name="맑은 고딕", size=None, bold=None, color=None):
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    rFonts = rpr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = rpr.makeelement(qn("w:rFonts"), {})
        rpr.append(rFonts)
    rFonts.set(qn("w:eastAsia"), name)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.font.bold = bold
    if color is not None:
        run.font.color.rgb = color
    return run


def _para(doc, text="", size=10.5, bold=False, color=None, align=None, space_after=6, space_before=0):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.space_before = Pt(space_before)
    if align is not None:
        p.alignment = align
    run = p.add_run(text)
    _set_korean_font(run, size=size, bold=bold, color=color)
    return p


def _heading(doc, text, level=1):
    if level == 1:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(18)
        p.paragraph_format.space_after = Pt(8)
        p.paragraph_format.border_bottom = None
        run = p.add_run(text)
        _set_korean_font(run, size=15, bold=True, color=NAVY)
        return p
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    run = p.add_run(text)
    _set_korean_font(run, size=12.5, bold=True)
    return p


def _set_cell_text(cell, text, bold=False, size=10, color=None, align=None):
    cell.text = ""
    p = cell.paragraphs[0]
    if align is not None:
        p.alignment = align
    run = p.add_run(str(text) if text not in (None, "") else "-")
    _set_korean_font(run, size=size, bold=bold, color=color)


def _shade_cell(cell, hex_color):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = tcPr.makeelement(qn("w:shd"), {
        qn("w:val"): "clear", qn("w:color"): "auto", qn("w:fill"): hex_color,
    })
    tcPr.append(shd)


def _score_table(doc, geo, seo, aeo, overall, grade):
    table = doc.add_table(rows=2, cols=4)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"
    headers = ["종합", "GEO (생성형AI)", "SEO (검색엔진)", "AEO (답변엔진)"]
    values = [f"{overall}점 ({grade}등급)", f"{geo}점", f"{seo}점", f"{aeo}점"]
    for i, h in enumerate(headers):
        _set_cell_text(table.rows[0].cells[i], h, bold=True, size=10, align=WD_ALIGN_PARAGRAPH.CENTER)
        _shade_cell(table.rows[0].cells[i], "E9EEF6")
    for i, v in enumerate(values):
        _set_cell_text(table.rows[1].cells[i], v, bold=(i == 0), size=12, color=NAVY, align=WD_ALIGN_PARAGRAPH.CENTER)
    return table


def _items_table(doc, rows, headers, col_widths=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.autofit = True
    for i, h in enumerate(headers):
        _set_cell_text(table.rows[0].cells[i], h, bold=True, size=9.5, align=WD_ALIGN_PARAGRAPH.CENTER)
        _shade_cell(table.rows[0].cells[i], "E9EEF6")
    for row in rows:
        cells = table.add_row().cells
        for i, val in enumerate(row):
            _set_cell_text(cells[i], val, size=9.5)
    if col_widths:
        for row in table.rows:
            for i, w in enumerate(col_widths):
                row.cells[i].width = Cm(w)
    return table


def build_docx_report(data: dict, rep: dict) -> io.BytesIO:
    """
    data: db.get_diagnosis()가 반환하는 진단 결과 dict (geo_items 등 포함)
    rep : app.py의 _build_report(data)가 반환하는 dict
          (priority_actions, projection, brief, plan_30day 등)
    반환값: BytesIO (Flask send_file로 바로 전달 가능)
    """
    doc = Document()

    # 기본 폰트
    normal = doc.styles["Normal"]
    normal.font.name = "맑은 고딕"
    normal.font.size = Pt(10.5)
    rpr = normal.element.get_or_add_rPr()
    rFonts = rpr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = rpr.makeelement(qn("w:rFonts"), {})
        rpr.append(rFonts)
    rFonts.set(qn("w:eastAsia"), "맑은 고딕")

    for section in doc.sections:
        section.left_margin = Cm(2)
        section.right_margin = Cm(2)
        section.top_margin = Cm(1.8)
        section.bottom_margin = Cm(1.8)

    # ---- 표지 ----
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("AI 노출 진단 보고서")
    _set_korean_font(run, size=22, bold=True, color=NAVY)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(data.get("hostname", ""))
    _set_korean_font(run, size=13, bold=True)

    created_at = data.get("created_at", "")
    company = data.get("company_name") or "-"
    info_lines = [
        f"진단 대상 URL: {data.get('final_url', data.get('input_url',''))}",
        f"회사명: {company}",
        f"진단 일시: {created_at}",
        f"보고서 생성: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
    ]
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for i, line in enumerate(info_lines):
        if i > 0:
            p.add_run().add_break()
        run = p.add_run(line)
        _set_korean_font(run, size=10, color=DIM)

    doc.add_paragraph()

    # ---- 종합 점수 ----
    _heading(doc, "1. 종합 점수")
    _score_table(doc, data["geo_score"], data["seo_score"], data["aeo_score"],
                 data["overall_score"], data["grade"])

    # ---- 경영자 요약 ----
    brief = rep.get("brief", {})
    _heading(doc, "2. 경영자 요약")
    _para(doc, brief.get("headline", ""), size=12, bold=True, color=NAVY)
    _para(
        doc,
        f"가장 강한 영역: {brief.get('strongest_label','-')} ({brief.get('strongest_score','-')}점)   "
        f"/   가장 약한 영역: {brief.get('weakest_label','-')} ({brief.get('weakest_score','-')}점)",
    )
    _para(doc, f"약점의 주요 원인: {brief.get('weakest_reasons', '-')}")
    _para(doc, brief.get("risk_text", ""))

    # ---- 100점을 위해 개선해야 할 사항 ----
    _heading(doc, "3. 100점을 위해 개선해야 할 사항")
    _para(
        doc,
        "감점이 큰 순서대로 정리했습니다. 위에서부터 처리할수록 점수가 빠르게 오릅니다.",
        size=9.5, color=DIM,
    )
    all_actions = report_mod.build_priority_actions(
        data["geo_items"], data["seo_items"], data["aeo_items"], top_n=999
    )
    if all_actions:
        rows = []
        for a in all_actions:
            rows.append([
                a["rank"],
                AXIS_KOR.get(a["axis"], a["axis"]),
                a["label"],
                f"-{a['lost_points']}점",
                a["impact"],
                a["difficulty"],
                a["time_estimate"],
            ])
        _items_table(
            doc, rows,
            ["순위", "영역", "항목", "감점", "영향도", "난이도", "예상 소요시간"],
            col_widths=[1, 2.3, 3.5, 1.5, 1.3, 1.3, 3.5],
        )
        doc.add_paragraph()

        _heading(doc, "3-1. 항목별 상세 개선 방법", level=2)
        for a in all_actions:
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.space_after = Pt(2)
            run = p.add_run(f"[{a['rank']}] {AXIS_KOR.get(a['axis'], a['axis'])} · {a['label']}  (-{a['lost_points']}점)")
            _set_korean_font(run, size=11, bold=True, color=NAVY)

            _para(doc, f"현재 상태: {a['detected']}", size=9.5, color=DIM, space_after=2)
            if a.get("why"):
                _para(doc, f"왜 감점되었나: {a['why']}", size=9.5, space_after=2)
            if a.get("fix"):
                _para(doc, f"개선 방법: {a['fix']}", size=9.5, space_after=2)
            if a.get("source"):
                _para(doc, f"판정 근거: {a['source']}", size=8.5, color=DIM, space_after=4)
    else:
        _para(doc, "모든 항목을 통과했습니다. 개선이 필요한 항목이 없습니다.")

    # ---- 이미 잘 하고 있는 것 ----
    flat_all = report_mod._flatten_items(data["geo_items"], data["seo_items"], data["aeo_items"])
    passed = [it for it in flat_all if it["points"] >= it["max"]]
    if passed:
        _heading(doc, "4. 이미 잘 하고 있는 것")
        rows = [[AXIS_KOR.get(it["axis"], it["axis"]), it["label"], f"{it['points']}/{it['max']}점"] for it in passed]
        _items_table(doc, rows, ["영역", "항목", "점수"], col_widths=[3, 8, 2.5])

    # ---- 예상 점수 상승 ----
    proj = rep.get("projection")
    if proj:
        _heading(doc, "5. 우선순위 상위 3개만 개선해도")
        before = proj["before"]
        after = proj["after"]
        rows = [
            ["현재", f"{before['geo']}", f"{before['seo']}", f"{before['aeo']}", f"{before['overall']} ({before['grade']}등급)"],
            ["개선 후 예상", f"{after['geo']}", f"{after['seo']}", f"{after['aeo']}", f"{after['overall']} ({after['grade']}등급)"],
        ]
        _items_table(doc, rows, ["구분", "GEO", "SEO", "AEO", "종합"], col_widths=[3, 2, 2, 2, 3.5])
        _para(doc, f"예상 상승 폭: +{proj['delta']}점", size=10, bold=True, color=NAVY, space_before=6)

    # ---- 30일 실행 계획 ----
    plan = rep.get("plan_30day")
    if plan:
        _heading(doc, "6. 30일 실행 계획")
        rows = [[f"{w['week']}주차", w["phase"], w["task"], w["detail"]] for w in plan]
        _items_table(doc, rows, ["주차", "단계", "할 일", "상세"], col_widths=[1.5, 3, 3.5, 6])

    # ---- 꼬리말 ----
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("본 보고서는 (주)쓰리웨이 AI 노출 진단 도구가 자동으로 생성했습니다.")
    _set_korean_font(run, size=8.5, color=DIM)

    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf
