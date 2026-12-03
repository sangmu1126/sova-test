"""Self-contained HTML for reviewing resource forecasts and supplied readbacks."""

from html import escape
import json


_LABELS = {
    "ASSUMPTIONS_MET": "가정 충족",
    "INCOMPATIBLE": "필수 조건 위반",
    "NEEDS_EVIDENCE": "정보 필요",
    "NOT_MODELED": "모델에 없음",
    "LOWEST_ACROSS_RANGES": "비용 범위 전체에서 최저",
    "RANGES_OVERLAP": "비용 범위가 겹침",
    "COST_INPUT_MISSING": "비용 입력 누락",
    "ONLY_ONE_ASSUMPTION_MATCH": "조건을 충족하는 후보 한 개",
    "NO_ASSUMPTION_MATCH": "조건을 충족하는 후보 없음",
    "POLICY_BLOCKED": "정책 위반",
    "DRIFT": "예상과 다름",
    "INCOMPLETE": "관측 누락",
    "REVIEW_REQUIRED": "재검토 필요",
    "MATCH_WITHIN_INPUT": "입력 범위에서 일치",
    "MISSING": "누락",
    "DIFFERS": "차이",
    "NEW_INFORMATION": "새 정보",
    "REQUIREMENT_VIOLATED": "필수 조건 위반",
    "supported": "충족",
    "unsupported": "미충족",
    "unknown": "미확정",
    "matched": "현재 배치에 연결됨",
    "stale": "이전 배치를 참조함",
    "missing": "경로 정보 없음",
}

_STYLE = """
:root { color-scheme: light; font: 16px/1.55 system-ui, sans-serif;
  color: #15284b; background: #f3f6fb; }
body { margin: 0 auto; max-width: 1120px; padding: 2.5rem 1.2rem 4rem; }
a { color: #2648ae; }
header { border-bottom: 1px solid #d8e2f1; margin-bottom: 1.5rem; padding-bottom: 1rem; }
h1 { font-size: clamp(1.8rem, 4vw, 2.6rem); margin: .3rem 0; }
h2 { margin-top: 1.7rem; font-size: 1.35rem; }
h3 { font-size: 1rem; }
p { margin: .45rem 0 .8rem; }
.scope { color: #46608a; font-weight: 650; }
.panel, details { background: white; border: 1px solid #d8e2f1; border-radius: .75rem;
  margin: .75rem 0; padding: .8rem 1rem; }
summary { cursor: pointer; font-weight: 700; padding: .25rem 0; }
summary:focus-visible { outline: 3px solid #4d74ec; outline-offset: 3px; }
code { font-size: .85em; overflow-wrap: anywhere; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; text-align: left; }
th { white-space: nowrap; background: #eaf0fb; }
td, th { padding: .65rem; border-bottom: 1px solid #d8e2f1; vertical-align: top; }
td { overflow-wrap: anywhere; }
@media (max-width: 38rem) {
  body { padding: 1rem .75rem 2rem; }
  table, tbody, tr { display: block; }
  thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  tr { border-top: 1px solid #d8e2f1; padding: .55rem 0; }
  td { display: grid; grid-template-columns: 6rem minmax(0, 1fr);
    align-items: start; gap: .5rem; padding: .25rem 0; border: 0; }
  td::before { content: attr(data-label); color: #46608a; font-weight: 650; }
}
"""


def _text(value):
    if value is None:
        value = "미확인"
    elif isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False)
    elif type(value) is bool:
        value = "예" if value else "아니요"
    return escape(str(value))


def _label(value):
    return _LABELS.get(value, value)


def _table(headers, rows):
    if not rows:
        return "<p>표시할 항목 없음</p>"
    head = "".join(f'<th scope="col">{_text(h)}</th>' for h in headers)
    body = "".join(
        "<tr>"
        + "".join(
            f'<td data-label="{_text(label)}">{_text(cell)}</td>'
            for label, cell in zip(headers, row, strict=True)
        )
        + "</tr>"
        for row in rows
    )
    return f'<div class="scroll"><table role="table"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _page(title, banner, digest, content):
    return (
        '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        """content="default-src 'none'; style-src 'unsafe-inline'">"""
        f"<title>{_text(title)} · Sova</title><style>{_STYLE}</style></head><body>"
        f'<header><p class="scope">Sova · {_text(banner)}</p><h1>{_text(title)}</h1>'
        f"<p>시나리오 <code>{_text(digest)}</code></p></header>"
        f"<main>{content}</main></body></html>"
    )


def _candidate(candidate, areas, *, expanded):
    title = f"{candidate['id']} · {_label(candidate['status'])}"
    retained = ", ".join(candidate["source_providers_still_used"]) or "없음"
    capacity = candidate["capacity"]
    capacity_table = (
        "<h3>환경별 용량 가정</h3>"
        + _table(
            ("환경", "단위", "확인된 수요", "사용 가능량", "누락 수요", "가정"),
            [
                (
                    row["environment"],
                    row["dimension"],
                    row["known_demand"],
                    row["available"],
                    ", ".join(row["missing_demand"]) or "없음",
                    _label(row["assumption"]),
                )
                for row in capacity
            ],
        )
        if capacity
        else ""
    )
    body = (
        f"<p>현재 모델에서 계속 사용하는 출발지 공급자 · {_text(retained)}</p>"
        "<h3>영역별 가정</h3>"
        + _table(
            ("영역", "판정"),
            [(area["title"], _label(candidate["areas"][area["id"]])) for area in areas],
        )
        + capacity_table
        + "<h3>확인할 조건</h3>"
        + _table(
            ("영역", "대상", "조건", "상태"),
            [
                (row["area"], row["subject"], row["code"], _label(row["assumption"]))
                for row in candidate["incompatible"] + candidate["unknown"]
            ],
        )
        + "<h3>예상 리소스</h3>"
        + _table(
            ("리소스", "예상 환경", "백엔드", "기존 환경", "예상 위치"),
            [
                (
                    r["id"],
                    r["environment"],
                    r["backend"],
                    r["source_environment"],
                    r["locations"],
                )
                for r in candidate["resources"]
            ],
        )
        + "<h3>의존 경로</h3>"
        + _table(
            ("경로", "환경 간 연결", "연결 가정", "가정 적용 범위"),
            [
                (
                    f"{link['from']} → {link['to']}",
                    link["cross_environment"],
                    _label(link["support"]),
                    _label(link["path_binding"]),
                )
                for link in candidate["dependencies"]
            ],
        )
    )
    opened = " open" if expanded else ""
    return f"<details{opened}><summary>{_text(title)}</summary>{body}</details>"


def render_forecast(report):
    comparison = report["cost_comparison"]
    decision = _label(comparison["status"])
    if comparison["lowest"] is not None:
        decision += f" · {comparison['lowest']}"
    rows = []
    for candidate in report["candidates"]:
        total = candidate["cost"]["total_minor"]
        cost = None if total is None else f"{total[0]:,}–{total[1]:,}"
        rows.append((candidate["id"], _label(candidate["status"]), cost))
    content = (
        '<section class="panel"><h2>배치 후보 비교</h2>'
        f"<p>비용 비교 · {_text(decision)}</p>"
        f"<p>{_text(report['horizon_months'])}개월 · {_text(report['currency'])} 최소 단위</p>"
        f"<p>{_text(report['cost_basis'])}</p>"
        + _table(("후보", "가정 판정", "비용 범위"), rows)
        + "</section><section><h2>배치별 구성과 검증 항목</h2>"
        + "".join(
            _candidate(
                candidate,
                report["verification_requirements"],
                expanded=candidate["id"] == comparison["lowest"],
            )
            for candidate in report["candidates"]
        )
        + "</section>"
    )
    return _page(
        report["application"],
        "예상 배치 · 실행 권한 없음",
        report["scenario_digest"],
        content,
    )


def render_review(report):
    rows = [
        (
            issue["subject"],
            issue["field"],
            _label(issue["status"]),
            issue["expected"],
            issue["supplied"],
            issue["required"],
        )
        for issue in report["issues"]
    ]
    content = (
        '<section class="panel"><h2>관측 대조 결과</h2>'
        f"<p>판정 · {_text(_label(report['status']))}</p>"
        f"<p>기존 배치 가정 · {_text(_label(report['input_assumption_status']))}</p>"
        f"<p>관측 시각 · {_text(report['observed_at'])}</p>"
        f"<p>관측 파일 <code>{_text(report['readback_digest'])}</code></p>"
        + _table(("대상", "항목", "상태", "예상", "수집 입력", "필수"), rows)
        + "</section>"
    )
    return _page(
        report["candidate_id"],
        "입력 관측 대조 · 인증되지 않은 증거",
        report["scenario_digest"],
        content,
    )
