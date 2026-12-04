import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import {
  comparisonScope,
  DestinationControlComparison,
  validateComparison,
} from "./DestinationControlComparison";
import type { DestinationComparison } from "./DestinationControlComparison";
import { DestinationCapabilities } from "./DestinationCapabilities";

test("renders all parity families and candidates when the record is unavailable", () => {
  const data = {
    scope: comparisonScope,
    state: "unavailable",
    reason: "collector_record_invalid_or_unreadable",
  } as const;
  validateComparison(data);
  const view = renderToStaticMarkup(
    createElement(DestinationControlComparison, { data, tick: Date.now() }),
  );
  for (const item of [
    "앱 간 접근 거부",
    "시크릿 회전·폐기",
    "송신·관리망 격리",
    "TLS 상대 검증",
    "저장 암호화 키 접근 통제",
    "감사 로그 수집·무결성",
    "백업 복원·데이터 무결성",
    "관측 데이터 수집·전달",
    "장애 복구·가용성",
    "관리형 데이터베이스",
    "관리형 객체 저장소",
    "목적지 내부 AI 추론",
  ]) {
    expect(view).toContain(item);
  }
  expect(view).toContain("추가 근거 필요");
  expect(view).not.toContain("검토 근거 확인");
});

test("rejects claims with incomplete control data or an execution grant", () => {
  for (const authorizes_execution of [true, false]) {
    const incomplete = {
      scope: comparisonScope,
      state: "fresh",
      observed_at: "2026-12-05T00:00:00Z",
      valid_until: "2026-12-05T01:00:00Z",
      record_sha256: "a".repeat(64),
      cleanup_verified: true,
      authorizes_execution,
      direction: {},
      controls: {},
      options: {},
    };
    expect(() =>
      validateComparison(incomplete as DestinationComparison),
    ).toThrow();
  }
});

test("shows the destination checklist on an app without a registered report", () => {
  const view = renderToStaticMarkup(
    createElement(DestinationCapabilities, { tick: Date.now() }),
  );
  expect(view).toContain("이 앱에 등록된 비교 기록이 없습니다.");
  expect(view).toContain("백업 복원·데이터 무결성");
  expect(view).not.toContain("유지 확인");
});
