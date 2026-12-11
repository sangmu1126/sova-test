import { useEffect, useState } from "react";
import { CircleHelp, FileCheck2 } from "lucide-react";
import { request } from "../api";
import { readiness } from "../readiness";
import type { Readiness, RunVerification } from "../readiness";

const runReasons: Record<
  Extract<RunVerification, { status: "incomplete" }>["reason"],
  string
> = {
  evidence_missing: "같은 실행의 필수 검증 근거 누락",
  client_completion_missing: "독립 클라이언트 완료 영수증 미확인",
  cutover_unverified: "전환 영수증 미확인",
  postcheck_unverified: "전환 후 검증 영수증 미확인",
  active_security_hold: "활성 보안 보류",
  hold_state_unverified: "보안 보류 원장 미확인",
};

const loadPreview = (signal: AbortSignal) =>
  request<unknown>("/api/migration/readiness", undefined, signal);

export function ProgramReadiness({
  loadReadiness = loadPreview,
  native = false,
}: {
  loadReadiness?: (signal: AbortSignal) => Promise<unknown>;
  native?: boolean;
} = {}) {
  const [data, setData] = useState<Readiness | null>(null);
  const [received, setReceived] = useState(0);
  const [tick, setTick] = useState(Date.now());
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    let busy = false;
    let controller: AbortController | null = null;
    async function load() {
      if (busy) return;
      busy = true;
      controller = new AbortController();
      const timer = setTimeout(() => controller?.abort(), 9000);
      try {
        const next = readiness(await loadReadiness(controller.signal));
        if (
          native &&
          next.status === "connected" &&
          next.evidence_boundary !== "registered_program_signed_observations"
        )
          throw new Error("등록된 프로그램의 서명 근거를 확인하지 못했습니다.");
        if (active) {
          setData(next);
          setError("");
          setReceived(Date.now());
        }
      } catch (e) {
        if (active) {
          setReceived(0);
          setError(e instanceof Error ? e.message : "검증 목록 연결 미확인");
        }
      } finally {
        clearTimeout(timer);
        busy = false;
      }
    }
    void load();
    const poll = setInterval(() => void load(), 5000);
    const clock = setInterval(() => setTick(Date.now()), 1000);
    return () => {
      active = false;
      controller?.abort();
      clearInterval(poll);
      clearInterval(clock);
    };
  }, [loadReadiness, native]);
  const current =
    !!received &&
    tick - received < 12000 &&
    data?.status === "connected" &&
    tick < Date.parse(data.expires_at || "");
  const areas = current ? data.report!.areas : data?.catalog || [];
  const run = current && data.report?.run_verification;
  return (
    <section
      className="panel program-readiness"
      aria-label="여섯 영역 검증 의무"
    >
      <div className="panel-heading">
        <FileCheck2 size={19} />
        <h2>전체 이전에 필요한 여섯 영역</h2>
      </div>
      <p>
        경로 전환 성공과 전체 이전 완료를 구분합니다. 아래는 같은 실행본에
        연결해야 할 필수 검증 의무이며, 화면에서 실행 권한을 부여하지 않습니다.
      </p>
      {error && <p role="status">{error}</p>}
      {!current && (
        <p className="readiness-warning">
          <CircleHelp size={14} />
          현재 근거 미확인 · 목록과 과거 이력이 있더라도 통과로 표시하지
          않습니다.
        </p>
      )}
      {native && current && (
        <p aria-label="동일 실행 검증">
          {run ? (
            <>
              동일 실행 <code>{run.run_id}</code> ·{" "}
              {run.status === "verified" ? "검증 완료" : runReasons[run.reason]}
              {run.status === "verified" && (
                <small>
                  <br />
                  전환 영수증 <code>{run.phase_receipts.cutover}</code>
                  <br />
                  전환 후 검증 영수증{" "}
                  <code>{run.phase_receipts.postcheck}</code>
                </small>
              )}
            </>
          ) : (
            "동일 실행 결속 미등록"
          )}
        </p>
      )}
      <div className="readiness-grid">
        {areas.map((area) => {
          const verified = current
            ? area.requirements.filter((r) => r.result === "pass").length
            : 0;
          const excluded = current
            ? area.requirements.filter((r) => r.result === "not_applicable")
                .length
            : 0;
          return (
            <article key={area.id} className="readiness-area">
              <h3>{area.title}</h3>
              <strong>
                {verified} / {area.requirements.length} 검증 통과
                {excluded > 0 && <small> · 적용 제외 {excluded}</small>}
              </strong>
              <details>
                <summary>요구사항·근거 보기</summary>
                <ul>
                  {area.requirements.map((req) => (
                    <li key={req.id}>
                      <span
                        className={`readiness-result ${current ? req.result || "unknown" : "unknown"}`}
                      >
                        {current && req.result === "pass"
                          ? "확인"
                          : current && req.result === "fail"
                            ? "미충족"
                            : current && req.result === "not_applicable"
                              ? "적용 제외 승인"
                              : "미검증"}
                      </span>
                      <span>
                        {req.objective}
                        <small>
                          G{req.due_gate} ·{" "}
                          {req.evidence_id || "연결된 검증 근거 없음"}
                          {current &&
                            req.reason === "independent_exemption_unverified" &&
                            " · 적용 제외 승인 확인 필요"}
                        </small>
                        {current && req.proof && (
                          <small>
                            검증기 {req.proof.verifier} · 관측{" "}
                            {new Date(req.proof.observed_at).toLocaleString(
                              "ko-KR",
                            )}
                            <br />
                            근거 SHA-256{" "}
                            <code>{req.proof.artifact_digest}</code>
                          </small>
                        )}
                        {current && req.proof?.client_completion && (
                          <small>
                            요청 {req.proof.client_completion.requests}건 완료 ·
                            최대 완료{" "}
                            {req.proof.client_completion.maximum_completion_ms}{" "}
                            / {req.proof.client_completion.completion_budget_ms}
                            ms
                            <br />
                            쓰기 정지{" "}
                            {
                              req.proof.client_completion
                                .write_admission_pause_ms
                            }{" "}
                            /{" "}
                            {req.proof.client_completion.write_pause_budget_ms}
                            ms
                          </small>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              </details>
            </article>
          );
        })}
      </div>
      <p className="panel-note">
        {native
          ? "이 앱에 등록된 이전 프로그램과 현재 유효한 서명 검증을 표시합니다."
          : "AWS·VM 시험의 실제 요청 응답을 연결합니다. 운영 이전 자격은 별도로 확인합니다."}
      </p>
    </section>
  );
}
