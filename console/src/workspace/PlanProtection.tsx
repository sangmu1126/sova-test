import { useEffect, useState } from "react";
import { api } from "./auth";
import { controlTitle } from "./DestinationControlComparison";

const sideLabels = { satisfied: "충족", violated: "위반", unknown: "미확인" };
const results = {
  maintained: "유지",
  improved: "개선",
  regressed: "퇴보",
  unmet: "미충족",
  unverified: "미확인",
};
const summary = {
  satisfied: "현재 근거 충족",
  blocked: "근거 미충족",
  held: "보안 보류",
  expired: "계획 또는 근거 유효기간 만료",
  unbound: "정책 미연결",
  unavailable: "현재 근거를 확인할 수 없음",
};

type Check = {
  requirement_id: string;
  required: boolean;
  source: keyof typeof sideLabels;
  target: keyof typeof sideLabels;
  comparison: keyof typeof results;
};

type Snapshot = {
  plan_id: string;
  plan_digest: string;
  policy_digest: string | null;
  authorizes_execution: false;
  state: keyof typeof summary;
  evaluated_at?: string;
  valid_until?: string;
  checks?: Check[];
};

export function checkProtection(raw: unknown, plan: string, digest: string) {
  const data = raw as Snapshot;
  const message = "계획의 보호 증거를 확인할 수 없습니다.";
  if (
    !data ||
    data.plan_id !== plan ||
    data.plan_digest !== digest ||
    data.authorizes_execution !== false ||
    !Object.hasOwn(summary, data.state)
  )
    throw new Error(message);
  if (
    data.state === "unbound" &&
    data.policy_digest === null &&
    data.checks === undefined
  )
    return data;
  if (!/^[0-9a-f]{64}$/.test(data.policy_digest || ""))
    throw new Error(message);
  if (
    (data.state === "unavailable" || data.state === "expired") &&
    data.checks === undefined
  )
    return data;
  if (
    data.state === "unbound" ||
    data.state === "unavailable" ||
    data.state === "expired" ||
    !Array.isArray(data.checks) ||
    data.checks.length < 7 ||
    data.checks.length > 64 ||
    !(
      Date.parse(data.valid_until || "") > Date.parse(data.evaluated_at || "")
    ) ||
    new Set(data.checks.map((row) => row?.requirement_id)).size !==
      data.checks.length ||
    data.checks.some(
      (row) =>
        !row ||
        typeof row.requirement_id !== "string" ||
        typeof row.required !== "boolean" ||
        !Object.hasOwn(sideLabels, row.source) ||
        !Object.hasOwn(sideLabels, row.target) ||
        !Object.hasOwn(results, row.comparison),
    )
  )
    throw new Error(message);
  if (
    data.state === "satisfied" &&
    data.checks.some(
      (row) =>
        row.required &&
        row.comparison !== "maintained" &&
        row.comparison !== "improved",
    )
  )
    throw new Error(message);
  return data;
}

export function PlanProtection({
  path,
  plan,
  digest,
}: {
  path: string;
  plan: string;
  digest: string;
}) {
  const [data, setData] = useState<Snapshot>();
  const [error, setError] = useState(false);
  const [seq, refresh] = useState(0);
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    setData(undefined);
    setError(false);
    setExpired(false);
    api<unknown>(path + "/protection")
      .then((raw) => {
        const checked = checkProtection(raw, plan, digest);
        if (!active) return;
        setData(checked);
        if (checked.valid_until) {
          const rem = Date.parse(checked.valid_until) - Date.now();
          if (rem <= 0) setExpired(true);
          else
            timer = setTimeout(
              () => setExpired(true),
              Math.min(rem, 2147483647),
            );
        }
      })
      .catch(() => {
        if (active) setError(true);
      });
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [path, plan, digest, seq]);

  return (
    <section aria-label="전환 전 보호 증거">
      <h3>전환 전 보호 증거</h3>
      <button type="button" onClick={() => refresh((value) => value + 1)}>
        증거 새로고침
      </button>
      <p aria-live="polite">
        {error
          ? "증거 조회 실패"
          : data
            ? expired
              ? "증거 유효기간 만료"
              : summary[data.state]
            : "증거 조회 중"}
      </p>
      {!!data?.checks?.length && (
        <table>
          <thead>
            <tr>
              <th scope="col">통제</th>
              <th scope="col">출발지</th>
              <th scope="col">목적지</th>
              <th scope="col">비교</th>
            </tr>
          </thead>
          <tbody>
            {data.checks.map((check) => (
              <tr key={check.requirement_id}>
                <th scope="row">
                  {controlTitle(check.requirement_id)}
                  {!check.required && " (선택)"}
                </th>
                <td>{sideLabels[check.source]}</td>
                <td>{sideLabels[check.target]}</td>
                <td>{results[check.comparison]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data?.evaluated_at && (
        <p>
          평가 {data.evaluated_at} · 유효 기한 {data.valid_until}
        </p>
      )}
    </section>
  );
}
