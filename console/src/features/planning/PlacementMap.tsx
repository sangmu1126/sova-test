import { useMemo, useState } from "react";
import { WorkloadMap } from "../../components/WorkloadMap";
import type { Health, Topology } from "../../types";
import { placementImpact } from "./placementImpact";
import type { Impact } from "./placementImpact";
import type { Candidate } from "./workspace";

const nodeKey = (id: string) => `placement:${id}`;
const linkState: Record<string, "flow" | "error" | "idle"> = {
  supported: "flow",
  unsupported: "error",
  unknown: "idle",
};
const linkLabel: Record<string, string> = {
  supported: "가정 충족",
  unsupported: "조건 위반",
  unknown: "미확인",
};
const impactLabel: Record<Impact, string> = {
  DIRECT: "직접 중단 가정",
  REQUIRED_DEPENDENCY: "필수 의존 영향 예상",
  OPTIONAL_DEPENDENCY: "선택 기능 저하 예상",
  NO_DECLARED_IMPACT: "선언 경로 영향 없음",
};
const impactHealth: Record<Impact, Health> = {
  DIRECT: "failed",
  REQUIRED_DEPENDENCY: "impacted",
  OPTIONAL_DEPENDENCY: "impacted",
  NO_DECLARED_IMPACT: "unknown",
};

function layoutByEnvironment(candidate: Candidate) {
  const groups = new Map<string, Candidate["resources"]>();
  for (const node of candidate.resources) {
    const group = groups.get(node.environment) ?? [];
    group.push(node);
    groups.set(node.environment, group);
  }
  const positions: Record<string, { x: number; y: number }> = {};
  let offset = 0;
  for (const group of groups.values()) {
    const columns = Math.min(4, Math.ceil(Math.sqrt(group.length)));
    group.sort((a, b) => Number(b.kind === "edge") - Number(a.kind === "edge"));
    group.forEach(({ id }, index) => {
      positions[nodeKey(id)] = {
        x: offset + (index % columns) * 245,
        y: Math.floor(index / columns) * 165,
      };
    });
    offset += columns * 245 + 50;
  }
  return positions;
}

export function PlacementMap({
  candidate,
  identity,
}: {
  candidate: Candidate;
  identity: string;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  const [failure, setFailure] = useState("");
  const failureOptions = useMemo(() => {
    const environments = [
      ...new Set(candidate.resources.map((node) => node.environment)),
    ].sort();
    return [
      ...environments.map((id) => ({
        id,
        type: "environment" as const,
        label: `환경 · ${id}`,
      })),
      ...candidate.resources.map(({ id }) => ({
        id,
        type: "resource" as const,
        label: `구성 요소 · ${id}`,
      })),
    ];
  }, [candidate.resources]);
  const seed = failureOptions.find(
    ({ id, type }) => `${type}:${id}` === failure,
  );
  const impact = useMemo(
    () => (seed ? placementImpact(candidate, seed) : null),
    [candidate, seed],
  );
  const modeled = candidate.dependencies.every(
    (edge) => edge.required !== undefined,
  );
  const positions = useMemo(() => layoutByEnvironment(candidate), [candidate]);
  const focus = candidate.resources.find((row) => nodeKey(row.id) === selected);
  const topology = useMemo<Topology>(
    () => ({
      nodes: candidate.resources.map((row) => {
        const effect = impact?.get(row.id);
        return {
          key: nodeKey(row.id),
          label: row.id,
          subtitle: row.environment,
          detail: row.backend,
          kind: ["database", "storage"].includes(row.kind)
            ? "storage"
            : row.kind,
          health: effect ? impactHealth[effect] : "unknown",
          statusLabel: effect ? impactLabel[effect] : undefined,
        };
      }),
      edges: candidate.dependencies.map((row) => {
        const related = focus
          ? row.from === focus.id || row.to === focus.id
          : row.cross_environment;
        const affected = impact?.get(row.to);
        const endpointUnavailable =
          affected === "DIRECT" || affected === "REQUIRED_DEPENDENCY";
        return {
          id: nodeKey(row.id),
          source: nodeKey(row.from),
          target: nodeKey(row.to),
          label: related
            ? endpointUnavailable
              ? "영향 예상"
              : linkLabel[row.support]
            : "",
          state: endpointUnavailable
            ? "error"
            : impact
              ? "idle"
              : linkState[row.support],
        };
      }),
    }),
    [candidate, focus, impact],
  );
  const links = focus
    ? candidate.dependencies.filter(
        (row) => row.from === focus.id || row.to === focus.id,
      )
    : [];
  return (
    <section
      className="planning-topology"
      aria-labelledby="placement-map-title"
    >
      <div className="planning-map-heading">
        <h3 id="placement-map-title">예상 워크로드 지도</h3>
        <label>
          구성 요소
          <select
            aria-label="구성 요소"
            value={selected ?? ""}
            onChange={(event) => setSelected(event.target.value || null)}
          >
            <option value="">전체 보기</option>
            {candidate.resources.map((row) => (
              <option key={row.id} value={nodeKey(row.id)}>
                {row.id} · {row.environment}
              </option>
            ))}
          </select>
        </label>
      </div>
      {modeled && (
        <label className="planning-impact-control">
          장애 영향 가정
          <select
            aria-label="장애 영향 가정"
            value={failure}
            onChange={(event) => setFailure(event.target.value)}
          >
            <option value="">정상 배치 가정</option>
            {failureOptions.map(({ id, type, label }) => (
              <option key={`${type}:${id}`} value={`${type}:${id}`}>
                {label}
              </option>
            ))}
          </select>
        </label>
      )}
      <WorkloadMap
        topology={topology}
        selected={selected ? [selected] : []}
        onSelect={(id) =>
          setSelected((current) => (current === id ? null : id))
        }
        identity={identity}
        connected={false}
        view="planned"
        showImpact={impact !== null}
        nodePositions={positions}
      />
      {impact && (
        <p className="planning-impact-summary" role="status">
          직접 중단 가정 {countImpact(impact, "DIRECT")}개 · 필수 의존 영향 예상{" "}
          {countImpact(impact, "REQUIRED_DEPENDENCY")}개 · 선택 기능 저하 예상{" "}
          {countImpact(impact, "OPTIONAL_DEPENDENCY")}개
        </p>
      )}
      {focus && (
        <div className="planning-node-detail" aria-live="polite">
          <strong>
            {focus.id} · {focus.backend}
          </strong>
          <p>
            배치 위치 {focus.source_environment} → {focus.environment}
          </p>
          {impact && (
            <p>{impactLabel[impact.get(focus.id) ?? "NO_DECLARED_IMPACT"]}</p>
          )}
          {!!links.length && (
            <ul>
              {links.map((row) => (
                <li key={row.id}>
                  {row.from} → {row.to} · {linkLabel[row.support]}
                  {row.path_binding === "stale" && " · 이전 배치에 결속된 경로"}
                  {row.path_binding === "missing" && " · 경로 입력 없음"}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

function countImpact(result: Map<string, Impact>, kind: Impact) {
  return [...result.values()].filter((state) => state === kind).length;
}
