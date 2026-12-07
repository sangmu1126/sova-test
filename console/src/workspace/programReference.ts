export type ProgramReference = {
  program_sha256: string;
  run: {
    run_id: string;
    cutover_operation_id: string;
    postcheck_operation_id: string;
  };
};

const invalid = "등록된 검증 프로그램의 참조 JSON을 확인하세요.";
const keysOf = (value: unknown) =>
  value && typeof value === "object" && !Array.isArray(value)
    ? Object.keys(value).sort().join(",")
    : "";

export function programReference(text: string): ProgramReference | undefined {
  if (text.length > 8192) throw new Error(invalid);
  if (!text.trim()) return undefined;
  let value: ProgramReference;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(invalid);
  }
  if (
    keysOf(value) !== "program_sha256,run" ||
    typeof value.program_sha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.program_sha256) ||
    keysOf(value.run) !== "cutover_operation_id,postcheck_operation_id,run_id"
  )
    throw new Error(invalid);
  const { run_id, cutover_operation_id, postcheck_operation_id } = value.run;
  if (
    ![run_id, cutover_operation_id, postcheck_operation_id].every(
      (id, index) =>
        typeof id === "string" &&
        id.length > 0 &&
        id.length <= (index === 0 ? 128 : 256) &&
        id === id.trim() &&
        !/[\u0000-\u001f\u007f]/.test(id),
    ) ||
    cutover_operation_id === postcheck_operation_id
  )
    throw new Error(invalid);
  return value;
}
