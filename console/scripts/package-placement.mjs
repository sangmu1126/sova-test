import { lstat, readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";

const MAX_INPUT_BYTES = 4 * 1024 * 1024;
const distribution = new URL("../dist/", import.meta.url);
const policy = [
  "default-src 'none'",
  "script-src data:",
  "style-src 'unsafe-inline' data:",
  "font-src data:",
  "img-src data:",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

async function regularText(path) {
  const stat = await lstat(path);
  if (!stat.isFile() || stat.size > MAX_INPUT_BYTES)
    throw new Error("A bounded regular file is required.");
  return readFile(path, "utf8");
}

async function asset(index, pattern, mime) {
  const matches = [...index.matchAll(pattern)];
  if (matches.length !== 1)
    throw new Error(
      "Build the console as one script and one style asset first.",
    );
  const location = new URL(`assets/${matches[0][1]}`, distribution);
  const raw = await regularText(location);
  return `data:${mime};base64,${Buffer.from(raw, "utf8").toString("base64")}`;
}

async function main() {
  const { values } = parseArgs({
    options: { workspace: { type: "string" }, output: { type: "string" } },
  });
  if (!values.workspace || !values.output)
    throw new Error(
      "Usage: node scripts/package-placement.mjs --workspace FILE --output HTML",
    );
  const index = await regularText(new URL("index.html", distribution));
  const workspace = await regularText(values.workspace);
  const input = JSON.parse(workspace);
  if (
    input?.mode !== "offline_placement_workspace" ||
    input?.authorizes_execution !== false ||
    input?.live_verified !== false
  )
    throw new Error("An offline workspace file is required.");

  const scriptUrl = await asset(
    index,
    /<script [^>]*src="\/console\/assets\/([\w-]+\.js)"[^>]*>/g,
    "text/javascript",
  );
  const styleUrl = await asset(
    index,
    /<link [^>]*href="\/console\/assets\/([\w-]+\.css)"[^>]*>/g,
    "text/css",
  );
  const data = JSON.stringify(input).replaceAll("<", "\\u003c");
  const html = `<!doctype html>
<html lang="ko" data-sova-preview="offline">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <meta http-equiv="Content-Security-Policy" content="${policy}">
  <title>Sova · 오프라인 배치 검토</title>
  <link rel="stylesheet" href="${styleUrl}">
</head>
<body>
  <div id="root"></div>
  <script type="application/json" id="offline-placement-input">${data}</script>
  <script type="module" src="${scriptUrl}"></script>
</body>
</html>
`;
  await writeFile(values.output, html, { encoding: "utf8", flag: "wx" });
}

try {
  await main();
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
}
