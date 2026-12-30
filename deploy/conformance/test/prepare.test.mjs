import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// Stand in for Docker, Playwright and the clock. No runner settings or network required.
function prepare(t, target, failures, missing = false) {
  const dir = mkdtempSync(join(tmpdir(), "hodor-prepare-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const name of ["docker", "npx", "sleep"]) {
    writeFileSync(join(dir, name), `#!/bin/sh
echo "${name} $*" >> "$DIR/log"
case "$1" in
  image) exit "$MISSING" ;;
  10|30|90) exit 0 ;;
esac
echo attempt >> "$DIR/attempts"
if [ "$(wc -l < "$DIR/attempts")" -le "$FAILURES" ]; then exit 17; fi
`, { mode: 0o755 });
  }
  const result = spawnSync("bash", ["prepare.sh", target], {
    cwd: new URL("../", import.meta.url),
    env: {
      PATH: dir + ":" + process.env.PATH, DIR: dir, HODOR_IMAGE: "hodor:conformance",
      FAILURES: String(failures), MISSING: missing ? "1" : "0",
    },
  });
  return { status: result.status, calls: readFileSync(join(dir, "log"), "utf8").trim().split("\n") };
}

const inspect = "docker image inspect hodor:conformance";
const pull = "docker compose -f compose.yaml pull --policy missing";
const install = "npx playwright install --with-deps chromium";

test("a missing local artifact stops before any pull", (t) => {
  assert.deepEqual(prepare(t, "images", 0, true), { status: 1, calls: [inspect] });
});

test("a registry outage retries only missing images and stops on success", (t) => {
  assert.deepEqual(prepare(t, "images", 2), {
    status: 0, calls: [inspect, pull, "sleep 10", pull, "sleep 30", pull],
  });
});

test("a successful installation needs no delay", (t) => {
  assert.deepEqual(prepare(t, "browser", 0), { status: 0, calls: [install] });
});

test("a persistent installation error reaches the job after the last attempt", (t) => {
  assert.deepEqual(prepare(t, "browser", 4), {
    status: 17, calls: [install, "sleep 10", install, "sleep 30", install, "sleep 90", install],
  });
});
