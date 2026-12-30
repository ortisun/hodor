import assert from "node:assert/strict";
import test from "node:test";
import { screenshot } from "../screenshot.mjs";

test("the suite receives a full-page JPEG data URL", async () => {
  const page = {
    async screenshot(options) {
      assert.deepEqual(options, { fullPage: true, type: "jpeg", quality: 90 });
      return Buffer.from([0xff, 0xd8, 0xff]);
    },
  };
  assert.equal(await screenshot(page), "data:image/jpeg;base64,/9j/");
});

test("the upload limit includes both base64 and the data URL prefix", async () => {
  const qualities = [];
  const result = await screenshot({
    async screenshot({ quality }) {
      qualities.push(quality);
      return Buffer.alloc(quality === 90 ? 375_000 : 374_982);
    },
  });
  assert.deepEqual(qualities, [90, 75]);
  assert.equal(Buffer.byteLength(result), 499_999);
});

test("an oversized image fails the plan instead of skipping evidence", async () => {
  const qualities = [];
  await assert.rejects(screenshot({
    async screenshot({ quality }) {
      qualities.push(quality);
      return Buffer.alloc(500_000);
    },
  }), /500 KB/);
  assert.deepEqual(qualities, [90, 75, 55]);
});
