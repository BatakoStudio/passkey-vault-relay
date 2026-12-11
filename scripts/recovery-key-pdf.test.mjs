import assert from "node:assert/strict";
import { test } from "node:test";
import { recoveryKeyPdf } from "./fixtures/recovery-key-pdf.mjs";

test("recovery PDF contains the paired key and valid byte offsets", () => {
  const key = "ab".repeat(32);
  const pdf = recoveryKeyPdf(2, "cd".repeat(8), key);
  assert.ok(pdf.includes(key));
  assert.ok(pdf.includes("Generation: 2   Set ID: " + "cd".repeat(8)));
  const start = Number(pdf.match(/startxref\n(\d+)/)[1]);
  assert.ok(pdf.slice(start).startsWith("xref\n"));
  for (const [index, line] of pdf.slice(start).split("\n").slice(3, 8).entries()) {
    assert.ok(pdf.slice(Number(line.slice(0, 10))).startsWith((index + 1) + " 0 obj\n"));
  }
  assert.throws(() => recoveryKeyPdf(2, "cd".repeat(8), ") Tj"), /Invalid/);
});
