import { test } from "node:test";
import assert from "node:assert/strict";
import { encode } from "../src/wire/frames.js";
import { writeRecord, type Record } from "../src/wire/records.js";
import { attribute, attributeVolume } from "../src/trials/attribution.js";
import { inspect, issue, verify } from "../src/evidence/package.js";
import { collect } from "../src/trials/collect.js";
import type { Volume } from "../src/trials/collect.js";
import { run, records, volume } from "./sample.js";

function runRows(id: number): Record[] {
  return records().map(row => ({ ...row, run: id }));
}

/**
 * Interleave two complete trials in one damaged volume. Both restart their
 * physical frame sequences at 1, and a stray checksum-valid frame lands after
 * the second seal, outside any sealed region.
 */
function interleavedVolume(): { volume: Volume; stray: Record } {
  const first = runRows(19);
  const second = runRows(22);
  const parts: Buffer[] = [];
  first.forEach((row, index) => parts.push(writeRecord(row, index + 1, 2)));
  second.forEach((row, index) => parts.push(writeRecord(row, index + 1, 1)));
  const stray: Record = { kind: "sample", run: 19, probe: 1, at: 10, reading: 77 };
  parts.push(writeRecord(stray, 400, 2));
  return { volume: { label: "Shared", bytes: Buffer.concat(parts) }, stray };
}

test("interleaved trials in one volume no longer drop same-sequence frames", () => {
  const { volume: shared } = interleavedVolume();
  const intake = collect([shared]);
  assert.equal(intake.issues.length, 0);
  const runs = new Set(intake.records.map(item => item.record.run));
  assert.deepEqual([...runs].sort(), [19, 22]);
  // Each trial keeps all of its records despite physical sequences restarting.
  for (const id of [19, 22]) {
    assert.equal(intake.records.filter(item => item.record.run === id &&
      !(item.record.kind === "sample" && (item.record as { reading: number }).reading === 77)).length,
      records().length);
  }
  assert.equal(inspect([shared], 19).report.canIssue, true);
  assert.equal(inspect([shared], 22).report.canIssue, true);
  const receipt = issue([shared], 19);
  assert.deepEqual(verify([shared], receipt), { verified: true });
});

test("attribution confirms each sealed region and keeps the stray frame pending", () => {
  const { volume: shared } = interleavedVolume();
  const result = attributeVolume(shared);
  assert.equal(result.label, "Shared");
  assert.equal(result.runs.length, 2);
  const [a, b] = result.runs;
  assert.equal(a.run, 19);
  assert.equal(a.sealed, true);
  assert.equal(b.run, 22);
  assert.equal(b.sealed, true);
  // The sealed region spans open frame through seal frame for each trial.
  assert.ok(a.region && a.region.start < a.region.end);
  assert.ok(b.region && b.region.openOffset >= a.region!.end);
  // Every frame inside a sealed region is confirmed and windows are usable.
  assert.equal(a.confirmedCount, records().length);
  assert.equal(b.confirmedCount, records().length);
  assert.ok(a.report && a.report.canIssue);
  assert.ok(b.report && b.report.canIssue);
  assert.deepEqual(a.report.zones.map(zone => [zone.zone, zone.windows[0].from, zone.windows[0].to]),
    [[5, 10, 22], [6, 10, 22]]);
  assert.ok(a.confirmedSpans.length > 0);
  // The stray post-seal frame is byte-readable but attribution is ambiguous.
  assert.equal(a.pending.length, 1);
  assert.equal(a.pending[0].reason, "outside-sealed-region");
  assert.equal(a.pending[0].frames[0].sequence, 400);
  const allPending = result.pending;
  assert.equal(allPending.length, 1);
  assert.equal(allPending[0].reason, "outside-sealed-region");
  assert.deepEqual([allPending[0].start, allPending[0].end],
    [a.pending[0].start, a.pending[0].end]);
});

test("an unsealed run keeps its readable frames pending instead of confirming them", () => {
  const sealed = runRows(19);
  const openOnly: Record[] = runRows(22).filter(row => row.kind === "open" || row.kind === "sensor");
  const shared = volume("Mixed", [...sealed, ...openOnly]);
  const result = attributeVolume(shared);
  const [sealedRun, openRun] = result.runs;
  assert.equal(sealedRun.sealed, true);
  assert.equal(sealedRun.pending.length, 0);
  assert.equal(openRun.sealed, false);
  assert.equal(openRun.region, null);
  assert.ok(openRun.problems.includes("run is unsealed"));
  assert.equal(openRun.confirmedCount, 0);
  // Adjacent pending frames are merged into ranges; count the frames inside.
  assert.equal(openRun.pending.reduce((n, range) => n + range.frames.length, 0), openOnly.length);
  assert.ok(openRun.pending.every(range => range.reason === "unsealed-run"));
  // Same frames surface once in the volume-wide pending view.
  assert.equal(result.pending.reduce((n, range) => n + range.frames.length, 0), openOnly.length);
});

test("damaged headers are reported as faults while neighbouring trials stay confirmed", () => {
  const first = runRows(19);
  const second = runRows(22);
  const damaged = first.map((row, index) => writeRecord(row, index + 1));
  // Corrupt one frame header so the scanner must recover past it.
  damaged[10][19] ^= 0x80;
  const shared: Volume = {
    label: "Cracked",
    bytes: Buffer.concat([Buffer.concat(damaged), Buffer.concat(second.map((row, i) => writeRecord(row, i + 1)))]),
  };
  const result = attributeVolume(shared);
  assert.ok(result.rejectedCandidates >= 1);
  assert.ok(result.faults.some(fault => fault.code === "checksum"));
  const [a, b] = result.runs;
  assert.equal(a.run, 19);
  assert.equal(a.sealed, true);
  assert.equal(a.confirmedCount, records().length - 1);
  assert.equal(b.run, 22);
  assert.equal(b.confirmedCount, records().length);
  // Trial 19 still has usable, confirmed windows on the surviving zone.
  assert.ok(a.report!.zones.some(zone => zone.windows.length > 0));
});

test("a 4 MiB volume with thousands of damaged headers is attributed within five seconds", () => {
  const first = runRows(19);
  const second = runRows(22);
  const parts: Buffer[] = [];
  // Thousands of corrupted frame headers that each fail validation.
  const bad = writeRecord(first[0], 1);
  bad[5] = 255;
  const damaged: Buffer[] = [];
  for (let i = 0; i < 3000; i++) damaged.push(Buffer.from(bad));
  parts.push(Buffer.concat(damaged));
  first.forEach((row, index) => parts.push(writeRecord(row, index + 1)));
  second.forEach((row, index) => parts.push(writeRecord(row, index + 1)));
  const bytes = Buffer.concat(parts);
  assert.ok(bytes.length <= 4 * 1024 * 1024, "test volume stays within 4 MiB");
  const started = Date.now();
  const result = attributeVolume({ label: "Heavy", bytes });
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 5000, "attribution finished in " + elapsed + " ms");
  assert.ok(result.rejectedCandidates >= 3000);
  assert.equal(result.runs.length, 2);
  assert.ok(result.runs.every(entry => entry.sealed && entry.confirmedCount === records().length));
  assert.equal(result.pending.length, 0);
});

test("attribution rejects duplicate volume labels", () => {
  const a = volume("Same", runRows(19));
  const b = volume("Same", runRows(22));
  assert.throws(() => attribute([a, b]), /duplicate volume label/);
});

test("semantically invalid but checksum-valid frames are retained as pending", () => {
  const good = volume("Odd", runRows(19));
  // A checksum-valid frame whose payload fails semantic record validation.
  const invalid = encode("open", 99, 2, Buffer.alloc(18));
  const merged: Volume = { label: "Odd", bytes: Buffer.concat([good.bytes, invalid]) };
  const result = attributeVolume(merged);
  assert.equal(result.pending.length, 1);
  assert.equal(result.pending[0].reason, "semantic");
  assert.equal(result.pending[0].frames[0].sequence, 99);
  // The valid trial remains fully confirmed.
  assert.equal(result.runs[0].confirmedCount, records().length);
});
