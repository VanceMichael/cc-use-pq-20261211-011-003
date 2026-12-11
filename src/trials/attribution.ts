import { hash, scan, type Fault, type Frame } from "../wire/frames.js";
import { readRecord, type Open, type Record, type Seal } from "../wire/records.js";
import type { Occurrence, Position, Volume } from "./collect.js";
import { reconcile } from "./reconcile.js";
import { summarize, type Report } from "./windows.js";

export type PendingReason = "outside-sealed-region" | "unsealed-run" | "semantic";

export interface ByteSpan {
  start: number;
  end: number;
}
export interface PendingFrame {
  offset: number;
  length: number;
  sequence: number;
  reason: PendingReason;
  detail: string;
}
export interface PendingRange extends ByteSpan {
  reason: PendingReason;
  frames: PendingFrame[];
}
export interface SealedRegion extends ByteSpan {
  openOffset: number;
  sealOffset: number;
  sealSequence: number;
}
export interface RunAttribution {
  run: number;
  sealed: boolean;
  region: SealedRegion | null;
  problems: string[];
  report: Report | null;
  confirmedCount: number;
  confirmedSpans: ByteSpan[];
  pending: PendingRange[];
}
export interface VolumeAttribution {
  label: string;
  fingerprint: string;
  bytes: number;
  rejectedCandidates: number;
  scanned: number;
  faults: Fault[];
  runs: RunAttribution[];
  pending: PendingRange[];
}

interface Decoded {
  frame: Frame;
  record: Record;
  position: Position;
}
interface SemanticFrame {
  frame: Frame;
  detail: string;
}

export const ATTRIBUTION_BUDGET = 100_000;

function toPosition(label: string, frame: Frame): Position {
  return {
    volume: label, sequence: frame.sequence, offset: frame.offset,
    length: frame.length, fingerprint: frame.fingerprint,
  };
}

function mergeSpans(spans: ByteSpan[]): ByteSpan[] {
  const ordered = [...spans].sort((a, b) => a.start - b.start || a.end - b.end);
  const out: ByteSpan[] = [];
  for (const span of ordered) {
    const last = out[out.length - 1];
    if (last && span.start <= last.end) {
      last.end = Math.max(last.end, span.end);
    } else {
      out.push({ start: span.start, end: span.end });
    }
  }
  return out;
}

function mergePending(frames: PendingFrame[]): PendingRange[] {
  const ordered = [...frames].sort((a, b) => a.offset - b.offset || a.length - b.length);
  const ranges: PendingRange[] = [];
  for (const frame of ordered) {
    const last = ranges[ranges.length - 1];
    if (last && frame.reason === last.reason && frame.offset <= last.end) {
      last.end = Math.max(last.end, frame.offset + frame.length);
      last.frames.push(frame);
    } else {
      ranges.push({
        start: frame.offset, end: frame.offset + frame.length, reason: frame.reason, frames: [frame],
      });
    }
  }
  return ranges;
}

function groupByRun(decoded: Decoded[]): Map<number, Decoded[]> {
  const groups = new Map<number, Decoded[]>();
  for (const item of decoded) {
    const list = groups.get(item.record.run);
    if (list) list.push(item);
    else groups.set(item.record.run, [item]);
  }
  return groups;
}

function uniquePlans(rows: Decoded[]): { plan: Open; at: Decoded }[] {
  const found = new Map<string, { plan: Open; at: Decoded }>();
  for (const item of rows) {
    if (item.record.kind === "open") found.set(JSON.stringify(item.record), { plan: item.record, at: item });
  }
  return [...found.values()];
}

function uniqueSeals(rows: Decoded[]): { seal: Seal; at: Decoded }[] {
  const found = new Map<string, { seal: Seal; at: Decoded }>();
  for (const item of rows) {
    if (item.record.kind === "seal") found.set(JSON.stringify(item.record), { seal: item.record, at: item });
  }
  return [...found.values()];
}

/**
 * Analyse one volume and assign every checksum-valid frame either to a
 * confirmed sealed region of the run named in its authenticated payload, or
 * to a pending ("待核") byte range when the attribution cannot be confirmed.
 */
export function attributeVolume(volume: Volume, candidateBudget: number = ATTRIBUTION_BUDGET): VolumeAttribution {
  const label = volume.label;
  const result = scan(volume.bytes, candidateBudget);
  const decoded: Decoded[] = [];
  const semantic: SemanticFrame[] = [];
  for (const frame of result.frames) {
    try {
      const record = readRecord(frame);
      decoded.push({ frame, record, position: toPosition(label, frame) });
    } catch (error) {
      semantic.push({ frame, detail: (error as Error).message });
    }
  }

  const groups = groupByRun(decoded);
  // Region covered by a sealed run: [first open frame, end of seal frame].
  const regions = new Map<number, { region: SealedRegion | null; problems: string[] }>();
  for (const [run, rows] of groups) {
    const plans = uniquePlans(rows);
    const seals = uniqueSeals(rows);
    const problems: string[] = [];
    if (plans.length !== 1) {
      problems.push(plans.length ? "contradictory run plans" : "missing run plan");
    }
    if (seals.length !== 1) {
      problems.push(seals.length ? "conflicting run seals" : "run is unsealed");
    }
    let region: SealedRegion | null = null;
    if (plans.length === 1 && seals.length === 1) {
      const openFrame = plans[0].at.frame;
      const sealFrame = seals[0].at.frame;
      if (seals[0].seal.finish !== plans[0].plan.finish) problems.push("seal time does not match plan");
      region = {
        start: Math.min(openFrame.offset, sealFrame.offset),
        end: Math.max(openFrame.offset, sealFrame.offset + sealFrame.length),
        openOffset: openFrame.offset,
        sealOffset: sealFrame.offset,
        sealSequence: sealFrame.sequence,
      };
    }
    regions.set(run, { problems, region });
  }

  const runOutputs = new Map<number, RunAttribution>();
  const pendingGlobal: PendingFrame[] = [];

  for (const run of [...groups.keys()].sort((a, b) => a - b)) {
    const rows = groups.get(run)!;
    const entry = regions.get(run)!;
    const sealed = entry.region !== null && entry.problems.length === 0;
    const confirmed: Decoded[] = [];
    const pending: PendingFrame[] = [];
    for (const item of rows) {
      const { frame } = item;
      const start = frame.offset;
      const end = frame.offset + frame.length;
      let reason: PendingReason | null = null;
      let detail = "";
      if (!sealed || !entry.region) {
        reason = "unsealed-run";
        detail = "run " + run + " has no confirmed sealed region";
      } else if (start < entry.region.start || end > entry.region.end) {
        reason = "outside-sealed-region";
        detail = "frame lies outside the sealed region of run " + run;
      }
      if (reason) {
        pending.push({ offset: start, length: frame.length, sequence: frame.sequence, reason, detail });
      } else {
        confirmed.push(item);
      }
    }

    let report: Report | null = null;
    if (entry.region) {
      // Replay the trial using only frames confirmed inside the sealed region.
      const occurrences: Occurrence[] = confirmed.map(item => ({ record: item.record, position: item.position }));
      const trial = reconcile(run, occurrences);
      report = summarize(trial);
    }

    const evidenceSpans: ByteSpan[] = [];
    if (report) {
      for (const zone of report.zones) {
        for (const window of zone.windows) {
          for (const ref of window.evidence) {
            evidenceSpans.push({ start: ref.offset, end: ref.offset + ref.length });
          }
        }
      }
    }
    const runPending = mergePending(pending);
    runOutputs.set(run, {
      run,
      sealed,
      region: entry.region,
      problems: entry.problems,
      report,
      confirmedCount: confirmed.length,
      confirmedSpans: mergeSpans(evidenceSpans),
      pending: runPending,
    });
    pendingGlobal.push(...pending);
  }

  // Checksum-valid frames whose payload cannot be parsed can never be claimed.
  for (const item of semantic) {
    pendingGlobal.push({
      offset: item.frame.offset,
      length: item.frame.length,
      sequence: item.frame.sequence,
      reason: "semantic",
      detail: item.detail,
    });
  }

  return {
    label,
    fingerprint: hash(volume.bytes),
    bytes: volume.bytes.length,
    rejectedCandidates: result.rejectedCandidates,
    scanned: result.scanned,
    faults: result.faults,
    runs: [...runOutputs.values()],
    pending: mergePending(pendingGlobal),
  };
}

export function attribute(
  volumes: readonly Volume[],
  candidateBudget: number = ATTRIBUTION_BUDGET,
): VolumeAttribution[] {
  const labels = new Set<string>();
  for (const volume of volumes) {
    if (labels.has(volume.label)) throw new Error("duplicate volume label");
    labels.add(volume.label);
  }
  return volumes.map(volume => attributeVolume(volume, candidateBudget));
}
