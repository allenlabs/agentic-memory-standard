// AMS reference plugin core: local JSON store, no dependencies.
// Demonstrates provenance, supersession, and forget propagation.
import { randomUUID } from "node:crypto";

export class AmsStore {
  constructor() { this.records = new Map(); this.exposures = []; }

  add({ content, type = "fact", provenance, scope = "personal",
        sensitivity = "normal", derived_from = [] }) {
    if (!content || !provenance?.source)
      throw new Error("content and provenance.source are required");
    const rec = { id: randomUUID(), lineage_id: randomUUID(), content,
      type, provenance, scope, sensitivity, derived_from,
      supersedes: null, status: "active",
      created_at: new Date().toISOString() };
    this.records.set(rec.id, rec);
    return rec;
  }

  get(id) {
    const rec = this.records.get(id);
    if (!rec || rec.status === "forgotten") return null;
    return rec;
  }

  search(query) {
    const q = query.toLowerCase();
    return [...this.records.values()].filter(r =>
      r.status === "active" && r.content.toLowerCase().includes(q));
  }

  update(id, { content, provenance }) {
    const prev = this.get(id);
    if (!prev) throw new Error("record not found");
    prev.status = "superseded";
    const rec = { ...prev, id: randomUUID(), content,
      provenance: provenance ?? prev.provenance,
      supersedes: prev.id, status: "active",
      created_at: new Date().toISOString() };
    this.records.set(rec.id, rec);
    return rec;
  }

  forget(id) {
    const removed = [], queue = [id];
    while (queue.length) {
      const cur = queue.shift();
      const rec = this.records.get(cur);
      if (!rec || rec.status === "forgotten") continue;
      rec.status = "forgotten"; rec.content = null;
      removed.push(cur);
      for (const r of this.records.values())
        if (r.derived_from.includes(cur)) queue.push(r.id);
    }
    return { forgotten: id, propagated_to: removed.slice(1),
             removed_count: removed.length };
  }

  explain(id) {
    const chain = []; let cur = this.records.get(id);
    while (cur) { chain.push({ id: cur.id, status: cur.status,
      provenance: cur.provenance, derived_from: cur.derived_from,
      created_at: cur.created_at });
      cur = cur.supersedes ? this.records.get(cur.supersedes) : null; }
    return chain;
  }
}
