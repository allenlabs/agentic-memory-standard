import { test } from "node:test";
import assert from "node:assert";
import { AmsStore } from "./ams.mjs";

test("add/search/get with provenance", () => {
  const s = new AmsStore();
  const r = s.add({ content: "Allen prefers direct answers",
    provenance: { source: "user" } });
  assert.equal(s.get(r.id).content, "Allen prefers direct answers");
  assert.equal(s.search("direct").length, 1);
});

test("update supersedes, explain shows lineage", () => {
  const s = new AmsStore();
  const a = s.add({ content: "lives in Seoul", provenance: { source: "user" } });
  const b = s.update(a.id, { content: "lives in Suwon" });
  assert.equal(s.search("Seoul").length, 0);
  assert.equal(s.explain(b.id).length, 2);
});

test("forget propagates to derived records", () => {
  const s = new AmsStore();
  const a = s.add({ content: "secret plan", provenance: { source: "user" } });
  const d = s.add({ content: "summary of secret plan",
    provenance: { source: "derived" }, derived_from: [a.id] });
  const report = s.forget(a.id);
  assert.deepEqual(report.propagated_to, [d.id]);
  assert.equal(s.get(d.id), null);
  assert.equal(s.search("secret").length, 0);
});
