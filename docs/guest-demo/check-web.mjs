// Run against a trusted local checkout of FE-53. No browser, account or backend.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';
const source = name => readFileSync(join(process.argv[2], 'src', 'utils', name + '.js'), 'utf8');
const load = name => import('data:text/javascript;base64,' + Buffer.from(source(name)).toString('base64'));

class StorageDouble {
  entries = new Map();
  get length() { return this.entries.size; }
  key(i) { return Array.from(this.entries.keys())[i] ?? null; }
  getItem(k) { return this.entries.get(k) ?? null; }
  removeItem(k) { this.entries.delete(k); }
  setItem(k, v) { this.entries.set(k, String(v)); }
}
globalThis.window = globalThis;
globalThis.dispatchEvent = () => true;
process.env.REACT_APP_GUEST_MODE = 'true';
const g = await load('guestMode');
const meals = await load('mealSelectionStorage');
const scans = await load('scanLogStorage');
for (const scenario of ['exit', 'expiry']) {
  globalThis.localStorage = new StorageDouble();
  globalThis.sessionStorage = new StorageDouble();
  const t = Date.now();
  const a = g.createGuestSession(t);
  g.saveGuestSession(a);
  localStorage.setItem('unrelated', 'keep');
  meals.writeMealSelectionsByDateToStorage({ day1: { lunch: 'demo-01' } });
  scans.writeScanLogEntries([{ title: 'Synthetic meal' }]);
  assert.ok(meals.readMealSelectionsByDateFromStorage().day1);
  assert.equal(scans.readScanLogEntries().length, 1);
  assert.equal(g.restoreGuestSession(t + 86399999).id, a.id);
  if (scenario === 'exit') g.clearGuestData(a);
  else assert.equal(g.restoreGuestSession(t + 86400000), null);
  assert.equal(localStorage.getItem(g.GUEST_STORAGE_KEY), null);
  assert.equal(localStorage.getItem('unrelated'), 'keep');
  const b = g.createGuestSession(t + 86400001);
  assert.notEqual(a.id, b.id);
  g.saveGuestSession(b);
  const checks = {
    meals: Object.keys(meals.readMealSelectionsByDateFromStorage()).length === 0,
    scans: scans.readScanLogEntries().length === 0,
  };
  for (const [category, isolated] of Object.entries(checks)) {
    console.log(scenario, category, isolated ? 'PASS' : 'FAIL: B can read A data');
    if (!isolated) process.exitCode = 1;
  }
}
