// The notices section's script (desk.js) against a stand-in page and browser: without PushManager or Notification
// (Safari in a tab on an iPhone or iPad) it reveals the install hint and offers no button; with them it offers the
// button and keeps the hint hidden. CI's check job runs this with `node --test`; pytest does not collect it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const script = readFileSync(
  new URL("../src/tool_approvals/approvals/edges/desk/desk.js", import.meta.url),
  "utf8",
);

const element = (extra = {}) => ({ hidden: true, textContent: "", addEventListener() {}, ...extra });

// Runs desk.js in a page holding the notices section's elements; `browser` adds the globals the browser offers.
const pushPage = async (browser) => {
  const elements = {
    push: element({ hidden: false, dataset: { serviceWorkerScope: "https://desk.example/push/" } }),
    "push-on": element(),
    "push-off": element(),
    "push-status": element({ hidden: false }),
    "push-install": element(),
  };
  const context = {
    document: { getElementById: (id) => elements[id] ?? null },
    navigator: {},
    ...browser,
  };
  context.window = context;
  vm.runInNewContext(script, vm.createContext(context));
  await new Promise((resolve) => setImmediate(resolve)); // the initial subscription lookup settles
  return elements;
};

const pushing = {
  PushManager: class {},
  Notification: class {},
  navigator: { serviceWorker: { getRegistration: async () => undefined } },
};

for (const [missing, browser] of [
  ["PushManager", { Notification: pushing.Notification, navigator: pushing.navigator }],
  ["Notification", { PushManager: pushing.PushManager, navigator: pushing.navigator }],
  ["PushManager and Notification", { navigator: pushing.navigator }],
]) {
  test(`without ${missing} the page shows the install hint and no button`, async () => {
    const page = await pushPage(browser);
    assert.equal(page["push-install"].hidden, false);
    assert.equal(page["push-on"].hidden, true);
    assert.equal(page["push-off"].hidden, true);
  });
}

test("with push the page offers the button and keeps the install hint hidden", async () => {
  const page = await pushPage(pushing);
  assert.equal(page["push-install"].hidden, true);
  assert.equal(page["push-on"].hidden, false);
  assert.equal(page["push-off"].hidden, true);
});
