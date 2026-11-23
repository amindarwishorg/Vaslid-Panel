// Update a node from the panel UI over SSH and check the complete job output.
const { chromium } = require("playwright");
const fs = require("fs");
const BASE = process.env.BASE, pass = fs.readFileSync("/root/.claudetest", "utf8").trim();
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
(async () => {
  const b = await chromium.launch(); const p = await (await b.newContext({ viewport: { width: 1440, height: 900 } })).newPage();
  await p.goto(BASE + "#/login"); await p.fill("input[autocomplete=username]", "claudetest"); await p.fill("input[type=password]", pass);
  await p.press("input[type=password]", "Enter"); await p.waitForTimeout(2000);
  await p.goto(BASE + "#/nodes"); await p.waitForTimeout(2500);
  const m = p.locator(".modal");
  const run = async (tab, button, ms) => {
    await p.getByRole("button", { name: /SSH/ }).first().click(); await p.waitForTimeout(1200);
    await m.getByRole("button", { name: tab, exact: true }).click(); await p.waitForTimeout(400);
    if (tab === "ترمینال") await m.locator("input[placeholder='systemctl status vaslid-agent']").fill("echo before; curl -fL -o /dev/null https://github.com/amindarwishorg/Vaslid-Panel/releases/download/v0.1.0-alpha.8/SHA256SUMS; echo after-curl");
    await m.getByRole("button", { name: button }).click();
    await p.waitForSelector(".modal .alert.ok, .modal .alert.bad", { timeout: ms });
    const ok = (await p.locator(".modal .alert.ok").count()) > 0, term = await p.locator("#term").innerText();
    await p.screenshot({ path: `/root/vt/ui/${tab === "ترمینال" ? "terminal" : "update"}-a8.png` });
    await p.keyboard.press("Escape"); await p.waitForTimeout(1500);
    return { ok, term };
  };
  let r = await run("آپدیت", /آپدیت نود/, 10 * 60000);
  const lines = r.term.split("\n").filter((l) => l.trim());
  log("update:", r.ok ? "SUCCESS" : "FAILED", `(${lines.length} lines)`); console.log(lines.slice(-6).join("\n"));
  r = await run("ترمینال", /اجرا/, 120000);
  log("terminal with a progress meter:", r.ok ? "SUCCESS" : "FAILED"); console.log(r.term.split("\n").filter((l) => l.trim()).slice(-3).join("\n"));
  await p.goto(BASE + "#/nodes"); await p.waitForTimeout(5000);
  log("node badge:", (await p.locator(".card-h .badge").first().innerText()).trim(), "| agent:", (await p.locator("text=/agent v0\\.1\\.0/").first().innerText().catch(() => "?")).trim());
  await b.close();
})().catch((e) => { console.error("ERROR", String(e).slice(0, 400)); process.exit(1); });
