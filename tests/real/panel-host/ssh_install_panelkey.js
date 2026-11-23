// Node install over SSH through the panel UI (real browser) with the panel's
// own SSH key (auth method "panel key"): no password or private key entered.
const { chromium } = require("playwright");
const fs = require("fs");
const BASE = process.env.BASE, FP = process.env.FP, NAME = process.env.NODE_NAME || "n3-ssh", ADDR = process.env.NODE_ADDR || "n3.vaslid.com";
const cred = Object.fromEntries(fs.readFileSync("/root/.vt/claudetest.cred", "utf8").trim().split("\n").map((l) => l.split(": ")));
const OUT = process.env.OUT || "/root/.vt/ui";
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const scrub = (s) => s.replace(/(--token\s+)\S+/g, "$1[REDACTED]").replace(/\b[A-Za-z0-9_-]{32,}\b/g, "[REDACTED]");
async function shot(p, n) { await p.screenshot({ path: `${OUT}/${n}.png`, fullPage: false }); }
async function waitDone(p, ms) {
  await p.waitForSelector(".modal .alert.ok, .modal .alert.bad", { timeout: ms });
  const ok = await p.locator(".modal .alert.ok").count(), txt = (await p.locator(".modal .alert.ok, .modal .alert.bad").first().innerText()).trim();
  const term = (await p.locator("#term").count()) ? await p.locator("#term").innerText() : "";
  return { ok: ok > 0, txt, term };
}
(async () => {
  const b = await chromium.launch(); const p = await (await b.newContext({ viewport: { width: 1440, height: 900 } })).newPage();
  p.on("dialog", (d) => d.accept());
  await p.goto(BASE + "#/login"); await p.fill("input[autocomplete=username]", cred.username); await p.fill("input[type=password]", cred.password);
  await p.press("input[type=password]", "Enter"); await p.waitForTimeout(2000);
  await p.goto(BASE + "#/nodes"); await p.waitForTimeout(2000);
  const m = p.locator(".modal");
  if (process.env.EXISTING) { // reinstall an existing node record (keeps its hosts)
    await p.getByText(NAME, { exact: true }).first().click(); await p.waitForTimeout(1500);
    log("node selected:", (await p.locator("h1").first().innerText()).trim());
  } else {
    await p.getByRole("button", { name: /افزودن نود جدید/ }).click();
    await m.locator("label:has-text('نام نود') input").fill(NAME);
    await m.locator("label:has-text('آدرس سرور') input").fill(ADDR);
    await m.getByRole("button", { name: "ذخیره" }).click(); await p.waitForTimeout(2500);
    log("node added:", (await p.locator("h1").first().innerText()).trim());
  }
  const openSSH = async () => { await p.getByRole("button", { name: /SSH/ }).first().click(); await p.waitForTimeout(1200); };
  const fillCreds = async (fp) => {
    await m.locator("label:has-text('روش ورود') select").selectOption("panel_key");
    await p.waitForTimeout(300);
    log("authorized_keys line shown in the dialog:", (await m.locator("pre.box").first().innerText()).includes('from="'));
    await m.locator("input[placeholder='SHA256:...']").fill(fp);
  };
  // 1) wrong fingerprint must be refused before anything runs
  await openSSH(); await fillCreds("SHA256:" + "A".repeat(43));
  await m.getByRole("button", { name: /شروع نصب/ }).click();
  let r = await waitDone(p, 120000); log("wrong fingerprint ->", r.ok ? "ACCEPTED (BAD)" : "refused: " + scrub(r.txt).slice(0, 200));
  await shot(p, "ssh-wrong-fp"); await p.keyboard.press("Escape"); await p.waitForTimeout(800);
  // 2) correct fingerprint: install
  await p.goto(BASE + "#/nodes"); await p.waitForTimeout(1500);
  if (process.env.EXISTING) { await p.getByText(NAME, { exact: true }).first().click(); await p.waitForTimeout(1200); }
  await openSSH(); await fillCreds(FP);
  await m.getByRole("button", { name: /شروع نصب/ }).click();
  log("install started");
  r = await waitDone(p, 15 * 60000); log("install ->", r.ok ? "SUCCESS" : "FAILED: " + scrub(r.txt));
  fs.writeFileSync(OUT + "/install-output.txt", scrub(r.term)); await shot(p, "ssh-install-done");
  log("last output lines:\n" + scrub(r.term).split("\n").slice(-8).join("\n"));
  await p.keyboard.press("Escape"); await p.waitForTimeout(6000); await p.goto(BASE + "#/nodes"); await p.waitForTimeout(4000);
  log("node badge:", (await p.locator(".card-h .badge").first().innerText()).trim()); await shot(p, "node-online");
  // 3) update from the panel
  await openSSH(); await m.getByRole("button", { name: "آپدیت", exact: true }).click(); await p.waitForTimeout(500);
  await m.getByRole("button", { name: /آپدیت نود/ }).click();
  r = await waitDone(p, 10 * 60000); log("update ->", r.ok ? "SUCCESS" : "FAILED: " + scrub(r.txt));
  log("update output tail:\n" + scrub(r.term).split("\n").slice(-4).join("\n")); await shot(p, "ssh-update-done");
  // 4) terminal
  await m.getByRole("button", { name: "ترمینال", exact: true }).click(); await p.waitForTimeout(500);
  await m.locator("input[placeholder='systemctl status vaslid-agent']").fill("systemctl is-active vaslid-agent vaslid-xray strongswan; /usr/local/lib/vaslid/bin/vaslid-agent version");
  await m.getByRole("button", { name: /اجرا/ }).click();
  r = await waitDone(p, 120000); log("terminal ->", r.ok ? "SUCCESS" : "FAILED", "\n" + scrub(r.term).split("\n").slice(-5).join("\n"));
  await b.close();
})().catch((e) => { console.error("ERROR", String(e).slice(0, 400)); process.exit(1); });
