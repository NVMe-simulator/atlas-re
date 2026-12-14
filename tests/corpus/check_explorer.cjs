// Optional offline UI checks. Run with Node and Playwright's Chromium installed.
// node tests/corpus/check_explorer.cjs [extra dossier directories...]
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const {pathToFileURL} = require("node:url");
const {chromium} = require("playwright");

async function smoke(browser, tmp) {
  const page = await browser.newPage({offline:true, viewport:{width:1250,height:840}});
  page.setDefaultTimeout(12000);
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("request", r => {if (!r.url().startsWith("file:")) errors.push(r.url())});
  const base = path.resolve(__dirname, "../../examples");
  const demo = path.join(base, "device_fixture");
  await page.goto(pathToFileURL(path.join(base, "explorer.html")).href);
  const get = selector => page.locator(selector);
  async function open(folder) {
    await get("#files").setInputFiles(folder);
    await page.waitForFunction(()=>!document.querySelector("#workspace").hidden ||
      (!document.querySelector("#status").hidden && !document.querySelector("#status").classList.contains("busy")));
    assert.equal(await get("#status").innerText(), "");
    assert.equal(await get("#workspace").isVisible(), true);
  }
  async function tab(id) {
    await get('[data-view="'+id+'"]').click();
  }
  await open(demo);
  await tab("functions");
  await get("#search").fill("m000:0x1002");
  assert.equal(await get("#content .item button").count(), 2);
  await get("#content button").first().click();
  await get("#text span").first().waitFor();
  assert.match(await get("#text").textContent(), /0100a0e3/);
  await get("#close").click();
  await get("#search").fill("m000:0x1008");
  assert.equal(await get("#content .item button").count(), 0);

  const changed = path.join(tmp, "changed");
  fs.cpSync(demo, changed, {recursive:true});
  const index = path.join(changed, "simulator.json");
  const fixture = JSON.parse(fs.readFileSync(index));
  fixture.coverage.artifacts[0].name = "<script>throw 1</script>";
  fs.writeFileSync(index, JSON.stringify(fixture));
  fs.appendFileSync(path.join(changed, "catalog/m000_fn_1000.asm"), "unexpected");
  await open(changed);
  assert.equal(await get("#source script").count(), 0);
  assert.equal(await get("#source h1").textContent(), fixture.coverage.artifacts[0].name);
  await tab("functions");
  await get("#content button").first().click();
  await get("#note").filter({hasText:"Не совпадает SHA-256"}).waitFor();
  assert.equal(await get("#text").textContent(), "");
  await get("#close").click();
  fs.unlinkSync(path.join(changed, "catalog/m000_fn_1000.asm"));
  await get("#files").setInputFiles(changed);
  await get("#status").filter({hasText:"Досье неполное"}).waitFor();

  for (const dir of process.argv.slice(2)) {
    const folder = path.resolve(dir);
    await page.setViewportSize({width:1250,height:840});
    await page.reload();
    await open(folder);
    const data = JSON.parse(fs.readFileSync(path.join(folder, "simulator.json")));
    if (data.sha256["catalog/listings.json.gz"]) {
      const {evidence} = JSON.parse(fs.readFileSync(path.join(folder, "provenance.json")));
      const entries = Object.entries(evidence).filter(([,record]) => record.directory === "catalog");
      const [name,info] = entries.find(([name])=>name.endsWith(".asm")) ?? entries[0];
      await tab("functions");
      await get("#search").fill(info.module+":"+info.address);
      await get("#content .item button").filter({hasText:name.endsWith(".asm") ? /^ASM$/ : /^C$/}).first().click();
      await get("#text span").first().waitFor();
      assert.equal(await get("#filename").textContent(), "catalog/"+name);
      assert.match(await get("#note").textContent(), /SHA-256 совпал/);
      await get("#close").click();
      await tab("home");
    }
    if (data.coverage.artifacts?.some(r => r.extraction_issues?.some(i => i.reason === "encrypted_member"))) {
      assert.match(await get("#content").textContent(), /защищённое вложение/);
      assert.doesNotMatch(await get("#content").textContent(), /run\.py extract/);
    }
    if (data.coverage.encryption?.action === "stop") {
      assert.match(await get("#content").textContent(), /Анализ остановлен/);
      assert.doesNotMatch(await get("#content").textContent(), /run\.py extract/);
      await get("#content button").filter({hasText:"Измерения по фрагментам"}).click();
      await get("#content summary").filter({hasText:"Возможно шифрование"}).first().click();
      await get("#content .body").filter({hasText:"бит/байт"}).first().waitFor();
    }
    if (data.experiments?.recording) {
      const {experiments} = JSON.parse(fs.readFileSync(path.join(folder, "traces.json")));
      const first = experiments[0].cases[0];
      await tab("tests");
      await get("#content summary").first().click();
      await get(".trace-viewer").first().waitFor();
      assert.equal(await get(".step").count(), Math.min(50,first.trace.length));
      await get(".step button").first().click();
      await get("#text .hit").first().waitFor();
      assert.match(await get("#text .hit").first().textContent(), new RegExp(first.trace[0]));
      await get("#close").click();
      await get(".steps select").selectOption("write");
      const writes = first.observed.events.filter(e=>e.op === "write");
      assert.equal(Boolean(await get(".step").count()), Boolean(writes.length));
      if (experiments[0].cases.length > 1) {
        await get(".scenario").selectOption("1");
        assert.equal(await get(".step").count(), Math.min(50,experiments[0].cases[1].trace.length));
      }
    }
    if (data.mechanism_ids?.length) {
      await tab("claims");
      const {mechanisms} = JSON.parse(fs.readFileSync(path.join(folder, data.mechanisms)));
      const annotated = mechanisms.find(c => /\/\/.*\|\s*m\d+_fn_\w+\.asm#L/.test(c.logic));
      const selected = annotated ?? mechanisms[0];
      await get("#search").fill(selected.claim_id);
      await get("#content summary").first().click();
      if (data.sha256["reading.json"]) {
        const code = await get("#content .pseudocode").first().textContent();
        assert.doesNotMatch(code, /#define/);
        assert.equal(await get("#content details details summary").first().innerText(), "Исходный C");
        assert.equal(await get("#content details details pre").first().textContent(), selected.logic);
        const action = get("#content .call button").first();
        if (annotated) assert.equal(await action.count(), 1, "missing external call link");
        if (process.env.ATLAS_TEST_EXPLORER && selected.claim_id === "gc.mechanism.advance_cursor") {
          assert.match(code, /mem8\[cursor\] = advance_byte\(mem8\[cursor\]\)/);
          assert.match(await get("#content .call").first().textContent(), /Returns the incremented low byte/);
        }
        if (await action.count()) {
          await action.click();
          await get("#text .hit").first().waitFor();
          await get("#close").click();
        }
      }
      await get(".proof button").filter({hasText:".asm#L"}).first().click();
      await get("#text .hit").first().waitFor();
      await get("#close").click();
    }
    await page.setViewportSize({width:390,height:844});
    const tabs = await get("nav button").evaluateAll(nodes=>nodes.map(n=>n.dataset.view));
    for (const id of tabs) {
      await tab(id);
      const detail = get("#content summary").first();
      if (await detail.count()) {
        await detail.click();
        await get("#content .body").first().waitFor();
      }
      assert.equal(await get("#content .error").count(), 0);
      assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth+1), id);
    }
    console.log(data.mode, tabs.join(", "));
  }
  assert.deepEqual(errors, []);
  console.log("Offline explorer checks passed");
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.ATLAS_CHROMIUM || chromium.executablePath()});
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(),"atlas-explorer-"));
  try {
    await smoke(browser, tmp);
  } finally {
    fs.rmSync(tmp, {recursive:true, force:true});
    await browser.close();
  }
})().catch(err => {console.error(err); process.exitCode = 1});
