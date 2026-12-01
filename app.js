import { CODECS, HASHES, utf8, digest, hmac, decodeJwt } from "./tools.js";

const $ = (id) => document.getElementById(id);

// ---------- Tabs ----------

const tabs = [...document.querySelectorAll('[role="tab"]')];
function showTab(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on);
    $(t.getAttribute("aria-controls")).hidden = !on;
  }
  history.replaceState(null, "", "#" + tab.id.slice(2));
}
tabs.forEach((t) => t.addEventListener("click", () => showTab(t)));
const fromHash = tabs.find((t) => "#" + t.id.slice(2) === location.hash);
if (fromHash) showTab(fromHash);

// Segmented buttons: one pressed at a time within a group.
function segmented(container, attr, onChange) {
  container.addEventListener("click", (e) => {
    const btn = e.target.closest(`[data-${attr}]`);
    if (!btn) return;
    container.querySelectorAll(`[data-${attr}]`).forEach((b) => b.setAttribute("aria-pressed", b === btn));
    onChange(btn.dataset[attr]);
  });
}

// Copy buttons: data-copy="<element id>".
document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  const el = $(btn.dataset.copy);
  const text = el.value ?? el.textContent;
  if (!text) return;
  await navigator.clipboard.writeText(text);
  const old = btn.textContent;
  btn.textContent = "Copied";
  setTimeout(() => (btn.textContent = old), 1200);
});

// ---------- Encode / Decode ----------

const codec = { name: "base64", dir: "encode" };

$("codecs").innerHTML = Object.entries(CODECS)
  .map(([key, c]) => `<button data-codec="${key}" aria-pressed="${key === codec.name}">${c.label}</button>`)
  .join("");
segmented($("codecs"), "codec", (v) => { codec.name = v; runCodec(); });
segmented(document.querySelector("#tab-codec .seg"), "dir", (v) => { codec.dir = v; runCodec(); });

function runCodec() {
  const input = $("codec-in").value;
  $("codec-err").textContent = "";
  if (!input) return ($("codec-out").value = "");
  try {
    $("codec-out").value = CODECS[codec.name][codec.dir](input);
  } catch (err) {
    $("codec-out").value = "";
    $("codec-err").textContent = `Can't ${codec.dir}: ${err.message}.`;
  }
}
$("codec-in").addEventListener("input", runCodec);

$("codec-swap").addEventListener("click", () => {
  if (!$("codec-out").value) return;
  $("codec-in").value = $("codec-out").value;
  const flip = codec.dir === "encode" ? "decode" : "encode";
  document.querySelector(`#tab-codec [data-dir="${flip}"]`).click();
});

// ---------- Hash ----------

const hashState = { src: "text", fileBytes: null, fileName: "", run: 0 };
segmented(document.querySelector("#tab-hash .seg"), "src", (v) => {
  hashState.src = v;
  $("hash-text-box").hidden = v !== "text";
  $("hash-drop").hidden = v !== "file";
  runHash();
});

async function loadHashFile(file) {
  hashState.fileBytes = new Uint8Array(await file.arrayBuffer());
  hashState.fileName = file.name;
  $("hash-file-label").textContent = `${file.name} (${file.size.toLocaleString("en-US")} bytes)`;
  runHash();
}
$("hash-file").addEventListener("change", (e) => e.target.files[0] && loadHashFile(e.target.files[0]));
const drop = $("hash-drop");
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  if (e.dataTransfer.files[0]) loadHashFile(e.dataTransfer.files[0]);
});

async function runHash() {
  const run = ++hashState.run; // ignore results from older, slower runs
  const bytes = hashState.src === "text" ? utf8($("hash-in").value) : hashState.fileBytes;
  const key = $("hmac-key").value;
  const out = $("hash-out");
  if (!bytes || (hashState.src === "text" && !$("hash-in").value && !key)) {
    out.innerHTML = "";
    $("hash-note").textContent = "";
    return;
  }

  const algs = key ? HASHES.filter((a) => a !== "MD5") : HASHES;
  const results = await Promise.all(algs.map((a) => (key ? hmac(a, key, bytes) : digest(a, bytes))));
  if (run !== hashState.run) return;

  const upper = $("hash-upper").checked;
  const expected = $("hash-compare").value.trim().toLowerCase().replace(/\s+/g, "");
  out.innerHTML = "";
  algs.forEach((alg, i) => {
    const value = upper ? results[i].toUpperCase() : results[i];
    const li = document.createElement("li");
    if (expected && results[i] === expected) li.className = "match";
    li.innerHTML = `<span class="alg"></span><code id="h-${i}"></code><button class="small" data-copy="h-${i}">Copy</button>`;
    li.querySelector(".alg").textContent = (key ? "HMAC-" : "") + alg;
    li.querySelector("code").textContent = value;
    out.append(li);
  });

  const matched = expected && results.includes(expected);
  $("hash-note").textContent = expected
    ? (matched ? "✓ Match: the highlighted hash equals the one you pasted." : "✗ No match with any of these hashes.")
    : key ? "MD5 is not offered for HMAC." : "MD5 and SHA-1 are broken for security; use them only for checksums or legacy systems.";
  $("hash-note").className = "small-text " + (expected ? (matched ? "ok" : "error") : "muted");
}
for (const id of ["hash-in", "hmac-key", "hash-compare"]) $(id).addEventListener("input", runHash);
$("hash-upper").addEventListener("change", runHash);

// ---------- JWT ----------

function runJwt() {
  const input = $("jwt-in").value.trim();
  $("jwt-err").textContent = "";
  $("jwt-out").hidden = true;
  if (!input) return;
  let r;
  try {
    r = decodeJwt(input);
  } catch (err) {
    $("jwt-err").textContent = `Can't decode: ${err.message}.`;
    return;
  }
  $("jwt-header").textContent = JSON.stringify(r.header, null, 2);
  $("jwt-payload").textContent = JSON.stringify(r.payload, null, 2);

  const badges = [];
  if (r.alg) badges.push([`alg: ${r.alg}`, String(r.alg).toLowerCase() === "none" ? "bad" : ""]);
  if (String(r.alg).toLowerCase() === "none") badges.push(["Unsigned token", "bad"]);
  if (r.expired === true) badges.push(["Expired", "bad"]);
  if (r.expired === false) badges.push(["Not expired", "ok"]);
  if (r.expired === null) badges.push(["No expiry", "warn"]);
  $("jwt-badges").replaceChildren(...badges.map(([text, cls]) => {
    const s = document.createElement("span");
    s.className = "badge " + cls;
    s.textContent = text;
    return s;
  }));

  const names = { iat: "Issued at", nbf: "Not before", exp: "Expires" };
  const rows = Object.entries(r.times).map(([k, iso]) => {
    const tr = document.createElement("tr");
    tr.innerHTML = "<th></th><td></td>";
    tr.cells[0].textContent = `${names[k]} (${k})`;
    tr.cells[1].textContent = new Date(iso).toLocaleString();
    return tr;
  });
  $("jwt-times").replaceChildren(...rows);
  $("jwt-out").hidden = false;
}
$("jwt-in").addEventListener("input", runJwt);
