/* StegoShield / app.js
   Talks to the Flask API in app.py. No framework, no build step. */
(() => {
"use strict";

const CFG = window.SS_CONFIG;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = n => Number(n).toLocaleString("en-US");
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const raf2 = fn => requestAnimationFrame(() => requestAnimationFrame(fn));
const TOTAL_CHECKS = 7; // extraction, package, MDC, signature, HMAC, AES-GCM, SHA-256

const state = { keys: null, lastStego: null };
const pickers = [];

/* =============================== utilities =============================== */
function toast(msg, kind = "info") {
  const t = document.createElement("div");
  t.className = "toast " + kind;
  t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.classList.add("out"), 4200);
  setTimeout(() => t.remove(), 4700);
}

async function api(path, form) {
  let res;
  try { res = await fetch(path, { method: "POST", body: form }); }
  catch { throw new Error("Cannot reach the StegoShield server. Is it still running in the terminal?"); }
  let data = null;
  try { data = await res.json(); } catch { /* not JSON */ }
  if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status})`);
  return data;
}

async function busy(btn, label, fn) {
  const lbl = $(".lbl", btn), old = lbl.textContent;
  btn.disabled = true; btn.classList.add("busy"); lbl.textContent = label;
  try { return await fn(); }
  catch (e) { toast(e.message, "bad"); }
  finally { btn.disabled = false; btn.classList.remove("busy"); lbl.textContent = old; }
}

function fileLink(label, name, content, cls = "btn ghost") {
  const url = URL.createObjectURL(new Blob([content], { type: "application/octet-stream" }));
  return `<a class="${cls}" href="${url}" download="${esc(name)}"><span class="lbl">${esc(label)}</span></a>`;
}

/* ================================ widgets ================================ */
function seg(name, onChange) {
  const root = $(`[data-seg="${name}"]`);
  root.addEventListener("click", e => {
    const b = e.target.closest("button"); if (!b) return;
    $$("button", root).forEach(x => x.classList.toggle("on", x === b));
    if (onChange) onChange(b.dataset.v);
  });
  return { get value() { return $("button.on", root).dataset.v; } };
}

function dropzone(root, onFile) {
  const input = $("input[type=file]", root);
  const dz = { file: null };
  const take = f => {
    if (!f) return;
    dz.file = f; root.classList.add("has");
    $(".drop-name", root).textContent = f.name;
    onFile(f);
  };
  input.addEventListener("change", () => take(input.files[0]));
  root.addEventListener("dragover", e => { e.preventDefault(); root.classList.add("drag"); });
  root.addEventListener("dragleave", () => root.classList.remove("drag"));
  root.addEventListener("drop", e => { e.preventDefault(); root.classList.remove("drag"); take(e.dataTransfer.files[0]); });
  return dz;
}

function imagePicker(dropSel, lastSel) {
  const lastBtn = $(lastSel);
  const p = {
    useLast: false,
    dz: dropzone($(dropSel), () => { p.useLast = false; p.sync(); }),
    get file() { return p.useLast ? state.lastStego : p.dz.file; },
    sync() { lastBtn.hidden = !state.lastStego; lastBtn.classList.toggle("on", p.useLast); },
  };
  lastBtn.addEventListener("click", () => { p.useLast = !p.useLast; p.sync(); });
  pickers.push(p);
  return p;
}

function pubKeyPicker(prefix) {
  const file = $(`#${prefix}KeyFile`);
  const s = seg(`${prefix}Key`, v => { file.hidden = v !== "file"; });
  return {
    async get() {
      if (s.value === "none") return null;
      if (s.value === "mine") {
        if (!state.keys) throw new Error("No key in this session. Generate one in the Keys tab, or upload the sender's .pem file.");
        return state.keys.public;
      }
      const f = file.files[0];
      if (!f) throw new Error("Choose the sender's public key (.pem) file.");
      return await f.text();
    },
  };
}

let ringId = 0;
function mountRing(el, { c1 = "#FF9A5A", c2 = "#FF4FA3", size = 130 } = {}) {
  const id = "rg" + (++ringId), r = 52, C = 2 * Math.PI * r;
  el.classList.add("ring"); el.style.setProperty("--size", size + "px");
  el.innerHTML =
    `<svg viewBox="0 0 120 120" aria-hidden="true"><defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1">` +
    `<stop offset="0" stop-color="${c1}"/><stop offset="1" stop-color="${c2}"/></linearGradient></defs>` +
    `<circle class="trk" cx="60" cy="60" r="${r}"/>` +
    `<circle class="val" cx="60" cy="60" r="${r}" stroke="url(#${id})" stroke-dasharray="${C}" stroke-dashoffset="${C}"/></svg>` +
    `<div class="ring-in"><b></b><small></small></div>`;
  const val = $(".val", el), b = $("b", el), s = $("small", el);
  return {
    set(pct, value, label) {
      const p = Math.max(0, Math.min(1, pct));
      raf2(() => { val.style.strokeDashoffset = C * (1 - p); });
      b.textContent = value; s.textContent = label;
    },
  };
}

function ladder(el, checks, { numbered = false, stagger = 140 } = {}) {
  el.className = "ladder" + (numbered ? " numbered" : "");
  el.innerHTML = checks.map((c, i) => {
    const cls = c.ok === true ? "ok" : c.ok === false ? "fail" : "skip";
    const mark = numbered ? i + 1 : c.ok === true ? "\u2713" : c.ok === false ? "\u2715" : "\u2013";
    return `<div class="rung ${cls}" style="--d:${i * stagger}ms"><div class="mark">${mark}</div>` +
           `<div><span class="name">${esc(c.name)}</span><span class="detail">${esc(c.detail)}</span></div></div>`;
  }).join("");
}

function decode(el, text) {
  if (reduceMotion) { el.textContent = text; return; }
  const glyphs = "\u2593\u2592\u2591#$%&@?+=01", chars = Array.from(text);
  const ms = Math.min(1500, 450 + chars.length * 9), t0 = performance.now();
  (function tick(now) {
    const p = Math.min(1, (now - t0) / ms);
    el.textContent = chars.map((ch, i) => /\s/.test(ch) || i / chars.length < p ? ch : glyphs[(Math.random() * glyphs.length) | 0]).join("");
    if (p < 1) requestAnimationFrame(tick);
  })(t0);
}

function identicon(cv, fingerprint) {
  const bytes = (fingerprint.replace(/[^0-9a-f]/gi, "").match(/../g) || []).map(h => parseInt(h, 16));
  const ctx = cv.getContext("2d"), n = 5, pad = cv.width * 0.15, cell = (cv.width - pad * 2) / n;
  const hue = (250 + (bytes[0] || 0) % 120) % 360;
  ctx.fillStyle = "#17125A"; ctx.fillRect(0, 0, cv.width, cv.height);
  ctx.fillStyle = `hsl(${hue} 90% 70%)`; ctx.shadowColor = `hsl(${hue} 95% 62%)`; ctx.shadowBlur = cv.width * 0.07;
  const cellAt = (x, y) => ctx.fillRect(pad + x * cell + 1.5, pad + y * cell + 1.5, cell - 3, cell - 3);
  let k = 1;
  for (let y = 0; y < n; y++) for (let x = 0; x < 3; x++) {
    if ((bytes[k++ % bytes.length] || 0) & 1) { cellAt(x, y); cellAt(n - 1 - x, y); }
  }
}

function pwLevel(pw) {
  if (!pw) return [0, "Use at least 8 characters. A short sentence works well."];
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^\w\s]/].filter(r => r.test(pw)).length;
  const s = Math.max(1, (pw.length >= 8) + (pw.length >= 12) + (classes >= 3) + (classes === 4 && pw.length >= 14));
  return [s, { 1: "Weak. Make it longer.", 2: "Fair. Add length or mixed characters.", 3: "Good.", 4: "Strong." }[s]];
}

/* ============================ navigation + hero ========================== */
const VIEWS = ["hide", "reveal", "keys", "attack", "how"];
function show(view) {
  if (!VIEWS.includes(view)) view = "hide";
  $$(".view").forEach(v => v.classList.toggle("active", v.id === "view-" + view));
  $$("#nav button").forEach(b => b.classList.toggle("on", b.dataset.view === view));
  history.replaceState(null, "", "#" + view);
  window.scrollTo({ top: 0 });
}
$$("#nav button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
document.addEventListener("click", e => {
  const go = e.target.closest("[data-go]");
  if (go) { e.preventDefault(); show(go.dataset.go); return; }
  const sc = e.target.closest("[data-scroll]");
  if (sc) $("#" + sc.dataset.scroll).scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  if (e.target.id === "quickGen") {
    busy(e.target, "Generating...", async () => { await generateKeys(3072, ""); toast("3072-bit key pair ready", "good"); });
  }
});

function pixelField(cv) {
  const ctx = cv.getContext("2d"), lit = new Map();
  let W = 0, H = 0, cols = 0, rows = 0, cell = 0, base = [], last = 0;
  function layout() {
    W = cv.clientWidth; H = cv.clientHeight; if (!W || !H) return;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cell = Math.max(14, Math.round(W / 32)); cols = Math.ceil(W / cell); rows = Math.ceil(H / cell);
    base = Array.from({ length: cols * rows }, (_, i) => {
      const x = i % cols, y = (i / cols) | 0;
      return 0.5 + 0.24 * Math.sin(x * 0.33 + y * 0.1) + 0.2 * Math.cos(y * 0.5) + (Math.random() - 0.5) * 0.14;
    });
  }
  function draw(now) {
    if (!cols) return;
    ctx.clearRect(0, 0, W, H);
    for (let i = 0; i < base.length; i++) {
      ctx.fillStyle = `hsl(${248 + base[i] * 40} ${38 + base[i] * 18}% ${16 + base[i] * 22}%)`;
      ctx.fillRect((i % cols) * cell + 1, ((i / cols) | 0) * cell + 1, cell - 2, cell - 2);
    }
    lit.forEach((t0, i) => {
      const a = Math.min(1, 1 - (now - t0) / 1800);
      if (a <= 0) { lit.delete(i); return; }
      ctx.save(); ctx.shadowColor = "rgba(255,79,163,.95)"; ctx.shadowBlur = 18 * a;
      ctx.fillStyle = `rgba(255,${(110 + 40 * (1 - a)) | 0},150,${a})`;
      ctx.fillRect((i % cols) * cell + 1, ((i / cols) | 0) * cell + 1, cell - 2, cell - 2);
      ctx.restore();
    });
  }
  layout();
  if (reduceMotion) {
    for (let k = 0; k < cols * rows * 0.05; k++) lit.set((Math.random() * cols * rows) | 0, Infinity);
    draw(performance.now());
    window.addEventListener("resize", () => { layout(); draw(performance.now()); });
    return;
  }
  (function frame(now) {
    if (cv.offsetParent !== null) {
      if (cv.clientWidth !== W) layout();
      if (now - last > 150) { last = now; lit.set((Math.random() * cols * rows) | 0, now); }
      draw(now);
    }
    requestAnimationFrame(frame);
  })(performance.now());
}

/* ================================== KEYS ================================== */
function syncKeyUI() {
  const k = state.keys, cv = $("#sideIdenticon");
  $("#keyName").textContent = k ? `RSA-${k.bits} key` : "No signing key";
  $("#keyId").textContent = k ? k.fingerprint.split(":").slice(0, 6).join(":") + "\u2026" : "Create one in Keys";
  cv.hidden = !k; $(".av-ph").style.display = k ? "none" : "";
  if (k) identicon(cv, k.fingerprint);
  syncSignHint();
}

async function generateKeys(bits, pass) {
  const fd = new FormData();
  fd.append("bits", bits); if (pass) fd.append("passphrase", pass);
  state.keys = await api("/api/keys", fd);
  syncKeyUI(); renderKeys();
}

function renderKeys() {
  const k = state.keys, out = $("#keyOut");
  if (!k) { out.innerHTML = `<p class="empty">No key yet. Generate one to sign messages.</p>`; return; }
  out.innerHTML =
    `<h2 class="card-title">Your key pair</h2>` +
    `<div class="verdict"><div class="v-ico">\u2713</div><div><div class="t">${k.bits}-bit RSA key pair ready</div>` +
    `<div class="b">${k.locked ? "The private key is locked with your passphrase." : "The private key is not locked."}</div></div></div>` +
    `<div class="fp-box"><div class="avatar"><canvas id="bigIdenticon" width="240" height="240"></canvas></div>` +
    `<div><div class="hexline"><div class="k">Public key fingerprint (SHA-256)</div><div class="h">${esc(k.fingerprint)}</div></div>` +
    `<p class="hint">Compare this picture and fingerprint with the sender to be sure you hold the right key.</p></div></div>` +
    `<div class="btn-row">${fileLink("Public key", "stegoshield_public.pem", k.public)}${fileLink("Private key", "stegoshield_private.pem", k.private)}` +
    `<button class="btn ghost" type="button" id="copyPub"><span class="lbl">Copy public key</span></button></div>`;
  identicon($("#bigIdenticon"), k.fingerprint);
  $("#copyPub").onclick = async () => {
    try { await navigator.clipboard.writeText(k.public); toast("Public key copied", "good"); }
    catch { toast("Copy failed. Download the file instead.", "bad"); }
  };
}

const keyBits = seg("keyBits");
$("#genBtn").addEventListener("click", e => busy(e.currentTarget, "Generating...", async () => {
  await generateKeys(keyBits.value, $("#keyPass").value);
  toast(`${keyBits.value}-bit key pair ready`, "good");
}));

/* ================================== HIDE ================================== */
const hide = { w: 0, h: 0 };
const bpcSeg = seg("bpc", () => updateCapacity());
const signSrc = seg("signSrc", () => syncSignHint());
const signToggle = $("#signToggle");
const capRing = mountRing($("#capRing"), { size: 96 });

function maxMessageBytes(w, h, bpc, signed) {
  if (w * h > CFG.maxPixels) { const s = Math.sqrt(CFG.maxPixels / (w * h)); w = Math.floor(w * s); h = Math.floor(h * s); }
  const cap = Math.floor((w * h * 3 * bpc) / 8) - CFG.headerBytes;
  return Math.max(0, cap - CFG.fixedOverhead - (signed ? CFG.sigBytes : 0));
}

function updateCapacity() {
  const used = new TextEncoder().encode($("#msg").value).length;
  $("#msgCount").textContent = `${fmt(used)} bytes`;
  if (!hide.w) return;
  const cap = maxMessageBytes(hide.w, hide.h, +bpcSeg.value, signToggle.checked), over = used > cap;
  $("#capBox").hidden = false;
  $("#capRing").classList.toggle("over", over);
  capRing.set(over ? 1 : cap ? used / cap : 0, cap ? Math.round(100 * used / cap) + "%" : "0%", "used");
  $("#capHint").textContent = over
    ? `The message is ${fmt(used)} B but only ${fmt(cap)} B fit. Shorten it, use 2 bits per channel, or pick a larger image.`
    : `${fmt(used)} B of ${fmt(cap)} B that fit in this image.`;
}

function syncSignHint() {
  const mine = signSrc.value === "mine", on = signToggle.checked;
  $("#signOpts").hidden = !on;
  $("#privFile").hidden = mine;
  $("#signPass").hidden = mine ? !(state.keys && state.keys.locked) : false;
  $("#signHint").innerHTML = mine
    ? (state.keys ? `Using the ${state.keys.bits}-bit key from the Keys tab.`
                  : `No key yet. <button type="button" class="linkbtn" id="quickGen">Generate one now</button> or upload a .pem file.`)
    : "Choose your private key file. Enter its passphrase if it is locked.";
  $('#stackList [data-layer="rsa"]').classList.toggle("off", !on);
  updateCapacity();
}

hide.dz = dropzone($("#hideDrop"), f => {
  const url = URL.createObjectURL(f), img = new Image();
  img.onload = () => {
    hide.w = img.naturalWidth; hide.h = img.naturalHeight;
    $("#coverPreview").innerHTML = `<img src="${url}" alt="Cover image preview">`;
    $("#coverMeta").textContent = `${f.name} \u00B7 ${hide.w}\u00D7${hide.h} px \u00B7 ${(f.size / 1024).toFixed(0)} KB`;
    updateCapacity();
  };
  img.onerror = () => toast("That file could not be read as an image.", "bad");
  img.src = url;
});

$("#msg").addEventListener("input", updateCapacity);
signToggle.addEventListener("change", syncSignHint);
$("#hidePw").addEventListener("input", e => {
  const [lvl, text] = pwLevel(e.target.value);
  $("#pwMeter").className = "meter" + (lvl ? " l" + lvl : "");
  $("#pwHint").textContent = text;
});

async function privateKeyForSigning() {
  if (signSrc.value === "mine") {
    if (!state.keys) throw new Error("No key yet. Generate one in the Keys tab, or upload a .pem file.");
    return { pem: state.keys.private, pass: state.keys.locked ? $("#signPass").value : "" };
  }
  const f = $("#privFile").files[0];
  if (!f) throw new Error("Choose your private key (.pem) file.");
  return { pem: await f.text(), pass: $("#signPass").value };
}

$("#sealBtn").addEventListener("click", e => busy(e.currentTarget, "Sealing...", async () => {
  if (!hide.dz.file) throw new Error("Choose a cover image first.");
  const message = $("#msg").value, pw = $("#hidePw").value;
  if (!message.trim()) throw new Error("Write a message to hide.");
  if (pw.length < CFG.minPassword) throw new Error(`Use a password of at least ${CFG.minPassword} characters.`);
  if (pw !== $("#hidePw2").value) throw new Error("The two passwords do not match.");
  const fd = new FormData(), sign = signToggle.checked;
  fd.append("cover", hide.dz.file, hide.dz.file.name);
  fd.append("message", message); fd.append("password", pw); fd.append("bpc", bpcSeg.value); fd.append("sign", sign);
  if (sign) {
    const k = await privateKeyForSigning();
    fd.append("private_key", k.pem); if (k.pass) fd.append("key_passphrase", k.pass);
  }
  await renderHide(await api("/api/hide", fd));
}));

async function renderHide(d) {
  const m = d.metrics, box = $("#hideResult");
  const psnr = m.psnr === null ? "\u221E" : m.psnr.toFixed(1);
  const untouched = 100 - m.changed_pct;
  const sum = d.bands.reduce((a, b) => a + b, 0) || 1, max = Math.max(...d.bands, 1);
  const imgs = { cover: d.cover, stego: d.stego, diff: d.diff };
  const notes = {
    cover: "The untouched original.",
    stego: "The image with your message hidden inside. Look closely: you cannot tell it apart.",
    diff: "Only the glowing dots changed. The message is scattered, so there is no block to find.",
  };
  box.innerHTML =
    `<div class="verdict"><div class="v-ico">\u2713</div><div><div class="t">Message sealed inside the image</div>` +
    `<div class="b">Share the PNG and the password through separate channels. Keep it as PNG: saving as JPEG destroys the hidden data.` +
    `${d.resized ? ` The image was reduced to ${d.size[0]}\u00D7${d.size[1]} so hiding stays fast.` : ""}</div></div></div>` +
    `<div class="rgrid c2">` +
      `<div class="glass card viewer"><h2 class="card-title">Compare</h2>` +
        `<div class="seg" id="viewTabs"><button type="button" data-v="cover" class="on">Original</button>` +
        `<button type="button" data-v="stego">With message</button><button type="button" data-v="diff">Changed pixels</button></div>` +
        `<img id="viewImg" src="${d.cover}" alt="Selected view of the image"><p class="hint" id="viewNote">${notes.cover}</p></div>` +
      `<div class="glass card"><h2 class="card-title">Invisibility</h2><div class="rings">` +
        `<div class="ring-card"><div data-ring="psnr"></div><p>Image quality (PSNR)</p></div>` +
        `<div class="ring-card"><div data-ring="untouched"></div><p>Pixels never touched</p></div>` +
        `<div class="ring-card"><div data-ring="change"></div><p>Largest colour change</p></div>` +
        `<div class="ring-card"><div data-ring="payload"></div><p>Capacity used</p></div></div></div>` +
    `</div>` +
    `<div class="rgrid c3">` +
      `<div class="glass card"><h2 class="card-title">What happened</h2><div id="hideLadder"></div></div>` +
      `<div class="glass card"><h2 class="card-title">Where the bits went</h2><div class="bars">` +
        d.bands.map((c, i) => `<span><i style="--i:${i}" data-h="${Math.max(4, Math.round(100 * c / max))}"></i></span>`).join("") +
        `</div><p class="bars-cap">Changed pixels from left to right. The busiest slice holds ${(100 * max / sum).toFixed(1)}% of them (an even split is ${(100 / d.bands.length).toFixed(1)}%), so there is no hotspot to find.</p></div>` +
      `<div class="glass card"><h2 class="card-title">Download</h2><div class="btn-row">` +
        `<a class="btn primary" href="${d.stego}" download="stegoshield_output.png"><span class="lbl">Stego image (PNG)</span></a>` +
        (d.signed && state.keys ? fileLink("Public key", "stegoshield_public.pem", state.keys.public) : "") + `</div>` +
        `<div class="hexline"><div class="k">SHA-256 of the message</div><div class="h">${esc(d.sha256)}</div></div>` +
        `<div class="hexline"><div class="k">MDC</div><div class="h">${esc(d.mdc)}</div></div>` +
        `<div class="hexline"><div class="k">HMAC-SHA256</div><div class="h">${esc(d.hmac)}</div></div>` +
        (d.fingerprint ? `<div class="hexline"><div class="k">Signing key fingerprint</div><div class="h">${esc(d.fingerprint)}</div></div>` : "") + `</div>` +
    `</div>`;
  box.hidden = false;

  ladder($("#hideLadder"), d.steps);
  const ringOpts = { size: 112 };
  mountRing($('[data-ring="psnr"]'), { ...ringOpts, c1: "#7C5CFF", c2: "#4DA3FF" }).set(m.psnr === null ? 1 : m.psnr / 100, psnr, "dB");
  mountRing($('[data-ring="untouched"]'), { ...ringOpts, c1: "#4DF0C4", c2: "#4DA3FF" }).set(untouched / 100, untouched.toFixed(1) + "%", "untouched");
  mountRing($('[data-ring="change"]'), ringOpts).set(m.max_change / 255, `${m.max_change}`, "of 255");
  mountRing($('[data-ring="payload"]'), { ...ringOpts, c1: "#FF9A5A", c2: "#FF4FA3" }).set(d.payload_bytes / d.capacity_bytes, Math.max(1, Math.round(100 * d.payload_bytes / d.capacity_bytes)) + "%", fmt(d.payload_bytes) + " B");
  raf2(() => $$(".bars i", box).forEach(i => { i.style.height = i.dataset.h + "%"; }));

  $("#viewTabs").addEventListener("click", e => {
    const b = e.target.closest("button"); if (!b) return;
    $$("button", e.currentTarget).forEach(x => x.classList.toggle("on", x === b));
    $("#viewImg").src = imgs[b.dataset.v]; $("#viewNote").textContent = notes[b.dataset.v];
  });
  box.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });

  const blob = await (await fetch(d.stego)).blob();
  state.lastStego = new File([blob], "stegoshield_output.png", { type: "image/png" });
  pickers.forEach(p => { p.useLast = true; p.sync(); });
}

/* ================================= REVEAL ================================= */
const rvPick = imagePicker("#rvDrop", "#rvLast");
const rvKey = pubKeyPicker("rv");

$("#rvBtn").addEventListener("click", e => busy(e.currentTarget, "Verifying...", async () => {
  const file = rvPick.file, pw = $("#rvPw").value;
  if (!file) throw new Error("Choose an image first.");
  if (!pw) throw new Error("Enter the password.");
  const fd = new FormData();
  fd.append("image", file, file.name || "image.png"); fd.append("password", pw);
  const pk = await rvKey.get(); if (pk) fd.append("public_key", pk);
  renderReveal(await api("/api/reveal", fd));
}));

function renderReveal(d) {
  const out = $("#rvOut"), passed = d.checks.filter(c => c.ok === true).length;
  let verdict;
  if (!d.ok) verdict = ["bad", "\u2715", "Nothing was revealed", d.error];
  else if (d.signature_verified) verdict = ["", "\u2713", "Authentic and intact", `Every check passed, and the sender's RSA signature matches key ${d.fingerprint.slice(0, 23)}\u2026`];
  else verdict = ["warn", "!", "Intact, but the sender is not verified", `The message was not changed, but ${d.signed ? "no sender key was supplied" : "it is unsigned"}, so anyone who knows the password could have written it.`];

  out.innerHTML =
    `<h2 class="card-title">Result</h2>` +
    `<div class="verdict ${verdict[0]}"><div class="v-ico">${verdict[1]}</div><div><div class="t">${esc(verdict[2])}</div><div class="b">${esc(verdict[3])}</div></div></div>` +
    `<div class="score"><div id="scoreRing"></div><p class="hint">${passed} of ${TOTAL_CHECKS} layers confirmed${d.ok ? ". Any skipped layer is optional." : ". The first failing layer stopped everything."}</p></div>` +
    (d.ok ? `<h3 class="h-sm">Message</h3><div class="secret" id="secretBox"></div>` : "") +
    `<h3 class="h-sm">Verification</h3><div id="rvLadder"></div>`;

  const ringEl = $("#scoreRing");
  ringEl.classList.toggle("over", !d.ok); ringEl.classList.toggle("good", d.ok);
  mountRing(ringEl, { size: 104, c1: "#4DF0C4", c2: "#4DA3FF" }).set(passed / TOTAL_CHECKS, `${passed}/${TOTAL_CHECKS}`, "layers");
  ladder($("#rvLadder"), d.checks);
  if (d.ok) decode($("#secretBox"), d.message);
}

/* ================================ ATTACK LAB ============================== */
const ATTACKS = [
  { id: "noise", name: "Random bit noise", what: "Randomises the last bit of a share of all pixels, hoping to wipe whatever is hidden.", expect: "Caught while extracting" },
  { id: "jpeg", name: "JPEG recompression", what: "Saves the image as a JPEG, as chat apps and social networks do.", expect: "Caught while extracting" },
  { id: "flip", name: "Flip one ciphertext bit", what: "An attacker who found the payload flips a single bit of the encrypted data.", expect: "Caught by the MDC" },
  { id: "fix", name: "Flip a bit and repair the MDC", what: "A smarter attacker also recomputes the MDC, which anyone can do.", expect: "Caught by the HMAC" },
  { id: "forge", name: "Forge a message", what: "The password leaked. The attacker seals a brand-new message with valid MDC, HMAC and encryption, and signs it with their own key.", expect: "Caught only by the RSA signature, if you verify the sender" },
];
const atk = { kind: "noise" };
const atkPick = imagePicker("#atkDrop", "#atkLast");
const atkKey = pubKeyPicker("atk");

$("#atkList").innerHTML = ATTACKS.map((a, i) =>
  `<button type="button" class="atk${i === 0 ? " on" : ""}" data-id="${a.id}"><b>${esc(a.name)}</b><p>${esc(a.what)}</p><em>${esc(a.expect)}</em></button>`).join("");
$("#atkList").addEventListener("click", e => {
  const b = e.target.closest(".atk"); if (!b) return;
  atk.kind = b.dataset.id;
  $$(".atk").forEach(x => x.classList.toggle("on", x === b));
  $("#atkFakeWrap").hidden = atk.kind !== "forge";
  $("#atkNoiseWrap").hidden = atk.kind !== "noise";
});
$("#atkNoiseWrap").hidden = false;
const noise = $("#atkNoise");
function syncNoise() {
  const p = (noise.value - noise.min) / (noise.max - noise.min) * 100;
  noise.style.setProperty("--p", p + "%"); $("#atkNoiseVal").textContent = noise.value + "%";
}
noise.addEventListener("input", syncNoise); syncNoise();

$("#atkBtn").addEventListener("click", e => busy(e.currentTarget, "Attacking...", async () => {
  const file = atkPick.file, pw = $("#atkPw").value;
  if (!file) throw new Error("Choose a stego image first.");
  if (!pw) throw new Error("Enter the password used when hiding.");
  const fd = new FormData();
  fd.append("image", file, file.name || "image.png"); fd.append("password", pw); fd.append("kind", atk.kind);
  fd.append("fake_text", $("#atkFake").value); fd.append("fraction", String(noise.value / 100));
  const pk = await atkKey.get(); if (pk) fd.append("public_key", pk);
  renderAttack(await api("/api/attack", fd), URL.createObjectURL(file));
}));

function renderAttack(d, beforeUrl) {
  const box = $("#atkOut"), blocked = d.outcome === "blocked";
  const hint = atk.kind === "forge" && !d.signature_verified ? " Supply the genuine sender's public key to expose a forged signature." : "";
  box.innerHTML =
    `<div class="verdict ${blocked ? "" : "warn"}"><div class="v-ico">${blocked ? "\u2713" : "!"}</div><div>` +
    `<div class="t">${blocked ? "Attack stopped by " + esc(d.stopped_by) : "The attack was not detected"}</div>` +
    `<div class="b">${esc(blocked ? d.error : "Every check that could run passed." + hint)}</div></div></div>` +
    `<div class="rgrid c2">` +
      `<div class="glass card"><h2 class="card-title">Before and after</h2><div class="versus">` +
        `<div><img src="${beforeUrl}" alt="Image before the attack"><p>Before the attack</p></div>` +
        `<div><img src="${d.attacked}" alt="Image after the attack"><p>After the attack. Your eyes cannot tell.</p></div></div></div>` +
      `<div class="glass card"><h2 class="card-title">${blocked ? "Where it was caught" : "What the checks saw"}</h2><div id="atkLadder"></div>` +
        (blocked ? "" : `<h3 class="h-sm" style="margin-top:1.2rem">Message the receiver would trust</h3><div class="secret" style="margin-top:.6rem">${esc(d.message)}</div>`) + `</div>` +
    `</div>`;
  box.hidden = false;
  ladder($("#atkLadder"), d.checks);
  box.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
}

/* ============================== HOW IT WORKS ============================== */
ladder($("#flowSend"), [
  { name: "SHA-256", ok: true, detail: "Fingerprint the message so any later change is visible." },
  { name: "AES-256-GCM", ok: true, detail: "Encrypt it. The key comes from your password through PBKDF2 and HKDF." },
  { name: "MDC", ok: true, detail: "Hash the sealed box so anyone can detect modification." },
  { name: "HMAC-SHA256", ok: true, detail: "Tag the box with a secret key. Only password holders can forge it." },
  { name: "RSA-PSS signature", ok: true, detail: "Sign everything with your private key to prove who sent it." },
  { name: "LSB steganography", ok: true, detail: "Hide the bytes in the last bit of password-chosen pixels." },
], { numbered: true, stagger: 0 });
ladder($("#flowRecv"), [
  { name: "LSB extraction", ok: true, detail: "Find the same pixels with the password and read the bits." },
  { name: "MDC", ok: true, detail: "Was the sealed box modified?" },
  { name: "RSA-PSS signature", ok: true, detail: "Did the real sender sign it?" },
  { name: "HMAC-SHA256", ok: true, detail: "Is the tag valid for this password?" },
  { name: "AES-256-GCM", ok: true, detail: "Decrypt and verify the GCM tag." },
  { name: "SHA-256", ok: true, detail: "Does the message match its fingerprint?" },
], { numbered: true, stagger: 0 });

/* ================================== START ================================= */
syncKeyUI();
pixelField($("#pixelField"));
show(location.hash.slice(1));
window.addEventListener("hashchange", () => show(location.hash.slice(1)));
})();
