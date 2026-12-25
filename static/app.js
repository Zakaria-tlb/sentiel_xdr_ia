"use strict";

const by = id => document.getElementById(id);
const range = (n, digits = 2) => typeof n === "number" && Number.isFinite(n)
  ? n.toLocaleString("fr-FR", {maximumFractionDigits: digits}) : "—";
const pct = (n, digits = 2) => typeof n === "number" && Number.isFinite(n)
  ? n.toLocaleString("fr-FR", {style: "percent", maximumFractionDigits: digits}) : "—";
const val = n => n === null || n === undefined || n === "" ? "—" : String(n);

const VIEWS = {analyse:"Analyse des flux", benchmark:"Comparatif modèles", protocole:"Protocole & limites"};
const FALLBACK_NAMES = {official:"Partitions officielles", full:"UNSW‑NB15 complet", logistic:"Régression logistique", xgboost:"XGBoost", isolation:"Isolation Forest", mlp:"MLP", hybrid:"Hybride · XGBoost + Isolation Forest"};
const HINTS = {logistic:"Référence supervisée pour la comparaison.",xgboost:"Classification supervisée des attaques connues.",isolation:"Détection d’écarts au trafic normal, sans attribution de famille.",mlp:"Réseau de neurones supervisé sur caractéristiques tabulaires.",hybrid:"XGBoost attribue les familles d’attaque. Isolation Forest peut signaler séparément un flux inhabituel sans lui attribuer de famille."};
const DECISIONS = {normal:"Normal",attack:"Attaque",anomaly:"Anomalie à vérifier"};
const COUNT_LABELS = {train:"Entraînement", early:"Arrêt anticipé",validation:"Validation", val:"Validation",calibration:"Calibration",test:"Test", total:"Total",n_input:"Flux en entrée",n_train:"Entraînement",n_test:"Test",n_val:"Validation",n_validation:"Validation",n_early:"Arrêt anticipé",n_train_overlap_removed:"Doublons inter-partitions retirés"};
const PAGE_SIZE = 20;
const ANALYSIS_DATASET = "official";
const ANALYSIS_PROFILE = "soc";
let meta = {datasets:[],methods:[]};
let result = null;
let resultRows = [];
let filtered = [];
let page = 0;
let busy = false;
let benchRequest = 0;
let bench = null;
let benchSource = null;
let benchActual = null;
let shown = "analyse";
let lastDialogTrigger = null;

function el(tag, text, className) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = text;
  if (className) n.className = className;
  return n;
}
function opt(value, text) {
  const n = el("option", text);
  n.value = value;
  return n;
}
function setNotice(id, message, error = false) {
  const n = by(id);
  n.textContent = message || "";
  n.classList.toggle("error", error);
  n.hidden = !message;
}
function failureMessage(detail) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map(d => d?.msg || String(d)).join(" · ");
  if (detail?.message) return String(detail.message);
  if (detail?.error) return String(detail.error);
  return null;
}
async function request(url, options = {}) {
  let response;
  try { response = await fetch(url, options); }
  catch (cause) {
    if (cause.name === "AbortError") throw cause;
    throw new Error("Impossible de joindre l’API. Vérifiez que le serveur est démarré.");
  }
  let data;
  try { data = await response.json(); }
  catch {
    throw new Error(response.ok ? "Réponse de l’API illisible." : `Requête refusée (HTTP ${response.status}).`);
  }
  if (!response.ok) throw new Error(failureMessage(data.detail ?? data) ?? `Requête refusée (HTTP ${response.status}).`);
  return data;
}
function datasetLabel(id) { return meta.datasets.find(d => d.id === id)?.label || FALLBACK_NAMES[id] || val(id); }
function methodLabel(id) { return meta.methods.find(m => m.id === id)?.label || FALLBACK_NAMES[id] || val(id); }
function selectInit(select, records, prefer) {
  const old = select.value;
  select.replaceChildren(...records.map(r => opt(r.id, r.label || r.id)));
  if (records.some(r => r.id === old)) select.value = old;
  else if (records.some(r => r.id === prefer)) select.value = prefer;
  select.disabled = !records.length;
}
function datasetOptions() {
  const current = meta.datasets.find(d => d.id === ANALYSIS_DATASET);
  const ids = current?.methods;
  const methods = Array.isArray(ids)
      ? ids.map(it => typeof it === "string" ? {id:it,label:methodLabel(it)} : it)
      : current ? meta.methods : [];
  selectInit(by("method"), methods, "hybrid");
  const features = current?.features || [];
  by("feature-count").textContent = features.length ? `${features.length} caractéristiques` : "Schéma de flux UNSW‑NB15";
  by("feature-list").replaceChildren(...features.map(f => el("code", f)));
  by("features").hidden = !features.length;
  by("template").hidden = !current;
  if (current) by("template").href = `/api/template/${encodeURIComponent(current.id)}`;
  methodHint();
  syncButtons();
  if (current?.available === false) setNotice("analysis-status", "Aucun modèle entraîné n’est disponible pour ce corpus.", true);
  else if (!busy) setNotice("analysis-status","");
}
function methodHint() {
  const method = by("method").value;
  by("method-hint").textContent = HINTS[method] || "";
}
function syncButtons() {
  const ready = meta.datasets.some(d => d.id === ANALYSIS_DATASET && d.available !== false) && !!by("method").value && !by("method").disabled;
  by("analyze").disabled = busy || !ready || !by("file").files.length;
  by("demo").disabled = busy || !ready;
  by("file").disabled = busy;
  if (busy) by("method").disabled = true;
  else if (meta.datasets.length) by("method").disabled = !by("method").options.length;
}
async function init() {
  try {
    const d = await request("/api/info");
    if (!Array.isArray(d?.datasets) || !Array.isArray(d?.methods)) throw new Error("Configuration de l’API incomplète.");
    meta = d;
    by("connection").textContent = "API connectée";
    by("connection").classList.add("ok");
    selectInit(by("bench-dataset"), d.datasets, "official");
    datasetOptions();
    const maxText = d.max_rows ? `Maximum : ${range(d.max_rows)} flux par analyse.` : "";
    by("file-info").textContent = ["CSV avec en-tête.", maxText].filter(Boolean).join(" ");
    if (!d.datasets.length) setNotice("analysis-status", "Aucun modèle entraîné n’est disponible sur ce serveur.", true);
    if (shown === "benchmark") loadBenchmark();
  } catch (error) {
    by("connection").textContent = "API indisponible";
    by("connection").classList.add("bad");
    setNotice("analysis-status", error.message, true);
    setNotice("bench-status", error.message, true);
  }
}
function navigate() {
  const v = location.hash.slice(1);
  shown = Object.prototype.hasOwnProperty.call(VIEWS, v) ? v : "analyse";
  by("breadcrumb").textContent = VIEWS[shown];
  document.querySelectorAll(".view").forEach(n => n.hidden = n.id !== shown);
  document.querySelectorAll(".nav a").forEach(n => {
    if (n.dataset.view === shown) n.setAttribute("aria-current", "page");
    else n.removeAttribute("aria-current");
  });
  if (shown === "benchmark" && meta.datasets.length && benchActual !== by("bench-dataset").value) loadBenchmark();
}
by("file").addEventListener("change", () => {
  const f = by("file").files[0];
  const max = meta.max_rows ? `Maximum : ${range(meta.max_rows)} flux par analyse.` : "";
  by("file-info").textContent = f ? `${f.name} · ${range(f.size/1024,1)} Kio` : `CSV avec en-tête. ${max}`;
  syncButtons();
});
by("method").addEventListener("change", methodHint);
by("upload-form").addEventListener("submit", e => {
  e.preventDefault();
  if (by("file").files.length) runAnalysis(false);
});
by("demo").addEventListener("click", () => runAnalysis(true));

async function runAnalysis(demo) {
  if (busy) return;
  const dataset = ANALYSIS_DATASET;
  const method = by("method").value;
  const file = by("file").files[0];
  busy = true;
  syncButtons();
  by("analysis-fp").hidden = true;
  setNotice("analysis-status", "Analyse en cours…");
  try {
    const path = demo ? "/api/demo" : "/api/analyze";
    // Le profil SOC existe pour XGBoost et hybride ; les trois autres méthodes ont leurs seuils de benchmark.
    const profile = ["xgboost","hybrid"].includes(method) ? ANALYSIS_PROFILE : "benchmark";
    const args = new URLSearchParams({dataset,method,profile});
    const options = {method:"POST"};
    if (!demo) {
      options.headers = {"Content-Type":"text/csv"};
      options.body = file;
    }
    const d = await request(`${path}?${args}`, options);
    if (!Array.isArray(d?.rows) || !d?.summary) throw new Error("L’API n’a pas renvoyé de résultat exploitable.");
    renderAnalysis(d, demo, file);
    setNotice("analysis-status", "Analyse terminée. Les résultats sont disponibles ci-dessous.");
  } catch (error) {
    setNotice("analysis-status", `${error.message}${result ? " Le dernier résultat réussi reste affiché." : ""}`, true);
  } finally {
    busy = false;
    if (by("method").options.length) by("method").disabled = false;
    syncButtons();
  }
}
function renderExploration(data) {
  const root = by("exploration-body");
  root.replaceChildren();
  by("exploration").hidden = !data;
  if (!data) return;
  const vocabulary = {proto:"Protocoles",service:"Services",state:"États",dur:"Durée (s)",
    sbytes:"Octets source",dbytes:"Octets destination",spkts:"Paquets source",dpkts:"Paquets destination"};
  for (const [key,items] of Object.entries(data.categories || {})) {
    const panel=el("div");
    panel.append(el("h3",vocabulary[key]||key),simpleTable(["Valeur","Flux"],items.map(r=>[r.value,range(r.count)]),"compact"));
    root.append(panel);
  }
  if(data.numeric?.length){
    const panel=el("div");
    panel.append(el("h3","Distribution des mesures"),simpleTable(["Variable","Médiane","95e percentile"],data.numeric.map(r=>[
      vocabulary[r.feature]||r.feature,range(r.median,5),range(r.p95,5)]),"compact"));
    root.append(panel);
  }
  root.append(el("p",`${range(data.missing_values)} valeurs manquantes dans les colonnes analysées.`,"small"));
}
function renderAnalysis(d, demo, file) {
  result = d;
  resultRows = d.rows;
  renderExploration(d.exploration);
  by("results").hidden = false;
  const provenance = demo ? (d.source || "Démonstration") : file?.name;
  by("result-provenance").textContent = [provenance, methodLabel(d.method)].filter(Boolean).join(" · ");
  const fp = d.errors?.fp;
  by("analysis-fp-count").textContent = Number.isFinite(fp) ? range(fp) : "Non mesurable";
  by("analysis-fp-details").textContent = Number.isFinite(fp)
    ? `${range(fp)} flux réellement normaux signalés par erreur ; parmi ${range(d.errors.n_labeled)} flux étiquetés. FPR : ${pct(d.errors.fpr)}.`
    : "Le fichier ne fournit pas de labels exploitables. Impossible de compter les fausses alertes sans vérité terrain.";
  by("analysis-fp").hidden = false;
  by("result-latency").textContent = typeof d.summary.latency_ms === "number" ? `${range(d.summary.latency_ms,3)} ms d’inférence` : "Latence non fournie";
  const cards = [
      [d.summary.n_rows,"Flux analysés",""],
      [d.summary.n_alerts,"Total des alertes",""],
      [d.summary.n_attacks,"Attaques détectées","attack"],
      [d.summary.n_anomalies,"Anomalies à vérifier","anomaly"],
      [d.errors?.fp,"Faux positifs (étiquetés)","false-positive"]];
  by("stats").replaceChildren(...cards.map(([count,label,cls]) => {
    const box = el("div", null, `stat ${cls}`);
    box.append(el("strong",range(count)),el("span",label));
    if (cls === "false-positive") box.title = d.errors ? "Flux réellement normaux ayant déclenché une alerte, parmi les flux étiquetés." : "Non mesurable : aucune vérité terrain fournie.";
    return box;
  }));
  by("flow-hint").textContent = ["Sélectionnez un flux pour afficher le détail de sa décision.", d.explanation_note].filter(Boolean).join(" ");
  by("q").value = "";
  by("decision-filter").value = "all";
  refreshFilter();
  renderErrors(d.errors);
}
by("q").addEventListener("input", refreshFilter);
by("decision-filter").addEventListener("change", refreshFilter);
function refreshFilter() {
  const d = by("decision-filter").value;
  const q = by("q").value.trim().toLocaleLowerCase("fr");
  const matches = r => d === "all" || (d === "alerts" && ["attack","anomaly"].includes(r.decision)) || d === r.decision;
  const text = (r, i) => `${r.id ?? i+1} ${r.predicted_class ?? ""} ${DECISIONS[r.decision] ?? ""} ${r.truth ?? ""} ${r.reason ?? ""}`.toLocaleLowerCase("fr");
  filtered = resultRows.map((r,i) => ({r,i})).filter(({r,i}) => matches(r) && (!q || text(r,i).includes(q)));
  page = 0;
  renderRows();
}
function badge(d) { return el("span", DECISIONS[d] ?? val(d), `badge ${DECISIONS[d] ? d : "other"}`); }
function renderRows() {
  const start = page * PAGE_SIZE;
  const end = Math.min(start + PAGE_SIZE, filtered.length);
  const frag = document.createDocumentFragment();
  if (!filtered.length) {
    const tr = el("tr");
    const td = el("td","Aucun flux ne correspond aux filtres.","empty"); td.colSpan = 6;
    tr.append(td); frag.append(tr);
  }
  for (const {r,i} of filtered.slice(start,end)) {
    const tr = el("tr");
    const cell = el("td");
    const t = el("button", `#${r.id ?? i+1}`, "row-button");
    t.type = "button";
    t.setAttribute("aria-label", `Afficher le détail du flux ${r.id ?? i+1}`);
    t.addEventListener("click", () => openDetails(r,i,t));
    cell.append(t);
    const ds = el("td"); ds.append(badge(r.decision));
    tr.append(cell, ds,el("td",val(r.predicted_class)),
      el("td",range(r.attack_score,5)), el("td",range(r.anomaly_score,5)),
      el("td",val(r.truth)));
    frag.append(tr);
  }
  by("rows").replaceChildren(frag);
  by("page-label").textContent = filtered.length ? `${range(start+1)}–${range(end)} sur ${range(filtered.length)}` : "0 flux";
  by("prev").disabled = page <= 0;
  by("next").disabled = end >= filtered.length;
  by("export").disabled = !filtered.length;
}
by("prev").addEventListener("click", () => { if (page) { page--; renderRows(); } });
by("next").addEventListener("click", () => { if ((page+1)*PAGE_SIZE < filtered.length) { page++; renderRows(); } });
function csvCell(value) {
  let s = value === null || value === undefined ? "" : String(value);
  if (typeof value === "string" && (/^[\s\u0000-\u001f]*[=+@-]/.test(s) || /^[\t\r\n]/.test(s))) s = "'" + s;
  return '"' + s.replaceAll('"','""') + '"';
}
by("export").addEventListener("click", () => {
  const lines = [["flux","verdict","classe_predite","score_attaque","score_anomalie","verite_terrain","motif"]];
  for (const {r,i} of filtered) lines.push([r.id ?? i+1,r.decision,r.predicted_class,r.attack_score,r.anomaly_score,r.truth,r.reason]);
  const csv = "\uFEFF" + lines.map(a => a.map(csvCell).join(",")).join("\r\n") + "\r\n";
  const url = URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
  const link = el("a");
  link.href = url; link.download = "sentinel-xdr-flux.csv";
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1200);
});
function openDetails(row, index, trigger) {
  by("flow-title").textContent = `Flux #${row.id ?? index+1}`;
  const dialogContent = by("flow-content");
  const body = el("div",null,"dialog-detail");
  body.append(badge(row.decision));
  const dl = el("dl");
  for (const [k,v] of [
    ["Classe prédite",val(row.predicted_class)], ["Score attaque",range(row.attack_score,6)],
    ["Score anomalie",range(row.anomaly_score,6)], ["Vérité terrain",val(row.truth)]
  ]) dl.append(el("dt",k),el("dd",v));
  body.append(dl);
  if (row.reason) body.append(el("h3","Motif de la décision"),el("p",val(row.reason),"small"));
  body.append(el("h3","Caractéristiques explicatives"));
  if (Array.isArray(row.explanation) && row.explanation.length) {
    body.append(simpleTable(["Caractéristique","Valeur","Contribution"],row.explanation.map(e => [
      val(e.feature), typeof e.value === "number" ? range(e.value,6) : val(e.value),
      typeof e.contribution === "number" ? range(e.contribution,6) : val(e.contribution)
    ]),"compact"));
    if (row.explanation_type) body.append(el("p",row.explanation_type,"small"));
    body.append(el("p","Les contributions décrivent la décision du modèle pour ce flux, pas une cause réelle de l’attaque.","small"));
  } else body.append(el("p","Aucune contribution individuelle disponible pour cette décision.","small"));
  dialogContent.replaceChildren(body);
  lastDialogTrigger = trigger;
  const dialog = by("flow-dialog");
  if (!dialog.open) dialog.showModal();
}
by("flow-dialog").addEventListener("close", () => lastDialogTrigger?.focus());
function simpleTable(headers, rows, cls = "") {
  const wrapper = el("div",null,"scroll-table");
  const table = el("table",null,cls);
  const head = el("thead");
  const tr = el("tr");
  for (const h of headers) { const c = el("th",h); c.scope = "col"; tr.append(c); }
  head.append(tr);
  const body = el("tbody");
  for (const row of rows) {
    const r = el("tr");
    for (const value of row) {
      const cell = el("td");
      if (value instanceof Node) cell.append(value);
      else cell.textContent = val(value);
      r.append(cell);
    }
    body.append(r);
  }
  table.append(head,body); wrapper.append(table); return wrapper;
}
function renderErrors(data) {
  const dst = by("errors");
  if (!data) {
    dst.replaceChildren(el("p","Pas de vérité terrain fournie. Les décisions restent consultables, mais les erreurs ne peuvent pas être mesurées sur ce CSV.","small"));
    return;
  }
  const box = el("div",null,"truth-summary");
  box.append(el("span",`Exactitude : ${pct(data.accuracy)}`,"chip"), el("span",`Erreurs : ${range(data.n_errors)}`,"chip"));
  box.append(el("span",`Faux positifs (FP) : ${range(data.fp)}`,"chip"),
             el("span",`FPR : ${pct(data.fpr)}`,"chip"));
  if (typeof data.n_labeled === "number") box.append(el("span",`Flux étiquetés : ${range(data.n_labeled)}`,"chip"));
  if (data.scope) box.append(el("span",`Évaluation : ${data.scope}`,"chip"));
  const block = el("div",null,"truth-block");
  if (Array.isArray(data.labels) && data.labels.length && Array.isArray(data.confusion)) {
    const mat = el("div");
    mat.append(el("h3","Matrice de confusion"));
    mat.append(simpleTable(["Réel ↓ / Prédit →",...data.labels],
      data.labels.map((label,i) => [label,...data.labels.map((_,j) => range(data.confusion[i]?.[j]))])));
    block.append(mat);
  }
  if (Array.isArray(data.per_class) && data.per_class.length) {
    const classes = el("div");
    classes.append(el("h3","Rappel sur les classes connues"),
      simpleTable(["Famille","Support","Rappel"],data.per_class.map(r => [r.family,range(r.support),renderBar(r.recall)]),"compact"));
    block.append(classes);
  }
  dst.replaceChildren(box,block);
}
function renderBar(value) {
  const container = el("span");
  if (typeof value === "number" && Number.isFinite(value)) {
    const progress = el("progress",null,"bar");
    progress.max = 1; progress.value = Math.max(0,Math.min(1,value)); progress.setAttribute("aria-hidden","true");
    container.append(progress);
  }
  container.append(document.createTextNode(pct(value)));
  return container;
}

by("bench-dataset").addEventListener("change",loadBenchmark);
by("bench-method").addEventListener("change",renderClassRecall);

async function loadBenchmark() {
  const id = by("bench-dataset").value;
  if (!id || !meta.datasets.some(d => d.id === id)) return;
  const rid = ++benchRequest;
  benchActual = id;
  by("bench-body").hidden = true;
  by("bench-note").textContent = "";
  setNotice("bench-status","Chargement des résultats du corpus…");
  try {
    const d = await request(`/api/benchmark/${encodeURIComponent(id)}`);
    if (rid !== benchRequest) return;
    if (!Array.isArray(d?.metrics)) throw new Error("Le rapport de benchmark n’est pas disponible sous le format attendu.");
    benchSource = d;
    by("bench-profile-control").hidden = !d.soc?.metrics?.length;
    if (by("bench-profile-control").hidden) by("bench-profile").value = "benchmark";
    showBenchmarkProfile();
    setNotice("bench-status",!d.metrics.length ? "Aucun résultat de benchmark pour ce corpus." : "");
    by("bench-body").hidden = !d.metrics.length;
  } catch(error) {
    if (rid !== benchRequest) return;
    benchActual = null;
    setNotice("bench-status",error.message,true);
  }
}
by("bench-profile").addEventListener("change",showBenchmarkProfile);
function showBenchmarkProfile() {
  if (!benchSource) return;
  const soc = by("bench-profile").value==="soc" && benchSource.soc?.metrics?.length;
  bench = soc ? {...benchSource,...benchSource.soc} : benchSource;
  by("bench-note").textContent = soc ? `${benchSource.note} ${bench.note}` : bench.note;
  renderBenchmark(bench);
}
function renderBenchmark(d) {
  const counts = typeof d.counts === "object" && d.counts !== null ? Object.entries(d.counts) : [];
  by("dataset-counts").replaceChildren(...counts.filter(([,v]) => typeof v === "number").map(([k,v]) =>
    el("span",`${COUNT_LABELS[k] || k} : ${range(v)}`,"chip")));
  const rows = d.metrics.map(r => {
    const tr = el("tr",null,r.method === "hybrid" ? "highlight" : "");
    const metric = [methodLabel(r.method),pct(r.precision),pct(r.recall),pct(r.fpr,3),range(r.pr_auc,4),
      range(r.macro_f1,4), typeof r.latency_ms === "number" ? `${range(r.latency_ms,4)} ms` : "—",
      range(r.fp), range(r.fn), range(r.n_test)];
    for (let i=0; i<metric.length; i++) {
      const cell = el(i === 0 ? "th" : "td",metric[i]);
      if (i === 0) cell.scope = "row";
      tr.append(cell);
    }
    return tr;
  });
  by("bench-rows").replaceChildren(...rows);
  renderDelta(d.metrics);
  const classes = Array.isArray(d.class_recall) ? d.class_recall : [];
  const available = [...new Set(classes.map(r => r.method))].filter(k => typeof k === "string");
  const choices = d.metrics.map(r => r.method).filter(m => typeof m === "string");
  for (const m of available) if (!choices.includes(m)) choices.push(m);
  selectInit(by("bench-method"),choices.map(id => ({id,label:methodLabel(id)})), "hybrid");
  renderClassRecall();
}
function renderDelta(metrics) {
  const dst = by("delta");
  const x = metrics.find(m => m.method === "xgboost");
  const h = metrics.find(m => m.method === "hybrid");
  if (!x || !h || [x.fp,h.fp,x.fn,h.fn].some(n => typeof n !== "number")) {
    dst.replaceChildren(); dst.hidden = true; return;
  }
  const diff = (n, singular, plural) => `${n > 0 ? "+" : n < 0 ? "−" : ""}${range(Math.abs(n))} ${Math.abs(n) <= 1 ? singular : plural}`;
  dst.replaceChildren(el("strong","Hybride par rapport à XGBoost seul"),
    el("div", `${diff(x.fn-h.fn,"attaque détectée","attaques détectées")} · ${diff(h.fp-x.fp,"fausse alerte","fausses alertes")}, en valeur nette sur ce test.`));
  dst.hidden = false;
}
function renderClassRecall() {
  const dataset = Array.isArray(bench?.class_recall) ? bench.class_recall : [];
  const method = by("bench-method").value;
  const rows = dataset.filter(r => r.method === method);
  const target = by("class-recall");
  if (!rows.length) target.replaceChildren(el("p","Aucun rappel par famille n’a été fourni pour ce rapport.","small"));
  else target.replaceChildren(simpleTable(["Famille","Support","Rappel de détection","Rappel de famille exacte"],rows.map(r => [
    r.family,range(r.support),renderBar(r.detection_recall),renderBar(r.recall)
  ]),"compact"));
  renderBenchMatrix(bench?.metrics?.find(r => r.method === method));
}
function renderBenchMatrix(metric) {
  const target = by("bench-matrix");
  target.replaceChildren();
  target.hidden = !metric;
  if (!metric) return;
  const labels = metric.confusion_labels;
  const matrix = metric.confusion;
  const details = [];
  if (typeof metric.train_seconds === "number") details.push(`Entraînement : ${range(metric.train_seconds,1)} s`);
  if (typeof metric.notes === "string" && metric.notes.trim()) details.push(metric.notes);
  if (Array.isArray(metric.notes)) details.push(...metric.notes.filter(n => typeof n === "string"));
  if (details.length) target.append(el("p",details.join(" · "),"small"));
  if (!Array.isArray(labels) || !labels.length || !Array.isArray(matrix)) return;
  const rows = labels.map((label,i) => {
    const row = matrix[i] || [];
    const total = row.reduce((a,v) => a + (typeof v === "number" ? v : 0),0);
    return [label,...labels.map((_,j) => {
      const n = row[j];
      const cell = el("span",range(n),"matrix-value");
      if (total && typeof n === "number" && n > 0) {
        cell.style.setProperty("--density", String(0.06 + 0.43 * (n/total)));
        cell.title = `${pct(n/total)} des flux de cette classe réelle`;
      }
      return cell;
    })];
  });
  target.append(el("h3","Matrice de confusion sur le test"),simpleTable(["Réel ↓ / Prédit →",...labels],rows,"matrix"));
}
window.addEventListener("hashchange",navigate);
navigate();
init();
