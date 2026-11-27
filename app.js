const $ = id => document.getElementById(id);

const nameIndicators = [
  "xeno", "solara", "wave", "synapse", "krnl", "fluxus",
  "delta", "electron", "arceus", "evon", "oxygen", "scriptware"
];

// Heuristic script indicators. These are review signals, not malware verdicts.
const contentRules = [
  {label:"Dynamic code execution pattern", regex:/\bloadstring\s*\(/i},
  {label:"Executor environment function", regex:/\b(getgenv|getrenv|identifyexecutor|isexecutorclosure)\s*\(/i},
  {label:"Executor request API pattern", regex:/\b(syn\.request|http_request|request)\s*(?:\(|\{)/i},
  {label:"Executor-specific function", regex:/\b(queue_on_teleport|queueonteleport|getrawmetatable|setreadonly|make_writeable|hookfunction|newcclosure|checkcaller)\s*\(?/i},
  {label:"Remote script loading pattern", regex:/(?:game\s*:\s*HttpGet|HttpGetAsync|https?:\/\/[^\s"'<>]+\.lua(?:\b|$))/i},
  {label:"Potential encoded or obfuscated text", regex:/\b(string\.char|fromCharCode|atob)\s*\(/i}
];

const supportedExtensions = new Set([
  "lua","txt","js","ts","json","py","ps1","bat","cmd","vbs","hta",
  "html","xml","yml","yaml","toml","cfg","ini","log","md"
]);
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
let scanning = false;

$("startButton").addEventListener("click", () => {
  $("permissionModal").hidden = false;
});
$("rejectButton").addEventListener("click", () => {
  $("permissionModal").hidden = true;
});
$("acceptButton").addEventListener("click", async () => {
  $("permissionModal").hidden = true;
  await startPriorityScan();
});
$("historyButton").addEventListener("click", showHistory);
$("closeHistory").addEventListener("click", () => $("historyCard").hidden = true);

async function startPriorityScan() {
  if (scanning) return;

  // The browser still requires a user-approved folder on first access.
  if (window.showDirectoryPicker) {
    try {
      const directory = await window.showDirectoryPicker({id:"v3-pcs-check", mode:"read"});
      const items = [];
      await readDirectory(directory, "", items);
      await runScan(items);
      return;
    } catch (error) {
      if (error && error.name === "AbortError") return;
      // Use the standard folder picker in browsers with partial API support.
    }
  }
  $("folderInput").click();
}

$("folderInput").addEventListener("change", async event => {
  const items = Array.from(event.target.files || []).map(file => ({
    file,
    path: file.webkitRelativePath || file.name
  }));
  event.target.value = "";
  if (items.length) await runScan(items);
});

async function readDirectory(directoryHandle, prefix, output) {
  for await (const [name, handle] of directoryHandle.entries()) {
    const path = prefix ? `${prefix}/${name}` : name;
    if (handle.kind === "directory") {
      await readDirectory(handle, path, output);
    } else if (handle.kind === "file") {
      output.push({file: await handle.getFile(), path});
    }
  }
}

function getExtension(path) {
  const filename = path.split("/").pop() || "";
  const dot = filename.lastIndexOf(".");
  return dot >= 0 ? filename.slice(dot + 1).toLowerCase() : "";
}

async function inspectFile(item) {
  const {file, path} = item;
  const findings = [];
  const lowerPath = path.toLowerCase();

  for (const indicator of nameIndicators) {
    if (lowerPath.includes(indicator)) {
      findings.push(`Filename contains a known tool indicator: ${indicator}`);
    }
  }

  const extension = getExtension(path);
  if (!supportedExtensions.has(extension)) {
    return {path, findings, skipped:"Content not inspected: unsupported file type"};
  }
  if (file.size > MAX_TEXT_BYTES) {
    return {path, findings, skipped:"Content not inspected: file exceeds 2 MB"};
  }

  try {
    const content = await file.text();
    for (const rule of contentRules) {
      if (rule.regex.test(content)) findings.push(rule.label);
    }
    const lowerContent = content.toLowerCase();
    const mentioned = nameIndicators.filter(term => lowerContent.includes(term));
    if (mentioned.length) {
      findings.push(`Tool name mentioned in content: ${[...new Set(mentioned)].slice(0,5).join(", ")}`);
    }
  } catch {
    return {path, findings, skipped:"Content could not be read as text"};
  }

  return {path, findings, skipped:null};
}

async function runScan(items) {
  if (scanning) return;
  scanning = true;
  $("scanTitle").textContent = "Scanning selected items";
  $("fileCount").textContent = `${items.length} FILES`;
  $("progressBar").style.width = "0%";
  $("progressText").textContent = "Preparing scan";
  $("progressPercent").textContent = "0%";
  $("results").innerHTML = "";

  const results = [];
  for (let index = 0; index < items.length; index++) {
    results.push(await inspectFile(items[index]));
    const percent = Math.round(((index + 1) / Math.max(items.length, 1)) * 100);
    $("progressBar").style.width = `${percent}%`;
    $("progressText").textContent = `Scanned ${index + 1} of ${items.length} files`;
    $("progressPercent").textContent = `${percent}%`;
    if (index % 8 === 0) await new Promise(resolve => setTimeout(resolve, 0));
  }

  const flagged = results.filter(result => result.findings.length > 0);
  const skipped = results.filter(result => result.skipped);
  $("scanTitle").textContent = flagged.length ? `${flagged.length} item(s) flagged for review` : "Scan completed";
  $("progressText").textContent = `Completed · ${skipped.length} file(s) partially inspected`;
  $("results").innerHTML = results.length ? results.map(renderResult).join("") :
    '<div class="placeholder">No files were found in the selected folder.</div>';

  const history = JSON.parse(localStorage.getItem("v3PcsHistory") || "[]");
  history.unshift({
    date: new Date().toLocaleString(),
    total: items.length,
    flagged: flagged.length,
    skipped: skipped.length
  });
  localStorage.setItem("v3PcsHistory", JSON.stringify(history.slice(0, 20)));
  scanning = false;
}

function renderResult(result) {
  const flagged = result.findings.length > 0;
  const status = flagged
    ? '<span class="result-status status-flag">REVIEW</span>'
    : result.skipped
      ? '<span class="result-status status-skip">PARTIAL</span>'
      : '<span class="result-status status-clean">NO INDICATORS</span>';

  const details = [...result.findings, ...(result.skipped ? [result.skipped] : [])];
  const detailHtml = details.length
    ? details.map(escapeHtml).join("<br>")
    : "No matching indicators were detected in the inspected content.";

  return `<div class="result-row"><div>${escapeHtml(result.path)}<small>${detailHtml}</small></div>${status}</div>`;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, character => ({
    "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"
  })[character]);
}

function showHistory() {
  const history = JSON.parse(localStorage.getItem("v3PcsHistory") || "[]");
  $("historyList").innerHTML = history.length
    ? history.map(item => `<div class="history-item">${escapeHtml(item.date)}<br><small>${item.total} files · ${item.flagged} flagged · ${item.skipped} partially inspected</small></div>`).join("")
    : "No scans recorded yet.";
  $("historyCard").hidden = false;
}
