// Drishti SOC dashboard logic - Owner: Kashish (Dashboard & Reporting Lead)
// Every 3 seconds it asks the server for new data and redraws the page.

const REFRESH_MS = 3000;
let lastAlertId = 0;
let currentIncident = null;

// ---------- small helpers ----------
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(url + " -> " + r.status);
  return r.json();
}

function istTime(iso) {
  return new Date(iso).toLocaleTimeString("en-IN", { timeZone: "Asia/Kolkata" });
}

function istDateTime(iso) {
  return new Date(iso).toLocaleString("en-IN", { timeZone: "Asia/Kolkata" });
}

function esc(text) {   // stop log text from breaking the page (HTML injection)
  return String(text ?? "-").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------- charts ----------
const severityChart = new Chart(document.getElementById("severityChart"), {
  type: "doughnut",
  data: {
    labels: ["Low", "Medium", "High", "Critical"],
    datasets: [{ data: [0, 0, 0, 0], backgroundColor: ["#2e86c1", "#d4ac0d", "#e67e22", "#ff1e1e"], borderWidth: 0 }]
  },
  options: { maintainAspectRatio: false, plugins: { legend: { position: "right", labels: { color: "#e0e6f0" } } } }
});

const timelineChart = new Chart(document.getElementById("timelineChart"), {
  type: "line",
  data: { labels: [], datasets: [{ label: "Alerts", data: [], borderColor: "#4da3ff", backgroundColor: "rgba(77,163,255,0.2)", fill: true, tension: 0.3 }] },
  options: {
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: { x: { ticks: { color: "#8a9bb8" } }, y: { beginAtZero: true, ticks: { color: "#8a9bb8", precision: 0 } } }
  }
});

// ---------- refresh functions ----------
async function refreshStats() {
  const s = await getJSON("/api/stats");
  document.getElementById("kpiEvents").textContent = s.events_last_5_min;
  document.getElementById("kpiAlerts").textContent = s.alerts;
  document.getElementById("kpiIncidents").textContent = s.open_incidents;
  document.getElementById("kpiCritical").textContent = s.by_severity.critical;
  severityChart.data.datasets[0].data = ["low", "medium", "high", "critical"].map(k => s.by_severity[k]);
  severityChart.update();

  const now = Date.now();
  document.getElementById("hostList").innerHTML = s.hosts.map(h => {
    const online = now - new Date(h.last_seen).getTime() < 5 * 60 * 1000;   // seen in last 5 minutes
    return `<li><span class="dot ${online ? "on" : "off"}"></span>${esc(h.host)} <small>(${h.n} events, last ${istTime(h.last_seen)})</small></li>`;
  }).join("");
}

async function refreshAlerts() {
  const alerts = await getJSON("/api/alerts?limit=40");
  const body = document.getElementById("alertsBody");
  body.innerHTML = alerts.map(a => `
    <tr class="${a.id > lastAlertId && lastAlertId > 0 ? "new" : ""}">
      <td>${istTime(a.timestamp)}</td>
      <td><span class="sev ${a.severity}">${a.severity}</span></td>
      <td><b>${esc(a.title)}</b><br><small>${esc(a.description)}</small></td>
      <td>${esc(a.host)}</td>
      <td>${esc(a.src_ip)}</td>
      <td>${esc(a.technique)}<br><small>${esc(a.tactic)}</small></td>
      <td><small>${esc(a.it_act)}</small></td>
    </tr>`).join("");
  if (alerts.length) lastAlertId = Math.max(lastAlertId, alerts[0].id);

  const tl = await getJSON("/api/alerts/timeline");
  timelineChart.data.labels = tl.map(r => new Date(r.minute + ":00+00:00")
    .toLocaleTimeString("en-IN", { timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit" }));
  timelineChart.data.datasets[0].data = tl.map(r => r.n);
  timelineChart.update();
}

async function refreshHeatmap() {
  const tactics = await getJSON("/api/mitre");
  document.getElementById("heatmap").innerHTML = tactics.map(t => `
    <div class="tactic"><h4>${esc(t.tactic)}</h4>
      ${t.techniques.map(x => `
        <div class="tech ${x.count >= 5 ? "hit3" : x.count >= 2 ? "hit2" : x.count >= 1 ? "hit1" : ""}" title="${esc(x.name)}">
          <b>${esc(x.id)}</b>${esc(x.name)}${x.count ? ` <b>(${x.count})</b>` : ""}
        </div>`).join("")}
    </div>`).join("");
}

async function refreshIncidents() {
  const list = await getJSON("/api/incidents");
  document.getElementById("incidentList").innerHTML = list.map(i => `
    <li onclick="openIncident(${i.id})">
      <span class="sev ${i.severity}">${i.severity}</span> #${i.id} ${esc(i.title)}<br>
      <small>${esc(i.incident_key)} &middot; ${i.alert_count} alerts &middot; ${i.status}</small>
    </li>`).join("") || "<li>No incidents yet</li>";
}

async function refreshAll() {
  try {
    await Promise.all([refreshStats(), refreshAlerts(), refreshHeatmap(), refreshIncidents()]);
    setStatus(true);
  } catch (e) {
    console.error(e);
    setStatus(false);
  }
}

function setStatus(ok) {
  const s = document.getElementById("status");
  s.className = "status " + (ok ? "ok" : "down");
  s.innerHTML = ok ? "&#9679; LIVE" : "&#9679; SERVER OFFLINE";
}

// ---------- incident pop-up ----------
async function openIncident(id) {
  const d = await getJSON(`/api/incidents/${id}`);
  currentIncident = id;
  document.getElementById("modalTitle").textContent = `Incident #${id}: ${d.incident.title}`;
  document.getElementById("modalInfo").innerHTML =
    `Severity: <span class="sev ${d.incident.severity}">${d.incident.severity}</span> &nbsp; Source: ${esc(d.incident.incident_key)}
     &nbsp; First seen: ${istDateTime(d.incident.first_seen)} &nbsp; Status: ${d.incident.status}`;
  document.getElementById("modalTimeline").innerHTML = d.alerts.map(a => `
    <li><b>${istTime(a.timestamp)}</b> &mdash; <span class="sev ${a.severity}">${a.severity}</span> ${esc(a.title)}
      <br><small>${esc(a.technique)} (${esc(a.tactic)}) &middot; ${esc(a.it_act)}</small>
      <br><small>${esc(a.description)}</small></li>`).join("");
  document.getElementById("reportLink").href = `/api/incidents/${id}/report`;
  document.getElementById("modal").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal").classList.add("hidden");
}

document.getElementById("closeIncidentBtn").onclick = async () => {
  await fetch(`/api/incidents/${currentIncident}/close`, { method: "POST" });
  closeModal();
  refreshIncidents();
};

// ---------- Red Button ----------
document.getElementById("redButton").onclick = async () => {
  if (!confirm("Start the demo attack on the LAB virtual machines?")) return;
  const btn = document.getElementById("redButton");
  btn.disabled = true;
  btn.textContent = "ATTACK RUNNING...";
  try {
    const r = await fetch("/api/redbutton", { method: "POST" });
    const d = await r.json();
    if (!r.ok) alert("Red Button error: " + (d.detail || "unknown"));
  } catch (e) {
    alert("Could not contact the server: " + e);
  }
  setTimeout(() => { btn.disabled = false; btn.textContent = "RED BUTTON"; }, 60000);
};

// ---------- start ----------
setInterval(() => {
  document.getElementById("clock").textContent = new Date().toLocaleTimeString("en-IN", { timeZone: "Asia/Kolkata" });
}, 1000);
refreshAll();
setInterval(refreshAll, REFRESH_MS);
