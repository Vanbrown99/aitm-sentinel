import { chartsAvailable, makeChart } from "../lib/charts.js";
import { card, emptyState, h, levelBadge, render, simBadge, stat, table } from "../lib/dom.js";
import { fmtTime, num } from "../lib/format.js";

export default async function network({ api, user, container, onCleanup, navigate }) {
  const canUpload = user.role === "analyst" || user.role === "admin";
  const root = h("div", {});
  const cleanups = [];
  onCleanup(() => cleanups.splice(0).forEach((fn) => fn()));
  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Network analysis"),
    h("p", { class: "muted" }, "Metadata only: DNS, TLS handshake, certificate and timing. Payloads are never read or stored, and nothing is decrypted."))), root);

  async function load() {
    const [overview, events] = await Promise.all([api.get("/api/network/overview"), api.get("/api/events", { event_type: "network", limit: 15 })]);
    cleanups.splice(0).forEach((fn) => fn());
    const parts = [];
    if (!overview.events_considered) {
      parts.push(card(null, emptyState("No network events yet", canUpload ? "Upload a capture below. Synthetic lab captures are in lab/pcaps/." : "Ask an analyst to upload a capture or run a lab scenario.")));
    } else {
      parts.push(h("div", { class: "grid cols-stats" },
        stat("Network events", overview.events_considered), stat("Simulated", overview.simulated_events),
        stat("Self-signed certificates", overview.self_signed_certificates),
        stat("Latency (mean)", overview.latency.mean_ms === null ? "–" : `${num(overview.latency.mean_ms)} ms`, `${overview.latency.samples} samples`),
        stat("Latency (p95)", overview.latency.p95_ms === null ? "–" : `${num(overview.latency.p95_ms)} ms`)));
      const tlsCanvas = h("canvas", { role: "img", "aria-label": "TLS versions" });
      const protoCanvas = h("canvas", { role: "img", "aria-label": "Events by protocol" });
      const versions = Object.entries(overview.tls_versions);
      const protocols = Object.entries(overview.by_protocol);
      parts.push(h("div", { class: "grid cols-2" },
        card("TLS versions seen", chartsAvailable() ? h("div", { class: "chart-box" }, tlsCanvas) : table([{ label: "Version", key: "k" }, { label: "Events", key: "v" }], versions.map(([k, v]) => ({ k, v })))),
        card("Events by protocol", chartsAvailable() ? h("div", { class: "chart-box" }, protoCanvas) : table([{ label: "Protocol", key: "k" }, { label: "Events", key: "v" }], protocols.map(([k, v]) => ({ k, v })))),
        card("Top destinations", table([{ label: "Destination", render: (r) => h("span", { class: "mono" }, r.destination) }, { label: "Events", key: "events" }], overview.top_destinations)),
        card("Recent network events", events.items.length ? table([
          { label: "Time", render: (e) => fmtTime(e.timestamp) }, { label: "Source", render: (e) => simBadge(e.is_simulated) },
          { label: "Connection", render: (e) => h("span", { class: "mono" }, e.summary) }], events.items) : emptyState("No events"))));
      render(root, ...parts, ...(canUpload ? [uploadCard()] : []));
      if (chartsAvailable()) {
        const palette = ["#4493f8", "#3fb950", "#d29922", "#f85149", "#a371f7", "#39c5cf"];
        makeChart(tlsCanvas, { type: "doughnut", data: { labels: versions.map(([k]) => k), datasets: [{ data: versions.map(([, v]) => v), backgroundColor: palette, borderWidth: 0 }] }, options: { plugins: { legend: { position: "right" } } } }, cleanups);
        makeChart(protoCanvas, { type: "bar", data: { labels: protocols.map(([k]) => k), datasets: [{ data: protocols.map(([, v]) => v), backgroundColor: "#4493f8" }] }, options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } }, cleanups);
      }
      return;
    }
    render(root, ...parts, ...(canUpload ? [uploadCard()] : []));
  }

  function uploadCard() {
    const file = h("input", { id: "pcap", type: "file", accept: ".pcap,.pcapng" });
    const simulated = h("input", { id: "sim", type: "checkbox", checked: true });
    const source = h("select", { id: "lat" }, h("option", { value: "auto" }, "auto (response delay, else TCP RTT)"), h("option", { value: "tcp_rtt" }, "TCP round-trip time"), h("option", { value: "response_delay" }, "response delay"));
    const message = h("p", { class: "form-error", role: "status" });
    const results = h("div", {});
    const button = h("button", { class: "btn primary", type: "submit" }, "Analyse capture");
    const form = h("form", {}, h("label", { for: "pcap" }, "Capture file (.pcap or .pcapng, authorised traffic only)"), file,
      h("div", { class: "inline" }, simulated, h("label", { for: "sim" }, "Treat as SIMULATED lab data (untick only for real, authorised captures)")),
      h("label", { for: "lat" }, "Latency measure"), source, h("div", { class: "inline" }, button), message, results);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      message.textContent = "";
      if (!file.files.length) { message.textContent = "Choose a capture file first."; return; }
      const data = new FormData();
      data.append("file", file.files[0]);
      data.append("simulated", String(simulated.checked));
      data.append("latency_source", source.value);
      button.disabled = true;
      message.textContent = "Analysing…";
      try {
        const out = await api.upload("/api/network/pcap", data);
        message.textContent = `Ingested ${out.ingested} event(s)${out.skipped ? `, skipped ${out.skipped} invalid` : ""}. Stored as ${out.simulated ? "SIMULATED" : "REAL"} data.`;
        render(results, out.results.length ? table([
          { label: "Destination", render: (r) => h("span", { class: "mono" }, r.destination) }, { label: "Protocol", key: "protocol" },
          { label: "Latency", render: (r) => (r.latency_ms === null ? "–" : `${num(r.latency_ms)} ms (${r.latency_source})`) },
          { label: "Rule score", render: (r) => (r.risk_score === null ? "–" : `${r.risk_score}/100`) }, { label: "Level", render: (r) => levelBadge(r.risk_level) },
        ], out.results) : emptyState("No TLS or DNS events found in that capture"), ...out.warnings.map((w) => h("p", { class: "muted" }, w)));
        await load();
      } catch (error) {
        message.textContent = error.message;
      } finally {
        button.disabled = false;
      }
    });
    return card("Analyse a capture file offline", h("p", { class: "muted" }, "Only handshake metadata is extracted. The uploaded file is deleted immediately after analysis."), form);
  }

  await load();
}
