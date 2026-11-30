import { card, emptyState, h, render, table } from "../lib/dom.js";
import { fmtTime } from "../lib/format.js";

const NAMES = { summary_pdf: "Security summary (PDF)", detections_csv: "Detections (CSV)", evidence_json: "Evidence bundle (JSON)" };

export default async function reports({ api, user, container }) {
  const canGenerate = user.role === "analyst" || user.role === "admin";
  const listHost = h("div", {});
  const message = h("p", { class: "form-error", role: "status" });

  async function download(report) {
    message.textContent = "";
    try {
      const blob = await api.blob(`/api/reports/${report.id}/download`);
      const url = URL.createObjectURL(blob);
      const link = h("a", { href: url, download: `aitm-sentinel-${report.report_type}-${report.id}.${report.report_type.split("_")[1]}` });
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e) {
      message.textContent = e.message;
    }
  }

  async function load() {
    const page = await api.get("/api/reports", { limit: 50 });
    render(listHost, page.items.length ? table([
      { label: "ID", key: "id" }, { label: "Type", render: (r) => NAMES[r.report_type] ?? r.report_type }, { label: "Generated", render: (r) => fmtTime(r.generated_at) },
      { label: "", render: (r) => h("button", { class: "btn small", type: "button", onclick: () => download(r) }, "Download") },
    ], page.items, { caption: "Reports" }) : emptyState("No reports yet", canGenerate ? "Generate one above." : "An analyst can generate reports."));
  }

  const type = h("select", { id: "rt" }, Object.entries(NAMES).map(([v, l]) => h("option", { value: v }, l)));
  const days = h("input", { id: "rd", type: "number", min: 1, max: 90, value: 7 });
  const sim = h("input", { id: "rs", type: "checkbox", checked: true });
  const button = h("button", { class: "btn primary", type: "submit" }, "Generate report");
  const form = h("form", {}, h("div", { class: "inline" }, h("label", { for: "rt" }, "Type"), type, h("label", { for: "rd" }, "Last (days)"), days,
    sim, h("label", { for: "rs" }, "Include SIMULATED lab data (always labelled)"), button));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    message.textContent = "Generating…";
    try {
      await api.post("/api/reports/generate", { report_type: type.value, days: Number(days.value), include_simulated: sim.checked });
      message.textContent = "Report generated.";
      await load();
    } catch (e) {
      message.textContent = e.message;
    } finally {
      button.disabled = false;
    }
  });

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Reports"),
    h("p", { class: "muted" }, "Downloadable summaries built from stored detections. Simulated and real records are labelled separately. Reports never contain passwords, cookies or tokens (the system never receives them)."))),
    canGenerate ? card("Generate a report", form) : null, message, card("Generated reports", listHost));
  await load();
}
