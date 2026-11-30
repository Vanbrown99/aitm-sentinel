// Chart.js helpers. Chart.js is loaded from a pinned CDN URL with a Subresource Integrity hash (see index.html).
// If it cannot be loaded (offline, blocked), pages fall back to tables: nothing breaks.
import { LEVELS, LEVEL_COLORS } from "./format.js";

export const chartsAvailable = () => typeof globalThis.Chart === "function";

let configured = false;
function configure() {
  if (configured || !chartsAvailable()) return;
  const C = globalThis.Chart;
  C.defaults.color = "#9da7b3";
  C.defaults.borderColor = "#30363d";
  C.defaults.font.family = "system-ui, 'Segoe UI', sans-serif";
  C.defaults.animation.duration = 250;
  C.defaults.plugins.legend.labels.boxWidth = 12;
  configured = true;
}

/** Create a chart bound to a canvas; returns the instance (or null when Chart.js is unavailable). */
export function makeChart(canvas, config, cleanups) {
  if (!chartsAvailable()) return null;
  configure();
  const chart = new globalThis.Chart(canvas, { ...config, options: { responsive: true, maintainAspectRatio: false, ...config.options } });
  cleanups?.push(() => chart.destroy());
  return chart;
}

export const levelDataset = (counts) => ({
  labels: LEVELS.map((l) => l[0].toUpperCase() + l.slice(1)),
  datasets: [{ data: LEVELS.map((l) => counts?.[l] ?? 0), backgroundColor: LEVELS.map((l) => LEVEL_COLORS[l]), borderWidth: 0 }],
});
