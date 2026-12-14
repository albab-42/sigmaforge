/* Runs before first paint, so a stored theme never flashes the other one. */
try {
  const saved = localStorage.getItem("sigmaforge-theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
} catch (_) { /* storage blocked: follow the system */ }
