// Runs before the first paint, so the page never flashes the wrong theme.
try { const t = localStorage.getItem('lanscape-theme'); if (t) document.documentElement.dataset.theme = t; } catch { /* Storage is off: follow the system. */ }
