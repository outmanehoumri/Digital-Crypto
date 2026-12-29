/* ==========================================================================
   Digital Crypto — Scripts partagés (navigation, appels API, notifications,
   copie dans le presse-papiers, animations et thème des graphiques).
   ========================================================================== */

/* ------------------------------------------------------ Navigation / sidebar */
function initSidebar() {
  const sidebar = document.getElementById('sidebar');
  const toggle = document.getElementById('menuToggle');
  const overlay = document.getElementById('sidebarOverlay');
  if (!sidebar || !toggle) return;

  const close = () => {
    sidebar.classList.remove('open');
    if (overlay) overlay.classList.remove('show');
  };

  toggle.addEventListener('click', () => {
    sidebar.classList.toggle('open');
    if (overlay) overlay.classList.toggle('show', sidebar.classList.contains('open'));
  });
  if (overlay) overlay.addEventListener('click', close);
  document.querySelectorAll('.nav-item, .nav-sub').forEach((item) => item.addEventListener('click', close));
  window.addEventListener('keydown', (event) => { if (event.key === 'Escape') close(); });
}

/* ----------------------------------------------- Groupes de menu repliables */
function initNavGroups() {
  document.querySelectorAll('.nav-group').forEach((group) => {
    const toggle = group.querySelector('.nav-toggle');
    if (!toggle) return;
    toggle.addEventListener('click', () => {
      const open = group.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  });
}

/* ------------------------------------------------------------ Notifications */
function toast(message, type = 'info', title = '') {
  const stack = document.getElementById('toastStack');
  if (!stack) return;

  const icons = {
    success: 'bi-check-circle-fill',
    error: 'bi-exclamation-octagon-fill',
    info: 'bi-info-circle-fill',
  };
  const titles = { success: 'Succès', error: 'Erreur', info: 'Information' };

  const element = document.createElement('div');
  element.className = `toast ${type}`;
  element.innerHTML = `
    <i class="bi ${icons[type] || icons.info}"></i>
    <div>
      <span class="toast-title">${title || titles[type] || ''}</span>
      <span>${escapeHtml(message)}</span>
    </div>`;
  stack.appendChild(element);

  setTimeout(() => {
    element.classList.add('removing');
    setTimeout(() => element.remove(), 280);
  }, type === 'error' ? 6500 : 4200);
}

/* ------------------------------------------------------------ Utilitaires */
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text === null || text === undefined ? '' : String(text);
  return div.innerHTML;
}

function formatNumber(value, decimals = 2) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '—';
  return number.toLocaleString('fr-FR', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
}

function debounce(fn, delay = 250) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), delay);
  };
}

/* ---------------------------------------------------- Copie presse-papiers */
async function copyText(text, button) {
  if (!text) { toast('Rien à copier.', 'info'); return; }
  try {
    await navigator.clipboard.writeText(text);
  } catch (error) {
    // Repli pour les navigateurs sans API Clipboard (contexte non sécurisé).
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  }
  if (button) {
    const original = button.innerHTML;
    button.classList.add('done');
    button.innerHTML = '<i class="bi bi-check2"></i> Copié';
    setTimeout(() => { button.classList.remove('done'); button.innerHTML = original; }, 1700);
  }
  toast('Contenu copié dans le presse-papiers.', 'success');
}

function initCopyButtons() {
  document.querySelectorAll('[data-copy-target]').forEach((button) => {
    button.addEventListener('click', () => {
      const target = document.querySelector(button.dataset.copyTarget);
      if (target) copyText(target.textContent.trim(), button);
    });
  });
}

/* ------------------------------------------------------------- Appels API */
async function apiFetch(url, options = {}) {
  const response = await fetch(url, options);
  let payload = null;
  try {
    payload = await response.json();
  } catch (error) {
    throw new Error(`Réponse serveur illisible (code ${response.status}).`);
  }
  if (!response.ok || payload.success === false) {
    throw new Error(payload.erreur || `Erreur serveur (code ${response.status}).`);
  }
  return payload;
}

function apiJson(url, data) {
  return apiFetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data || {}),
  });
}

function apiForm(url, formData) {
  return apiFetch(url, { method: 'POST', body: formData });
}

/* --------------------------------------------------------- Bouton + charger */
function setLoading(button, loading, labelWhenLoading = 'Traitement en cours...') {
  if (!button) return;
  if (loading) {
    button.dataset.label = button.innerHTML;
    button.disabled = true;
    button.innerHTML = `<span class="loader"></span> ${labelWhenLoading}`;
  } else {
    button.disabled = false;
    if (button.dataset.label) button.innerHTML = button.dataset.label;
  }
}

/* ------------------------------------------------------------------ Onglets */
function initTabs() {
  document.querySelectorAll('.tabs').forEach((group) => {
    const buttons = group.querySelectorAll('.tab');
    buttons.forEach((button) => {
      button.addEventListener('click', () => {
        buttons.forEach((b) => b.classList.remove('active'));
        button.classList.add('active');
        const container = document.querySelector(button.dataset.target)?.parentElement;
        if (!container) return;
        container.querySelectorAll('.tab-panel').forEach((panel) => panel.classList.remove('active'));
        const panel = document.querySelector(button.dataset.target);
        if (panel) panel.classList.add('active');
      });
    });
  });
}

/* -------------------------------------------------- Segmented controls */
function initSegmented() {
  document.querySelectorAll('.segmented').forEach((group) => {
    group.querySelectorAll('button').forEach((button) => {
      button.addEventListener('click', () => {
        group.querySelectorAll('button').forEach((b) => b.classList.remove('active'));
        button.classList.add('active');
        group.dispatchEvent(new CustomEvent('segment:change', {
          detail: { value: button.dataset.value },
          bubbles: true,
        }));
      });
    });
  });
}

/* ------------------------------------------------- Compteurs animés */
function animateCounters() {
  document.querySelectorAll('[data-count]').forEach((element) => {
    const target = Number(element.dataset.count);
    if (!Number.isFinite(target)) return;
    const duration = 900;
    const start = performance.now();
    const step = (now) => {
      const progress = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = Math.round(target * eased).toLocaleString('fr-FR');
      if (progress < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  });
}

/* ------------------------------------------- Thème sombre des graphiques */
function initChartTheme() {
  if (typeof Chart === 'undefined') return;
  Chart.defaults.color = '#7fae94';
  Chart.defaults.font.family = '"Segoe UI", Inter, Arial, sans-serif';
  Chart.defaults.font.size = 11.5;
  Chart.defaults.borderColor = 'rgba(60, 180, 130, 0.12)';
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 8;
  Chart.defaults.plugins.tooltip.backgroundColor = 'rgba(8, 20, 15, 0.96)';
  Chart.defaults.plugins.tooltip.borderColor = 'rgba(60, 180, 130, 0.35)';
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.padding = 11;
  Chart.defaults.plugins.tooltip.titleColor = '#e6f5ee';
  Chart.defaults.plugins.tooltip.bodyColor = '#b6d8c9';
  Chart.defaults.maintainAspectRatio = false;
}

function gridScales(extra = {}) {
  return Object.assign({
    x: { grid: { color: 'rgba(60, 180, 130, 0.09)' }, ticks: { maxRotation: 40, minRotation: 0 } },
    y: { grid: { color: 'rgba(60, 180, 130, 0.09)' }, beginAtZero: true },
  }, extra);
}

/* ------------------------------------------------ Révélation au défilement */
function initReveal() {
  const elements = document.querySelectorAll('.reveal');
  if (!elements.length) return;
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.12 });
  elements.forEach((element) => observer.observe(element));
}

/* ------------------------------------------------------ Bloc d'erreur UI */
function showError(container, message) {
  if (!container) return;
  container.classList.remove('empty');
  container.classList.add('error');
  container.textContent = message;
}

function showResult(container, value) {
  if (!container) return;
  container.classList.remove('empty', 'error');
  container.textContent = value;
}

/* ---------------------------------------------------- Thème clair / sombre */
function initTheme() {
  const root = document.documentElement;
  const toggle = document.getElementById('themeToggle');
  const label = document.getElementById('themeToggleLabel');

  const apply = (theme) => {
    const light = theme === 'light';
    if (light) root.setAttribute('data-theme', 'light');
    else root.removeAttribute('data-theme');
    if (label) label.textContent = light ? 'Thème clair' : 'Thème sombre';
    try { localStorage.setItem('cryptolab-theme', theme); } catch (error) { /* stockage indisponible */ }
  };

  // Synchronise l'état affiché avec le thème déjà posé par le script d'en-tête.
  apply(root.getAttribute('data-theme') === 'light' ? 'light' : 'dark');

  if (toggle) {
    toggle.addEventListener('click', () => {
      apply(root.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
      window.dispatchEvent(new CustomEvent('theme:change', {
        detail: { theme: root.getAttribute('data-theme') === 'light' ? 'light' : 'dark' },
      }));
    });
  }
}

/* ------------------------------------------------------------ Initialisation */
document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initSidebar();
  initNavGroups();
  initCopyButtons();
  initTabs();
  initSegmented();
  initChartTheme();
  animateCounters();
  initReveal();
});
