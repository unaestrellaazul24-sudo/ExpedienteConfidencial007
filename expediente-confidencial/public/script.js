/**
 * EXPEDIENTE CONFIDENCIAL — Lógica Interactiva del Cliente
 * ========================================================
 * Gestiona autenticación con servidor, apertura de carpetas, pizarra con
 * hilos de conexión SVG, recaudación simbólica, misiones progresivas,
 * recompensas, archivo confidencial y panel completo de administración.
 */

'use strict';

(() => {
  // -------------------------------------------------------------------------
  // ESTADO EN MEMORIA (SIN SECRETOS NI CONTRASEÑAS)
  // -------------------------------------------------------------------------
  const state = {
    authenticated: false,
    role: null, // 'agent' | 'admin' | null
    loginMode: 'agent',
    activeTab: 'portada',
    adminPane: 'progreso',
    dossier: null,
    adminData: null,
    displayFundraising: 0,
    ambientTimerId: null,
    editingIds: {
      mission: null,
      board: null,
      witness: null,
      reward: null,
      archive: null
    }
  };

  // Mensajes de recaudación automática (cada 4-6 s)
  const AMBIENT_DONATIONS = [
    { text: 'Inspector jefe ha aportado +5 €. Con el asunto: Solicitus de dias de vacaciones', amount: 5 },
    { text: 'Asociación de amigos de los animales ha aportado +20 €', amount: 20 },
    { text: 'Anónimo ha aportado +10 €. concepto: Destornillador', amount: 10 },
    { text: 'Colaborador externo ha aportado +15 €', amount: 15 }
  ];

  // -------------------------------------------------------------------------
  // UTILIDADES DE SEGURIDAD Y DOM
  // -------------------------------------------------------------------------
  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {})
      }
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Error HTTP ${res.status}`);
    }
    return data;
  }

  async function uploadFile(file, target = '') {
    const query = target ? `?target=${encodeURIComponent(target)}` : '';
    const res = await fetch(`/api/admin/upload${query}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': file.type || 'application/octet-stream'
      },
      body: file
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'Error al subir archivo.');
    }
    return data;
  }

  function showToast(message, variant = 'donation') {
    const stack = document.getElementById('toast-stack');
    if (!stack) return;
    const el = document.createElement('div');
    const variantClass =
      variant === 'unlock' ? 'toast-unlock' : variant === 'error' ? 'toast-error' : '';
    el.className = `toast-item ${variantClass}`.trim();
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 4200);
  }

  function resetEditingState() {
    state.editingIds = {
      mission: null,
      board: null,
      witness: null,
      reward: null,
      archive: null
    };
  }

  const FUNDRAISING_STORAGE_KEY = 'exp_conf_fundraising_v1';

  function syncDisplayFundraising(serverCurrent) {
    const base = Math.max(0, Number(serverCurrent || 0));
    try {
      const raw = localStorage.getItem(FUNDRAISING_STORAGE_KEY);
      if (raw) {
        const saved = JSON.parse(raw);
        if (saved && Number(saved.serverBase) === base && Number.isFinite(Number(saved.display))) {
          return Math.max(base, Number(saved.display));
        }
      }
    } catch {
      // Ignorar errores de almacenamiento local
    }
    saveDisplayFundraising(base, base);
    return base;
  }

  function saveDisplayFundraising(serverBase, display) {
    try {
      localStorage.setItem(
        FUNDRAISING_STORAGE_KEY,
        JSON.stringify({
          serverBase: Math.max(0, Number(serverBase || 0)),
          display: Math.max(0, Number(display || 0))
        })
      );
    } catch {
      // Ignorar si localStorage no está disponible
    }
  }

  function inferMediaKindFromUrl(url, fallback = '') {
    const clean = String(url || '').split('?')[0].toLowerCase().trim();
    if (!clean) return '';
    if (clean.endsWith('.mp4') || clean.endsWith('.webm')) return 'video';
    if (clean.endsWith('.pdf')) return 'pdf';
    if (/\.(jpg|jpeg|png|webp|gif|svg)$/.test(clean)) return 'image';
    return fallback || 'image';
  }

  async function runAdminAction(fn) {
    try {
      await fn();
    } catch (err) {
      showToast(err && err.message ? err.message : 'Error al procesar la operación.', 'error');
    }
  }

  function statusClassName(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'RESUELTO') return 'status-resuelto';
    if (s === 'DESBLOQUEADO') return 'status-desbloqueado';
    if (s === 'EN INVESTIGACIÓN') return 'status-investigacion';
    return 'status-pendiente';
  }

  // -------------------------------------------------------------------------
  // AUTENTICACIÓN (MÓDULO 1: ACCESO SECRETO)
  // -------------------------------------------------------------------------
  function setupAuthListeners() {
    const tabAgent = document.getElementById('tab-login-agent');
    const tabAdmin = document.getElementById('tab-login-admin');
    const label = document.getElementById('login-label');
    const loginForm = document.getElementById('login-form');
    const logoutBtn = document.getElementById('btn-logout');
    const elevateForm = document.getElementById('elevate-admin-form');

    function setLoginMode(mode) {
      state.loginMode = mode;
      tabAgent.classList.toggle('active', mode === 'agent');
      tabAdmin.classList.toggle('active', mode === 'admin');
      label.textContent =
        mode === 'admin'
          ? 'CONTRASEÑA MAESTRA DEL ADMINISTRADOR:'
          : 'CONTRASEÑA SECRETA DEL SUJETO:';
      document.getElementById('login-error').hidden = true;
    }

    tabAgent.addEventListener('click', () => setLoginMode('agent'));
    tabAdmin.addEventListener('click', () => setLoginMode('admin'));

    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = document.getElementById('login-password');
      const errBox = document.getElementById('login-error');
      const submitBtn = document.getElementById('login-submit');
      errBox.hidden = true;
      submitBtn.disabled = true;

      try {
        const res = await apiJson('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            password: input.value,
            role: state.loginMode
          })
        });
        input.value = '';
        state.authenticated = true;
        state.role = res.role;
        await enterDossier();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
        loginForm.classList.remove('shake-anim');
        void loginForm.offsetWidth;
        loginForm.classList.add('shake-anim');
      } finally {
        submitBtn.disabled = false;
      }
    });

    logoutBtn.addEventListener('click', async () => {
      try {
        await apiJson('/api/auth/logout', { method: 'POST' });
      } catch {
        // Limpiar sesión en cliente incluso si la red falla
      }
      stopAmbientDonations();
      const toastStack = document.getElementById('toast-stack');
      if (toastStack) toastStack.innerHTML = '';
      resetEditingState();
      state.authenticated = false;
      state.role = null;
      state.dossier = null;
      state.adminData = null;
      state.displayFundraising = 0;
      const adminPane = document.getElementById('admin-pane-content');
      if (adminPane) adminPane.innerHTML = '';
      switchTab('portada');
      document.getElementById('dossier-workspace').hidden = true;
      document.getElementById('session-controls').hidden = true;
      document.getElementById('gate-view').hidden = false;
    });

    elevateForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const passInput = document.getElementById('elevate-admin-password');
      const errBox = document.getElementById('elevate-admin-error');
      const submitBtn = elevateForm.querySelector('button[type="submit"]');
      errBox.hidden = true;
      if (submitBtn) submitBtn.disabled = true;
      try {
        await apiJson('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ password: passInput.value, role: 'admin' })
        });
        passInput.value = '';
        state.role = 'admin';
        showToast('Módulo 5 (Administración) desbloqueado.', 'unlock');
        await enterDossier();
        switchTab('admin');
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  async function initSession() {
    try {
      const auth = await apiJson('/api/auth/status');
      if (auth.authenticated) {
        state.authenticated = true;
        state.role = auth.role;
        await enterDossier();
      } else {
        document.getElementById('gate-view').hidden = false;
        document.getElementById('dossier-workspace').hidden = true;
      }
    } catch {
      document.getElementById('gate-view').hidden = false;
    }
  }

  async function enterDossier() {
    document.getElementById('gate-view').hidden = true;
    document.getElementById('dossier-workspace').hidden = false;
    document.getElementById('session-controls').hidden = false;

    const roleBadge = document.getElementById('role-badge');
    roleBadge.textContent =
      state.role === 'admin' ? 'COMITÉ INTERNO (ADMIN)' : 'AGENTE AUTORIZADO';

    document.getElementById('tab-btn-admin').hidden = state.role !== 'admin';
    document.getElementById('agent-to-admin-box').hidden = state.role === 'admin';
    if (state.activeTab === 'admin' && state.role !== 'admin') {
      switchTab('portada');
    }

    await refreshDossier();
    if (state.role === 'admin') {
      await refreshAdminData();
    }
    startAmbientDonations();
  }

  async function refreshDossier() {
    const dossier = await apiJson('/api/dossier');
    state.dossier = dossier;
    state.displayFundraising = syncDisplayFundraising(dossier.config.fundraisingCurrent);
    renderAll();
  }

  async function refreshAdminData() {
    if (state.role !== 'admin') return;
    state.adminData = await apiJson('/api/admin/state');
    if (state.activeTab === 'admin') {
      renderAdminPane();
    }
  }

  // -------------------------------------------------------------------------
  // NAVEGACIÓN ENTRE CARPETAS / MÓDULOS
  // -------------------------------------------------------------------------
  function setupNavigation() {
    document.getElementById('folder-tabs').addEventListener('click', (e) => {
      const btn = e.target.closest('.folder-tab');
      if (!btn || btn.hidden) return;
      switchTab(btn.dataset.tab);
    });

    document.addEventListener('click', (e) => {
      const jump = e.target.closest('[data-jump-tab]');
      if (!jump) return;
      switchTab(jump.dataset.jumpTab);
    });

    window.addEventListener('resize', () => {
      if (state.activeTab === 'portada') {
        drawBoardConnections();
      }
    });

    const boardCanvas = document.getElementById('corkboard-canvas');
    if (boardCanvas && typeof ResizeObserver === 'function') {
      const ro = new ResizeObserver(() => {
        if (state.activeTab === 'portada') {
          drawBoardConnections();
        }
      });
      ro.observe(boardCanvas);
    }

    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => {
        if (state.activeTab === 'portada') {
          drawBoardConnections();
        }
      });
    }
  }

  function switchTab(tabName) {
    if (tabName === 'admin' && state.role !== 'admin') return;
    state.activeTab = tabName;

    document.querySelectorAll('.folder-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });

    const viewIds = ['portada', 'acceso', 'misiones', 'recompensas', 'archivo', 'admin'];
    viewIds.forEach((id) => {
      const section = document.getElementById(`view-${id}`);
      if (!section) return;
      const isActive = id === tabName;
      section.hidden = !isActive;
      if (isActive) {
        section.classList.remove('active-folder');
        void section.offsetWidth;
        section.classList.add('active-folder');
      }
    });

    if (tabName === 'portada') {
      requestAnimationFrame(drawBoardConnections);
    } else if (tabName === 'admin' && state.role === 'admin') {
      renderAdminPane();
    }

    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // -------------------------------------------------------------------------
  // RENDERIZADO PRINCIPAL DEL EXPEDIENTE
  // -------------------------------------------------------------------------
  function renderAll() {
    const d = state.dossier;
    if (!d) return;

    // 1. Progreso global
    const statusBadge = document.getElementById('overall-status-badge');
    statusBadge.textContent = d.progress.overallStatus;
    statusBadge.className = `status-pill ${statusClassName(d.progress.overallStatus)}`;
    document.getElementById('progress-counter').textContent =
      `${d.progress.solvedCount} / ${d.progress.totalMissions} FASES`;
    document.getElementById('progress-fill').style.width = `${d.progress.percentage}%`;

    // Estado candado en pestañas
    document.getElementById('tab-btn-recompensas').classList.toggle('is-locked', !d.modules.rewards.unlocked);
    document.getElementById('tab-btn-archivo').classList.toggle('is-locked', !d.modules.archive.unlocked);

    // 2. Portada: foto_perfil.jpg o recuadro alternativo
    const img = document.getElementById('profile-photo-img');
    const fallback = document.getElementById('profile-photo-fallback');
    if (d.profilePhoto && d.profilePhoto.exists && d.profilePhoto.url) {
      img.src = d.profilePhoto.url;
      img.hidden = false;
      fallback.hidden = true;
      img.onerror = () => {
        img.hidden = true;
        fallback.hidden = false;
      };
    } else {
      img.hidden = true;
      fallback.hidden = false;
    }

    // 3. Pizarra de investigación y recaudación
    renderBoard();
    renderFundraising();

    // 4. Testigos
    renderWitnesses();

    // 5. Módulo 1 resumen
    renderAccessSummary();

    // 6. Módulo 2 Misiones
    renderMissions();

    // 7. Módulo 3 Recompensas
    renderRewards();

    // 8. Módulo 4 Archivo Confidencial
    renderArchive();

    // 9. Cierre oficial
    renderClosing();
  }

  // -------------------------------------------------------------------------
  // PIZARRA DE INVESTIGACIÓN + HILOS SVG + RECAUDACIÓN FICTICIA
  // -------------------------------------------------------------------------
  function renderBoard() {
    const grid = document.getElementById('board-grid');
    const items = state.dossier.boardItems || [];

    grid.innerHTML = items
      .map(
        (item) => `
        <article class="evidence-card" data-ev-id="${escapeHtml(item.id)}" style="transform: rotate(${Number(item.rotation || 0)}deg)">
          <span class="pushpin" aria-hidden="true"></span>
          <span class="evidence-tape tape-left" aria-hidden="true"></span>
          <span class="evidence-tape tape-right" aria-hidden="true"></span>
          <div class="evidence-thumb">
            <img src="${escapeHtml(item.imageUrl)}" alt="${escapeHtml(item.title)}" />
          </div>
          <div class="evidence-ref">
            <span>${escapeHtml(item.refCode || 'EVIDENCIA')}</span>
            <span>?</span>
          </div>
          <h3 class="evidence-title">${escapeHtml(item.title)}</h3>
          <p class="evidence-caption">${escapeHtml(item.caption)}</p>
          ${item.annotation ? `<div class="evidence-note">${escapeHtml(item.annotation)}</div>` : ''}
        </article>
      `
      )
      .join('');

    grid.querySelectorAll('img').forEach((imgEl) => {
      imgEl.addEventListener('load', () => drawBoardConnections());
    });
    requestAnimationFrame(drawBoardConnections);
  }

  function drawBoardConnections() {
    const canvas = document.getElementById('corkboard-canvas');
    const svg = document.getElementById('board-connections-svg');
    if (!canvas || !svg || !state.dossier) return;

    const canvasRect = canvas.getBoundingClientRect();
    if (canvasRect.width === 0) return;

    svg.setAttribute('viewBox', `0 0 ${canvasRect.width} ${canvasRect.height}`);
    const items = state.dossier.boardItems || [];
    const lines = [];

    // Definición de punta de flecha roja policial
    lines.push(
      '<defs><marker id="red-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#b82525" /></marker></defs>'
    );

    for (const item of items) {
      const fromEl = canvas.querySelector(`[data-ev-id="${CSS.escape(item.id)}"]`);
      if (!fromEl || !Array.isArray(item.connectedTo)) continue;
      const r1 = fromEl.getBoundingClientRect();
      const x1 = r1.left - canvasRect.left + r1.width / 2;
      const y1 = r1.top - canvasRect.top + 10;

      for (const targetId of item.connectedTo) {
        const toEl = canvas.querySelector(`[data-ev-id="${CSS.escape(targetId)}"]`);
        if (!toEl) continue;
        const r2 = toEl.getBoundingClientRect();
        const x2 = r2.left - canvasRect.left + r2.width / 2;
        const y2 = r2.top - canvasRect.top + 10;
        const cx = (x1 + x2) / 2;
        const cy = (y1 + y2) / 2 + 22;

        lines.push(
          `<path d="M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke="#b82525" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#red-arrow)" opacity="0.88" />`
        );
      }
    }

    svg.innerHTML = lines.join('');
  }

  function renderFundraising() {
    if (!state.dossier) return;
    const goal = Math.max(1, Number(state.dossier.config.fundraisingGoal || 500));
    const current = Math.max(0, Number(state.displayFundraising || 0));
    const pct = Math.min(100, Math.round((current / goal) * 100));

    document.getElementById('fundraising-current').textContent = `${current} €`;
    document.getElementById('fundraising-goal').textContent = `${goal} €`;
    document.getElementById('fundraising-fill').style.width = `${pct}%`;
  }

  function startAmbientDonations() {
    stopAmbientDonations();
    const scheduleNext = () => {
      const delay = 4000 + Math.floor(Math.random() * 2000); // 4-6 segundos
      state.ambientTimerId = setTimeout(() => {
        if (!state.authenticated || !state.dossier) return;
        const goal = Number(state.dossier.config.fundraisingGoal || 500);
        if (state.displayFundraising < goal) {
          const pick = AMBIENT_DONATIONS[Math.floor(Math.random() * AMBIENT_DONATIONS.length)];
          state.displayFundraising = Math.min(goal, state.displayFundraising + pick.amount);
          saveDisplayFundraising(state.dossier.config.fundraisingCurrent, state.displayFundraising);
          renderFundraising();
          showToast(pick.text, 'donation');
        }
        scheduleNext();
      }, delay);
    };
    scheduleNext();
  }

  function stopAmbientDonations() {
    if (state.ambientTimerId) {
      clearTimeout(state.ambientTimerId);
      state.ambientTimerId = null;
    }
  }

  function setupDonationModal() {
    const btnDonate = document.getElementById('btn-donate');
    const modal = document.getElementById('donate-modal');
    const btnClose = document.getElementById('btn-close-modal');

    btnDonate.addEventListener('click', async () => {
      modal.hidden = false;
      try {
        const res = await apiJson('/api/donate', { method: 'POST', body: '{}' });
        state.dossier.config.fundraisingCurrent = res.fundraisingCurrent;
        state.displayFundraising = Math.max(
          state.displayFundraising + 5,
          Number(res.fundraisingCurrent || 0)
        );
        saveDisplayFundraising(res.fundraisingCurrent, state.displayFundraising);
        renderFundraising();
      } catch {
        state.displayFundraising += 5;
        saveDisplayFundraising(state.dossier?.config?.fundraisingCurrent || 0, state.displayFundraising);
        renderFundraising();
      }
    });

    btnClose.addEventListener('click', () => {
      modal.hidden = true;
    });

    modal.addEventListener('click', (e) => {
      if (e.target === modal) modal.hidden = true;
    });
  }

  // -------------------------------------------------------------------------
  // TESTIGOS
  // -------------------------------------------------------------------------
  function renderWitnesses() {
    const list = document.getElementById('witnesses-list');
    const witnesses = state.dossier.witnesses || [];
    if (witnesses.length === 0) {
      list.innerHTML = '<p>No hay declaraciones registradas en este momento.</p>';
      return;
    }
    list.innerHTML = witnesses
      .map(
        (w) => `
        <article class="witness-card">
          <div class="witness-avatar">
            <img src="/assets/anonimo.svg" alt="Testigo anónimo" />
          </div>
          <div>
            <div class="witness-meta">
              <span>${escapeHtml(w.statementNumber)} // ${escapeHtml(w.dateLabel)}</span>
              <span class="witness-age">Edad: ${Number(w.age)} años</span>
            </div>
            <p class="witness-text">«${escapeHtml(w.statement)}»</p>
          </div>
        </article>
      `
      )
      .join('');
  }

  // -------------------------------------------------------------------------
  // MÓDULO 1: RESUMEN DE ACCESO
  // -------------------------------------------------------------------------
  function renderAccessSummary() {
    const box = document.getElementById('clearance-summary');
    const d = state.dossier;
    box.innerHTML = `
      <p><strong>Nivel de autorización:</strong> ${state.role === 'admin' ? 'ADMINISTRADOR (COMITÉ)' : 'DESTINATARIO AUTORIZADO'}</p>
      <p><strong>Estado general:</strong> <span class="status-pill ${statusClassName(d.progress.overallStatus)}">${escapeHtml(d.progress.overallStatus)}</span></p>
      <p><strong>Fases completadas:</strong> ${d.progress.solvedCount} de ${d.progress.totalMissions} (${d.progress.percentage}%)</p>
    `;
  }

  // -------------------------------------------------------------------------
  // MÓDULO 2: MISIONES
  // -------------------------------------------------------------------------
  const MISSION_TYPE_LABELS = {
    investigacion: 'Investigación',
    foto: 'Identificación fotográfica',
    acertijo: 'Acertijo',
    memoria: 'Prueba de memoria',
    escrita: 'Respuesta escrita',
    reto: 'Reto de solución'
  };

  function renderMissions() {
    const list = document.getElementById('missions-list');
    const stamp = document.getElementById('missions-module-stamp');
    const missions = state.dossier.missions || [];

    stamp.textContent = state.dossier.progress.allCompleted ? 'RESUELTO' : 'EN INVESTIGACIÓN';

    if (missions.length === 0) {
      list.innerHTML = '<p>No hay misiones configuradas aún.</p>';
      return;
    }

    list.innerHTML = missions
      .map((m) => {
        if (!m.unlocked) {
          return `
            <article class="mission-card is-locked">
              <div class="mission-head">
                <span class="mission-type-tag">FASE ${String(m.order).padStart(2, '0')}</span>
                <span class="status-pill status-pendiente">PENDIENTE</span>
              </div>
              <h3 class="mission-title">🔒 ACCESO RESTRINGIDO</h3>
              <p>Resuelve la fase anterior para desbloquear esta prueba del expediente.</p>
            </article>
          `;
        }

        return `
          <article class="mission-card ${m.solved ? 'is-solved' : ''}" data-mission-card="${escapeHtml(m.id)}">
            <div class="mission-head">
              <span class="mission-type-tag">${escapeHtml(MISSION_TYPE_LABELS[m.type] || m.type)}</span>
              <span class="status-pill ${statusClassName(m.status)}">${escapeHtml(m.status)}</span>
            </div>
            <h3 class="mission-title">${escapeHtml(m.title)}</h3>
            <p>${escapeHtml(m.prompt)}</p>
            ${m.imageUrl ? `<img class="mission-image" src="${escapeHtml(m.imageUrl)}" alt="Imagen de prueba" />` : ''}
            ${m.hint ? `<div class="mission-hint"><strong>Pista adicional:</strong> ${escapeHtml(m.hint)}</div>` : ''}
            ${
              m.solved
                ? '<div class="mission-feedback ok">✓ PRUEBA SUPERADA Y ARCHIVADA COMO RESUELTA.</div>'
                : `
                <form class="mission-form" data-mission-id="${escapeHtml(m.id)}">
                  <input
                    type="text"
                    class="typewriter-input mission-answer-input"
                    placeholder="Escribe tu respuesta o solución aquí..."
                    required
                  />
                  <button type="submit" class="btn-dossier btn-military">ENVIAR RESPUESTA</button>
                  <div class="mission-feedback" hidden></div>
                </form>
              `
            }
          </article>
        `;
      })
      .join('');

    list.querySelectorAll('.mission-form').forEach((form) => {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const missionId = form.dataset.missionId;
        const input = form.querySelector('.mission-answer-input');
        const feedback = form.querySelector('.mission-feedback');
        const submitBtn = form.querySelector('button[type="submit"]');
        const card = form.closest('.mission-card');
        if (submitBtn) submitBtn.disabled = true;

        try {
          const res = await apiJson('/api/missions/submit', {
            method: 'POST',
            body: JSON.stringify({ missionId, answer: input.value })
          });

          if (!res.correct) {
            feedback.textContent = res.message;
            feedback.className = 'mission-feedback err';
            feedback.hidden = false;
            card.classList.remove('shake-anim');
            void card.offsetWidth;
            card.classList.add('shake-anim');
            return;
          }

          showToast(res.message, 'unlock');
          if (Array.isArray(res.notifications)) {
            res.notifications.forEach((n, idx) => {
              setTimeout(() => showToast(n, 'unlock'), (idx + 1) * 650);
            });
          }
          state.dossier = res.dossier;
          renderAll();
          if (state.role === 'admin') refreshAdminData();
        } catch (err) {
          feedback.textContent = err.message;
          feedback.className = 'mission-feedback err';
          feedback.hidden = false;
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  // MÓDULO 3: RECOMPENSAS
  // -------------------------------------------------------------------------
  function renderRewards() {
    const container = document.getElementById('rewards-container');
    const stamp = document.getElementById('rewards-module-stamp');
    const mod = state.dossier.modules.rewards;
    const finalReward = state.dossier.finalReward;

    if (!mod.unlocked) {
      stamp.textContent = 'ACCESO RESTRINGIDO';
      stamp.className = 'stamp stamp-red';
      const reqText =
        mod.unlockMode === 'all'
          ? 'Resuelve <strong>todos los acertijos y pruebas</strong> del Módulo de Misiones para revelar la imagen desbloqueada, la pista de recogida y los vales regalo.'
          : `Este módulo se desbloquea tras resolver al menos <strong>${mod.requiredSolved}</strong> fase(s) en el Módulo de Misiones.`;
      container.innerHTML = `
        <div class="locked-module-box">
          <div class="locked-padlock">🔒</div>
          <h3 class="locked-title">ACCESO RESTRINGIDO</h3>
          <p>${reqText}</p>
        </div>
      `;
      return;
    }

    stamp.textContent = 'DESBLOQUEADO';
    stamp.className = 'stamp stamp-military';
    const rewards = state.dossier.rewards || [];

    let finalHtml = '';
    if (finalReward) {
      if (finalReward.unlocked) {
        finalHtml = `
          <article class="reward-spotlight">
            <div class="mission-head">
              <span class="mission-type-tag">RECOMPENSA PRINCIPAL // IMAGEN DESBLOQUEADA</span>
              <span class="status-pill status-desbloqueado">DESBLOQUEADO</span>
            </div>
            <h3 class="voucher-title">${escapeHtml(finalReward.title)}</h3>
            ${
              finalReward.imageUrl
                ? `
              <div class="reward-spotlight-img-wrap">
                <span class="evidence-tape tape-left" aria-hidden="true"></span>
                <span class="evidence-tape tape-right" aria-hidden="true"></span>
                <img class="reward-spotlight-img" src="${escapeHtml(finalReward.imageUrl)}" alt="${escapeHtml(finalReward.title)}" />
              </div>
            `
                : ''
            }
            <p>${escapeHtml(finalReward.description)}</p>
            ${
              finalReward.clue
                ? `<div class="reward-clue-note">${escapeHtml(finalReward.clue)}</div>`
                : ''
            }
            <div class="voucher-conditions"><strong>Condiciones de uso:</strong> ${escapeHtml(finalReward.conditions || 'Sin restricciones adicionales.')}</div>
          </article>
        `;
      } else {
        finalHtml = `
          <article class="voucher-card is-locked" style="margin-bottom:16px;">
            <div class="mission-head">
              <span class="mission-type-tag">RECOMPENSA PRINCIPAL</span>
              <span class="status-pill status-pendiente">PENDIENTE</span>
            </div>
            <h3 class="voucher-title">🔒 IMAGEN Y PISTA FINAL // PENDIENTE</h3>
            <p>Se desbloqueará en cuanto completes todas las misiones del expediente.</p>
          </article>
        `;
      }
    }

    container.innerHTML = `
      <p class="section-intro">Recompensa revelada y vales oficiales del expediente. Cada elemento muestra su estado actual.</p>
      ${finalHtml}
      ${
        rewards.length === 0
          ? '<p>No hay vales adicionales registrados.</p>'
          : `
      <div class="rewards-list">
        ${rewards
          .map((r) => {
            if (!r.unlocked) {
              return `
                <article class="voucher-card is-locked">
                  <div class="mission-head">
                    <span class="mission-type-tag">VALE #${r.index}</span>
                    <span class="status-pill status-pendiente">PENDIENTE</span>
                  </div>
                  <h3 class="voucher-title">🔒 VALE CLASIFICADO // ACCESO RESTRINGIDO</h3>
                  <p>Se desbloquea al completar <strong>${r.unlockAfterMissions}</strong> fase(s) de la investigación.</p>
                </article>
              `;
            }
            return `
              <article class="voucher-card">
                <div class="mission-head">
                  <span class="mission-type-tag">VALE OFICIAL #${r.index}</span>
                  <span class="status-pill status-desbloqueado">DESBLOQUEADO</span>
                </div>
                ${r.imageUrl ? `<img class="voucher-img" src="${escapeHtml(r.imageUrl)}" alt="${escapeHtml(r.title)}" />` : ''}
                <h3 class="voucher-title">${escapeHtml(r.title)}</h3>
                <p>${escapeHtml(r.description)}</p>
                <div class="voucher-conditions"><strong>Condiciones de uso:</strong> ${escapeHtml(r.conditions || 'Sin restricciones adicionales.')}</div>
              </article>
            `;
          })
          .join('')}
      </div>
      `
      }
    `;
  }

  // -------------------------------------------------------------------------
  // MÓDULO 4: ARCHIVO CONFIDENCIAL
  // -------------------------------------------------------------------------
  function renderArchive() {
    const container = document.getElementById('archive-container');
    const stamp = document.getElementById('archive-module-stamp');
    const mod = state.dossier.modules.archive;

    if (!mod.unlocked) {
      stamp.textContent = 'ACCESO RESTRINGIDO';
      stamp.className = 'stamp stamp-red';
      container.innerHTML = `
        <div class="locked-module-box">
          <div class="locked-padlock">🔒</div>
          <h3 class="locked-title">ACCESO RESTRINGIDO</h3>
          <p>Este archivo confidencial requiere haber resuelto al menos <strong>${mod.requiredSolved}</strong> fase(s) de la investigación.</p>
        </div>
      `;
      return;
    }

    stamp.textContent = 'DESBLOQUEADO';
    stamp.className = 'stamp stamp-military';
    const items = state.dossier.archiveItems || [];

    if (items.length === 0) {
      container.innerHTML = '<p>El archivo confidencial aún no contiene documentos.</p>';
      return;
    }

    container.innerHTML = `
      <p class="section-intro">Contenido sorpresa, mensajes personales, documentos y pistas adicionales reveladas progresivamente.</p>
      <div class="archive-list">
        ${items
          .map((item) => {
            if (!item.unlocked) {
              return `
                <article class="archive-item is-locked">
                  <div class="mission-head">
                    <span class="mission-type-tag">${escapeHtml(item.type.toUpperCase())}</span>
                    <span class="status-pill status-pendiente">PENDIENTE</span>
                  </div>
                  <h3>🔒 DOCUMENTO CLASIFICADO // ACCESO RESTRINGIDO</h3>
                  <p>Disponible al completar <strong>${item.unlockAfterMissions}</strong> fase(s).</p>
                </article>
              `;
            }

            let mediaHtml = '';
            if (item.mediaUrl) {
              const lower = item.mediaUrl.toLowerCase();
              if (item.mediaKind === 'video' || lower.includes('.mp4') || lower.includes('.webm')) {
                mediaHtml = `<video class="archive-media-video" controls src="${escapeHtml(item.mediaUrl)}"></video>`;
              } else if (item.mediaKind === 'pdf' || lower.includes('.pdf')) {
                mediaHtml = `<p><a class="btn-dossier" href="${escapeHtml(item.mediaUrl)}" target="_blank" rel="noopener">ABRIR DOCUMENTO ADJUNTO (PDF)</a></p>`;
              } else {
                mediaHtml = `<img class="archive-media-img" src="${escapeHtml(item.mediaUrl)}" alt="${escapeHtml(item.title)}" />`;
              }
            }

            return `
              <article class="archive-item">
                <div class="mission-head">
                  <span class="mission-type-tag">${escapeHtml(item.type.toUpperCase())}</span>
                  <span class="status-pill status-desbloqueado">DESBLOQUEADO</span>
                </div>
                <h3>${escapeHtml(item.title)}</h3>
                <p>${escapeHtml(item.content)}</p>
                ${mediaHtml}
              </article>
            `;
          })
          .join('')}
      </div>
    `;
  }

  // -------------------------------------------------------------------------
  // CIERRE OFICIAL Y DEDICATORIA FINAL
  // -------------------------------------------------------------------------
  function renderClosing() {
    const container = document.getElementById('closing-content');
    const closing = state.dossier.closing;

    if (!closing || !closing.unlocked) {
      container.innerHTML = `
        <div class="section-banner">
          <h2 class="section-title">CIERRE DEL EXPEDIENTE Y DEDICATORIA</h2>
          <span class="stamp stamp-red">ACCESO RESTRINGIDO</span>
        </div>
        <p>🔒 Completa todas las fases de la investigación para sellar oficialmente el expediente y desbloquear la dedicatoria final.</p>
      `;
      return;
    }

    container.innerHTML = `
      <div class="section-banner">
        <h2 class="section-title">ACTA DE CIERRE OFICIAL</h2>
        <span class="stamp stamp-military">EXPEDIENTE CERRADO</span>
      </div>
      <p><strong>${escapeHtml(closing.closingMessage)}</strong></p>
      <div class="classified-notice">
        <strong>DEDICATORIA FINAL:</strong><br />
        ${escapeHtml(closing.finalDedication)}
      </div>
    `;
  }

  // -------------------------------------------------------------------------
  // MÓDULO 5: PANEL DE ADMINISTRACIÓN (EXCLUSIVO ADMIN)
  // -------------------------------------------------------------------------
  function setupAdminListeners() {
    document.querySelector('.admin-subtabs').addEventListener('click', (e) => {
      const btn = e.target.closest('.admin-subtab');
      if (!btn) return;
      state.adminPane = btn.dataset.adminPane;
      document.querySelectorAll('.admin-subtab').forEach((b) => {
        b.classList.toggle('active', b.dataset.adminPane === state.adminPane);
      });
      renderAdminPane();
    });
  }

  function renderAdminPane() {
    if (state.role !== 'admin' || !state.adminData) return;
    const container = document.getElementById('admin-pane-content');
    const db = state.adminData.db;

    if (state.adminPane === 'progreso') {
      renderAdminProgressPane(container, db);
    } else if (state.adminPane === 'misiones') {
      renderAdminMissionsPane(container, db);
    } else if (state.adminPane === 'pizarra') {
      renderAdminBoardPane(container, db);
    } else if (state.adminPane === 'testigos') {
      renderAdminWitnessesPane(container, db);
    } else if (state.adminPane === 'recompensas') {
      renderAdminRewardsPane(container, db);
    } else if (state.adminPane === 'archivo') {
      renderAdminArchivePane(container, db);
    }
  }

  function renderAdminProgressPane(container, db) {
    const solved = (db.progress.solvedMissionIds || []).length;
    const total = (db.missions || []).length;
    container.innerHTML = `
      <div class="admin-box">
        <h3>Estado del Investigador</h3>
        <p><strong>Fases resueltas:</strong> ${solved} de ${total}</p>
        <p><strong>Intentos registrados:</strong> ${Number(db.progress.attempts || 0)}</p>
        <p><strong>Donaciones manuales (+5 €):</strong> ${Number(db.progress.donationsCount || 0)}</p>
        <button type="button" id="adm-reset-progress" class="btn-dossier btn-danger">
          REINICIAR EXPEDIENTE (PROGRESO A CERO)
        </button>
      </div>

      <div class="admin-box">
        <h3>Registro de Actividad</h3>
        <div class="history-log">
          ${(db.progress.history || [])
            .map((h) => `<div><strong>${escapeHtml(new Date(h.timestamp).toLocaleString('es-ES'))}</strong> — ${escapeHtml(h.detail)}</div>`)
            .join('')}
        </div>
      </div>

      <div class="admin-box">
        <h3>Configuración de Seguridad (Contraseñas)</h3>
        <form id="adm-passwords-form" class="inline-form">
          <label class="field-label">Nueva contraseña para el destinatario (dejar vacía para mantener):</label>
          <input type="text" id="adm-new-agent-pass" class="typewriter-input" placeholder="Mínimo 4 caracteres..." />
          <label class="field-label">Nueva contraseña de administrador (dejar vacía para mantener):</label>
          <input type="text" id="adm-new-admin-pass" class="typewriter-input" placeholder="Mínimo 6 caracteres..." />
          <button type="submit" class="btn-dossier btn-military">ACTUALIZAR CONTRASEÑAS</button>
        </form>
      </div>

      <div class="admin-box">
        <h3>Copia de Seguridad (Exportar / Restaurar JSON)</h3>
        <div class="inline-form">
          <button type="button" id="adm-export-backup" class="btn-dossier">DESCARGAR COPIA COMPLETA (db.json)</button>
          <label class="field-label">Restaurar desde archivo JSON:</label>
          <input type="file" id="adm-import-backup" accept="application/json" />
        </div>
      </div>
    `;

    document.getElementById('adm-reset-progress').addEventListener('click', () =>
      runAdminAction(async () => {
        if (!confirm('¿Seguro que quieres reiniciar todo el progreso del investigador a cero?')) return;
        await apiJson('/api/admin/progress/reset', { method: 'POST', body: '{}' });
        try {
          localStorage.removeItem(FUNDRAISING_STORAGE_KEY);
        } catch {
          // Ignorar
        }
        showToast('Progreso del expediente reiniciado.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      })
    );

    document.getElementById('adm-passwords-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        const agentPassword = document.getElementById('adm-new-agent-pass').value;
        const adminPassword = document.getElementById('adm-new-admin-pass').value;
        await apiJson('/api/admin/passwords', {
          method: 'PUT',
          body: JSON.stringify({ agentPassword, adminPassword })
        });
        showToast('Contraseñas actualizadas de forma segura.', 'unlock');
        e.target.reset();
      });
    });

    document.getElementById('adm-export-backup').addEventListener('click', () =>
      runAdminAction(async () => {
        const data = await apiJson('/api/admin/backup');
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `expediente-backup-${new Date().toISOString().slice(0, 10)}.json`;
        a.click();
        URL.revokeObjectURL(url);
      })
    );

    document.getElementById('adm-import-backup').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const parsed = JSON.parse(await file.text());
        await apiJson('/api/admin/backup', { method: 'POST', body: JSON.stringify(parsed) });
        showToast('Copia de seguridad restaurada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      } catch (err) {
        alert('Archivo inválido: ' + err.message);
      }
    });
  }

  function renderAdminMissionsPane(container, db) {
    const editing = db.missions.find((m) => m.id === state.editingIds.mission) || null;
    container.innerHTML = `
      <div class="admin-box">
        <h3>Orden y Reglas de Desbloqueo</h3>
        <form id="adm-unlock-form" class="inline-form">
          <label class="field-label">Modo de avance en Misiones:</label>
          <select id="adm-unlock-mode" class="typewriter-select">
            <option value="sequential" ${db.config.unlockMode === 'sequential' ? 'selected' : ''}>Secuencial (una tras otra por orden)</option>
            <option value="open" ${db.config.unlockMode === 'open' ? 'selected' : ''}>Todas abiertas simultáneamente</option>
          </select>
          <label class="field-label">Regla de apertura del Módulo 3 (Recompensas):</label>
          <select id="adm-rewards-mode" class="typewriter-select">
            <option value="all" ${(db.config.rewardsUnlockMode || 'all') === 'all' ? 'selected' : ''}>Al resolver TODAS las misiones y acertijos</option>
            <option value="min" ${db.config.rewardsUnlockMode === 'min' ? 'selected' : ''}>Tras un número mínimo de fases resueltas</option>
          </select>
          <label class="field-label">Fases mínimas para Módulo 3 (si eliges mínimo):</label>
          <input type="number" min="0" id="adm-min-rewards" class="typewriter-input" value="${Number(db.config.rewardsModuleMinSolved || 0)}" />
          <label class="field-label">Fases resueltas para abrir Módulo 4 (Archivo Confidencial):</label>
          <input type="number" min="0" id="adm-min-archive" class="typewriter-input" value="${Number(db.config.archiveModuleMinSolved || 0)}" />
          <button type="submit" class="btn-dossier btn-military">GUARDAR REGLAS DE DESBLOQUEO</button>
        </form>
      </div>

      <div class="admin-box">
        <h3>${editing ? 'Editar Misión' : 'Añadir Nueva Misión'}</h3>
        <form id="adm-mission-form" class="inline-form">
          <label class="field-label">Orden numérico:</label>
          <input type="number" min="1" id="mis-order" class="typewriter-input" value="${editing ? editing.order : db.missions.length + 1}" required />
          <label class="field-label">Tipo de prueba:</label>
          <select id="mis-type" class="typewriter-select">
            ${Object.entries(MISSION_TYPE_LABELS)
              .map(([k, v]) => `<option value="${k}" ${editing && editing.type === k ? 'selected' : ''}>${v}</option>`)
              .join('')}
          </select>
          <label class="field-label">Título de la misión:</label>
          <input type="text" id="mis-title" class="typewriter-input" value="${escapeHtml(editing ? editing.title : '')}" required />
          <label class="field-label">Enunciado / Pregunta / Acertijo:</label>
          <textarea id="mis-prompt" rows="3" class="typewriter-textarea" required>${escapeHtml(editing ? editing.prompt : '')}</textarea>
          <label class="field-label">Pista opcional:</label>
          <input type="text" id="mis-hint" class="typewriter-input" value="${escapeHtml(editing ? editing.hint : '')}" />
          <label class="field-label">Imagen opcional (subir archivo o ruta):</label>
          <input type="file" id="mis-img-file" accept="image/*" />
          <input type="text" id="mis-img-url" class="typewriter-input" placeholder="/api/media/..." value="${escapeHtml(editing ? editing.imageUrl : '')}" />
          <label class="field-label">Respuesta(s) correcta(s) (separa variantes válidas con |):</label>
          <input type="text" id="mis-answer" class="typewriter-input" placeholder="ejemplo|respuesta alternativa" value="${escapeHtml(editing ? editing.correctAnswer : '')}" required />
          <button type="submit" class="btn-dossier btn-military">${editing ? 'GUARDAR CAMBIOS' : 'CREAR MISIÓN'}</button>
          ${editing ? '<button type="button" id="mis-cancel" class="btn-dossier">CANCELAR EDICIÓN</button>' : ''}
        </form>
      </div>

      <div class="admin-box">
        <h3>Misiones Existentes (${db.missions.length})</h3>
        ${db.missions
          .sort((a, b) => Number(a.order) - Number(b.order))
          .map(
            (m) => `
          <div class="admin-list-row">
            <div>
              <strong>#${m.order} — ${escapeHtml(m.title)}</strong><br />
              <small>Respuesta: ${escapeHtml(m.correctAnswer)}</small>
            </div>
            <div class="admin-row-actions">
              <button type="button" class="btn-small" data-edit-mis="${escapeHtml(m.id)}">Editar</button>
              <button type="button" class="btn-small danger" data-del-mis="${escapeHtml(m.id)}">Eliminar</button>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `;

    document.getElementById('adm-unlock-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        await apiJson('/api/admin/config', {
          method: 'PUT',
          body: JSON.stringify({
            unlockMode: document.getElementById('adm-unlock-mode').value,
            rewardsUnlockMode: document.getElementById('adm-rewards-mode').value,
            rewardsModuleMinSolved: Number(document.getElementById('adm-min-rewards').value),
            archiveModuleMinSolved: Number(document.getElementById('adm-min-archive').value)
          })
        });
        showToast('Orden de desbloqueo guardado.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    document.getElementById('mis-img-file').addEventListener('change', (e) => {
      const f = e.target.files[0];
      if (!f) return;
      runAdminAction(async () => {
        const uploaded = await uploadFile(f);
        document.getElementById('mis-img-url').value = uploaded.url;
        showToast('Imagen subida para la misión.', 'unlock');
      });
    });

    document.getElementById('adm-mission-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        await apiJson('/api/admin/missions', {
          method: 'POST',
          body: JSON.stringify({
            id: state.editingIds.mission,
            order: Number(document.getElementById('mis-order').value),
            type: document.getElementById('mis-type').value,
            title: document.getElementById('mis-title').value,
            prompt: document.getElementById('mis-prompt').value,
            hint: document.getElementById('mis-hint').value,
            imageUrl: document.getElementById('mis-img-url').value,
            correctAnswer: document.getElementById('mis-answer').value
          })
        });
        state.editingIds.mission = null;
        showToast('Misión guardada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    const cancelBtn = document.getElementById('mis-cancel');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', () => {
        state.editingIds.mission = null;
        renderAdminPane();
      });
    }

    container.querySelectorAll('[data-edit-mis]').forEach((b) => {
      b.addEventListener('click', () => {
        state.editingIds.mission = b.dataset.editMis;
        renderAdminPane();
      });
    });
    container.querySelectorAll('[data-del-mis]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          if (!confirm('¿Eliminar esta misión?')) return;
          await apiJson(`/api/admin/missions/${b.dataset.delMis}`, { method: 'DELETE' });
          showToast('Misión eliminada.', 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });
  }

  function renderAdminBoardPane(container, db) {
    const editing = db.boardItems.find((b) => b.id === state.editingIds.board) || null;
    container.innerHTML = `
      <div class="admin-box">
        <h3>Fotografía Principal (foto_perfil.jpg)</h3>
        <p>Sube o sustituye la fotografía Polaroid de la portada del expediente:</p>
        <input type="file" id="adm-profile-file" accept="image/*" />
        <button type="button" id="adm-profile-del" class="btn-small danger" style="margin-top:8px;">Quitar fotografía subida</button>
      </div>

      <div class="admin-box">
        <h3>Objetivo de Recaudación Ficticia</h3>
        <form id="adm-goal-form" class="inline-form">
          <label class="field-label">Objetivo total (€):</label>
          <input type="number" min="10" id="adm-goal-val" class="typewriter-input" value="${Number(db.config.fundraisingGoal || 500)}" />
          <label class="field-label">Cantidad actual guardada (€):</label>
          <input type="number" min="0" id="adm-curr-val" class="typewriter-input" value="${Number(db.config.fundraisingCurrent || 0)}" />
          <button type="submit" class="btn-dossier btn-military">GUARDAR RECAUDACIÓN</button>
        </form>
      </div>

      <div class="admin-box">
        <h3>${editing ? 'Editar Evidencia de la Pizarra' : 'Añadir Fotografía / Pista a la Pizarra'}</h3>
        <form id="adm-board-form" class="inline-form">
          <label class="field-label">Código de referencia (ej: IMG-07G):</label>
          <input type="text" id="brd-ref" class="typewriter-input" value="${escapeHtml(editing ? editing.refCode : `IMG-0${db.boardItems.length + 1}`)}" required />
          <label class="field-label">Título breve:</label>
          <input type="text" id="brd-title" class="typewriter-input" value="${escapeHtml(editing ? editing.title : '')}" required />
          <label class="field-label">Descripción / Ubicación parcial:</label>
          <input type="text" id="brd-caption" class="typewriter-input" value="${escapeHtml(editing ? editing.caption : '')}" />
          <label class="field-label">Anotación manuscrita (en nota roja):</label>
          <input type="text" id="brd-note" class="typewriter-input" value="${escapeHtml(editing ? editing.annotation : '')}" />
          <label class="field-label">Subir nueva fotografía (JPG/PNG/WEBP):</label>
          <input type="file" id="brd-file" accept="image/*" />
          <input type="text" id="brd-url" class="typewriter-input" value="${escapeHtml(editing ? editing.imageUrl : '/assets/evidencia-01.jpg')}" required />
          <label class="field-label">Conectar hilo rojo hacia:</label>
          <div>
            ${db.boardItems
              .filter((other) => !editing || other.id !== editing.id)
              .map(
                (other) => `
              <label style="display:inline-block;margin-right:10px;font-size:12px;">
                <input type="checkbox" class="brd-conn" value="${escapeHtml(other.id)}" ${editing && (editing.connectedTo || []).includes(other.id) ? 'checked' : ''} />
                ${escapeHtml(other.refCode)} (${escapeHtml(other.title)})
              </label>
            `
              )
              .join('')}
          </div>
          <button type="submit" class="btn-dossier btn-military">${editing ? 'ACTUALIZAR EVIDENCIA' : 'AÑADIR A LA PIZARRA'}</button>
          ${editing ? '<button type="button" id="brd-cancel" class="btn-dossier">CANCELAR</button>' : ''}
        </form>
      </div>

      <div class="admin-box">
        <h3>Elementos en la Pizarra (${db.boardItems.length})</h3>
        ${db.boardItems
          .map(
            (b) => `
          <div class="admin-list-row">
            <div><strong>${escapeHtml(b.refCode)}</strong> — ${escapeHtml(b.title)}</div>
            <div class="admin-row-actions">
              <button type="button" class="btn-small" data-edit-brd="${escapeHtml(b.id)}">Editar</button>
              <button type="button" class="btn-small danger" data-del-brd="${escapeHtml(b.id)}">Eliminar</button>
            </div>
          </div>
        `
          )
          .join('')}
      </div>

      <div class="admin-box">
        <h3>Archivos Subidos en Servidor (${(state.adminData.uploadedFiles || []).length})</h3>
        ${
          (state.adminData.uploadedFiles || []).length === 0
            ? '<p><small>No hay archivos personalizados subidos todavía en <code>uploads/</code>.</small></p>'
            : (state.adminData.uploadedFiles || [])
                .map(
                  (fname) => `
          <div class="admin-list-row">
            <div><code>/api/media/${escapeHtml(fname)}</code></div>
            <div class="admin-row-actions">
              <button type="button" class="btn-small danger" data-del-media="${escapeHtml(fname)}">Eliminar archivo</button>
            </div>
          </div>
        `
                )
                .join('')
        }
      </div>
    `;

    document.getElementById('adm-profile-file').addEventListener('change', (e) => {
      const f = e.target.files[0];
      if (!f) return;
      runAdminAction(async () => {
        await uploadFile(f, 'profile');
        showToast('Fotografía del sujeto actualizada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    document.getElementById('adm-profile-del').addEventListener('click', () =>
      runAdminAction(async () => {
        await apiJson('/api/admin/profile-photo', { method: 'DELETE' });
        showToast('Fotografía restaurada a estado pendiente.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      })
    );

    document.getElementById('adm-goal-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        const fundraisingGoal = Number(document.getElementById('adm-goal-val').value);
        const fundraisingCurrent = Number(document.getElementById('adm-curr-val').value);
        await apiJson('/api/admin/config', {
          method: 'PUT',
          body: JSON.stringify({ fundraisingGoal, fundraisingCurrent })
        });
        saveDisplayFundraising(fundraisingCurrent, fundraisingCurrent);
        state.displayFundraising = fundraisingCurrent;
        showToast('Objetivo de recaudación actualizado.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    document.getElementById('brd-file').addEventListener('change', (e) => {
      const f = e.target.files[0];
      if (!f) return;
      runAdminAction(async () => {
        const uploaded = await uploadFile(f);
        document.getElementById('brd-url').value = uploaded.url;
        showToast('Fotografía de pista subida.', 'unlock');
        await refreshAdminData();
      });
    });

    document.getElementById('adm-board-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        const connectedTo = Array.from(container.querySelectorAll('.brd-conn:checked')).map((c) => c.value);
        await apiJson('/api/admin/board', {
          method: 'POST',
          body: JSON.stringify({
            id: state.editingIds.board,
            refCode: document.getElementById('brd-ref').value,
            title: document.getElementById('brd-title').value,
            caption: document.getElementById('brd-caption').value,
            annotation: document.getElementById('brd-note').value,
            imageUrl: document.getElementById('brd-url').value,
            rotation: editing ? editing.rotation : (Math.random() * 4 - 2).toFixed(1),
            connectedTo
          })
        });
        state.editingIds.board = null;
        showToast('Pizarra actualizada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    const cancelBrd = document.getElementById('brd-cancel');
    if (cancelBrd) {
      cancelBrd.addEventListener('click', () => {
        state.editingIds.board = null;
        renderAdminPane();
      });
    }

    container.querySelectorAll('[data-edit-brd]').forEach((b) => {
      b.addEventListener('click', () => {
        state.editingIds.board = b.dataset.editBrd;
        renderAdminPane();
      });
    });
    container.querySelectorAll('[data-del-brd]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          if (!confirm('¿Eliminar esta evidencia de la pizarra?')) return;
          await apiJson(`/api/admin/board/${b.dataset.delBrd}`, { method: 'DELETE' });
          showToast('Evidencia eliminada de la pizarra.', 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });
    container.querySelectorAll('[data-del-media]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          const fname = b.dataset.delMedia;
          if (!confirm(`¿Eliminar permanentemente el archivo "${fname}" del servidor?`)) return;
          await apiJson(`/api/admin/media/${encodeURIComponent(fname)}`, { method: 'DELETE' });
          showToast('Archivo eliminado del servidor.', 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });
  }

  function renderAdminWitnessesPane(container, db) {
    const editing = db.witnesses.find((w) => w.id === state.editingIds.witness) || null;
    container.innerHTML = `
      <div class="admin-box">
        <h3>${editing ? 'Editar Declaración de Testigo' : 'Añadir Nuevo Testigo'}</h3>
        <form id="adm-witness-form" class="inline-form">
          <label class="field-label">Número de declaración:</label>
          <input type="text" id="wit-num" class="typewriter-input" value="${escapeHtml(editing ? editing.statementNumber : `DECL-00${db.witnesses.length + 1}/26`)}" required />
          <label class="field-label">Fecha:</label>
          <input type="text" id="wit-date" class="typewriter-input" value="${escapeHtml(editing ? editing.dateLabel : new Date().toLocaleDateString('es-ES'))}" required />
          <label class="field-label">Edad del testigo:</label>
          <input type="number" min="1" max="110" id="wit-age" class="typewriter-input" value="${editing ? editing.age : 35}" required />
          <label class="field-label">Declaración / Información aportada:</label>
          <textarea id="wit-text" rows="3" class="typewriter-textarea" required>${escapeHtml(editing ? editing.statement : '')}</textarea>
          <button type="submit" class="btn-dossier btn-military">${editing ? 'GUARDAR TESTIGO' : 'AÑADIR TESTIGO'}</button>
          ${editing ? '<button type="button" id="wit-cancel" class="btn-dossier">CANCELAR</button>' : ''}
        </form>
      </div>

      <div class="admin-box">
        <h3>Testigos Registrados (${db.witnesses.length})</h3>
        ${db.witnesses
          .map(
            (w) => `
          <div class="admin-list-row">
            <div><strong>${escapeHtml(w.statementNumber)}</strong> (${Number(w.age)} años) — ${escapeHtml(w.dateLabel)}</div>
            <div class="admin-row-actions">
              <button type="button" class="btn-small" data-edit-wit="${escapeHtml(w.id)}">Editar</button>
              <button type="button" class="btn-small danger" data-del-wit="${escapeHtml(w.id)}">Eliminar</button>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `;

    document.getElementById('adm-witness-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        await apiJson('/api/admin/witnesses', {
          method: 'POST',
          body: JSON.stringify({
            id: state.editingIds.witness,
            statementNumber: document.getElementById('wit-num').value,
            dateLabel: document.getElementById('wit-date').value,
            age: Number(document.getElementById('wit-age').value),
            statement: document.getElementById('wit-text').value
          })
        });
        state.editingIds.witness = null;
        showToast('Declaración de testigo guardada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    const cancelWit = document.getElementById('wit-cancel');
    if (cancelWit) {
      cancelWit.addEventListener('click', () => {
        state.editingIds.witness = null;
        renderAdminPane();
      });
    }

    container.querySelectorAll('[data-edit-wit]').forEach((b) => {
      b.addEventListener('click', () => {
        state.editingIds.witness = b.dataset.editWit;
        renderAdminPane();
      });
    });
    container.querySelectorAll('[data-del-wit]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          if (!confirm('¿Eliminar esta declaración?')) return;
          await apiJson(`/api/admin/witnesses/${b.dataset.delWit}`, { method: 'DELETE' });
          showToast('Declaración eliminada.', 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });
  }

  function renderAdminRewardsPane(container, db) {
    const editing = db.rewards.find((r) => r.id === state.editingIds.reward) || null;
    const fr = db.config.finalReward || {};
    const editingStatus = editing
      ? editing.manualStatus || (editing.forceUnlocked ? 'unlocked' : 'auto')
      : 'auto';

    container.innerHTML = `
      <div class="admin-box">
        <h3>Recompensa Final (Imagen Desbloqueada y Pista de Recogida)</h3>
        <form id="adm-final-reward-form" class="inline-form">
          <label class="field-label">Título de la recompensa revelada:</label>
          <input type="text" id="fr-title" class="typewriter-input" value="${escapeHtml(fr.title || '')}" required />
          <label class="field-label">Descripción:</label>
          <textarea id="fr-desc" rows="2" class="typewriter-textarea">${escapeHtml(fr.description || '')}</textarea>
          <label class="field-label">Pista para poder recibir la recompensa:</label>
          <textarea id="fr-clue" rows="2" class="typewriter-textarea">${escapeHtml(fr.clue || '')}</textarea>
          <label class="field-label">Condiciones de uso:</label>
          <input type="text" id="fr-cond" class="typewriter-input" value="${escapeHtml(fr.conditions || '')}" />
          <label class="field-label">Imagen desbloqueada (subir foto o ruta):</label>
          <input type="file" id="fr-file" accept="image/*" />
          <input type="text" id="fr-url" class="typewriter-input" value="${escapeHtml(fr.imageUrl || '/assets/recompensa-final.jpg')}" />
          <label class="field-label">Estado de disponibilidad:</label>
          <select id="fr-status" class="typewriter-select">
            <option value="auto" ${(fr.manualStatus || 'auto') === 'auto' ? 'selected' : ''}>Automático (al resolver todas las misiones)</option>
            <option value="unlocked" ${fr.manualStatus === 'unlocked' ? 'selected' : ''}>Marcar como DESBLOQUEADO</option>
            <option value="pending" ${fr.manualStatus === 'pending' ? 'selected' : ''}>Marcar como PENDIENTE</option>
          </select>
          <button type="submit" class="btn-dossier btn-military">GUARDAR RECOMPENSA PRINCIPAL</button>
        </form>
      </div>

      <div class="admin-box">
        <h3>${editing ? 'Editar Vale Regalo' : 'Crear Nuevo Vale Regalo'}</h3>
        <form id="adm-reward-form" class="inline-form">
          <label class="field-label">Título del vale:</label>
          <input type="text" id="rew-title" class="typewriter-input" value="${escapeHtml(editing ? editing.title : '')}" required />
          <label class="field-label">Descripción:</label>
          <textarea id="rew-desc" rows="2" class="typewriter-textarea" required>${escapeHtml(editing ? editing.description : '')}</textarea>
          <label class="field-label">Condiciones de uso:</label>
          <input type="text" id="rew-cond" class="typewriter-input" value="${escapeHtml(editing ? editing.conditions : '')}" />
          <label class="field-label">Imagen / Ilustración del vale:</label>
          <input type="file" id="rew-file" accept="image/*" />
          <input type="text" id="rew-url" class="typewriter-input" value="${escapeHtml(editing ? editing.imageUrl : '/assets/vale-oficial.svg')}" />
          <label class="field-label">Fases resueltas necesarias para desbloquearlo (si es automático):</label>
          <input type="number" min="0" id="rew-req" class="typewriter-input" value="${editing ? editing.unlockAfterMissions : 1}" />
          <label class="field-label">Estado del vale:</label>
          <select id="rew-status" class="typewriter-select">
            <option value="auto" ${editingStatus === 'auto' ? 'selected' : ''}>Automático según misiones resueltas</option>
            <option value="unlocked" ${editingStatus === 'unlocked' ? 'selected' : ''}>Marcar como DESBLOQUEADO</option>
            <option value="pending" ${editingStatus === 'pending' ? 'selected' : ''}>Marcar como PENDIENTE</option>
          </select>
          <button type="submit" class="btn-dossier btn-military">${editing ? 'GUARDAR VALE' : 'CREAR VALE REGALO'}</button>
          ${editing ? '<button type="button" id="rew-cancel" class="btn-dossier">CANCELAR</button>' : ''}
        </form>
      </div>

      <div class="admin-box">
        <h3>Vales Configurados (${db.rewards.length})</h3>
        ${db.rewards
          .map((r) => {
            const st = r.manualStatus || (r.forceUnlocked ? 'unlocked' : 'auto');
            const stLabel =
              st === 'unlocked' ? 'DESBLOQUEADO (Manual)' : st === 'pending' ? 'PENDIENTE (Manual)' : `Automático (${r.unlockAfterMissions} fases)`;
            return `
          <div class="admin-list-row">
            <div><strong>${escapeHtml(r.title)}</strong><br /><small>Estado: ${escapeHtml(stLabel)}</small></div>
            <div class="admin-row-actions">
              <button type="button" class="btn-small" data-rew-status="${escapeHtml(r.id)}:unlocked">Desbloquear</button>
              <button type="button" class="btn-small" data-rew-status="${escapeHtml(r.id)}:pending">Pendiente</button>
              <button type="button" class="btn-small" data-edit-rew="${escapeHtml(r.id)}">Editar</button>
              <button type="button" class="btn-small danger" data-del-rew="${escapeHtml(r.id)}">Eliminar</button>
            </div>
          </div>
        `;
          })
          .join('')}
      </div>
    `;

    document.getElementById('fr-file').addEventListener('change', (e) => {
      const f = e.target.files[0];
      if (!f) return;
      runAdminAction(async () => {
        const uploaded = await uploadFile(f);
        document.getElementById('fr-url').value = uploaded.url;
        showToast('Imagen de recompensa subida.', 'unlock');
      });
    });

    document.getElementById('adm-final-reward-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        await apiJson('/api/admin/final-reward', {
          method: 'PUT',
          body: JSON.stringify({
            title: document.getElementById('fr-title').value,
            description: document.getElementById('fr-desc').value,
            clue: document.getElementById('fr-clue').value,
            conditions: document.getElementById('fr-cond').value,
            imageUrl: document.getElementById('fr-url').value,
            manualStatus: document.getElementById('fr-status').value
          })
        });
        showToast('Recompensa principal guardada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    document.getElementById('rew-file').addEventListener('change', (e) => {
      const f = e.target.files[0];
      if (!f) return;
      runAdminAction(async () => {
        const uploaded = await uploadFile(f);
        document.getElementById('rew-url').value = uploaded.url;
        showToast('Imagen del vale subida.', 'unlock');
      });
    });

    document.getElementById('adm-reward-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        const manualStatus = document.getElementById('rew-status').value;
        await apiJson('/api/admin/rewards', {
          method: 'POST',
          body: JSON.stringify({
            id: state.editingIds.reward,
            title: document.getElementById('rew-title').value,
            description: document.getElementById('rew-desc').value,
            conditions: document.getElementById('rew-cond').value,
            imageUrl: document.getElementById('rew-url').value,
            unlockAfterMissions: Number(document.getElementById('rew-req').value),
            manualStatus,
            forceUnlocked: manualStatus === 'unlocked'
          })
        });
        state.editingIds.reward = null;
        showToast('Recompensa guardada.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    const cancelRew = document.getElementById('rew-cancel');
    if (cancelRew) {
      cancelRew.addEventListener('click', () => {
        state.editingIds.reward = null;
        renderAdminPane();
      });
    }

    container.querySelectorAll('[data-rew-status]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          const [id, manualStatus] = b.dataset.rewStatus.split(':');
          await apiJson(`/api/admin/rewards/${id}/status`, {
            method: 'PATCH',
            body: JSON.stringify({ manualStatus })
          });
          showToast(`Vale marcado como ${manualStatus === 'unlocked' ? 'DESBLOQUEADO' : 'PENDIENTE'}.`, 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });

    container.querySelectorAll('[data-edit-rew]').forEach((b) => {
      b.addEventListener('click', () => {
        state.editingIds.reward = b.dataset.editRew;
        renderAdminPane();
      });
    });
    container.querySelectorAll('[data-del-rew]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          if (!confirm('¿Eliminar este vale regalo?')) return;
          await apiJson(`/api/admin/rewards/${b.dataset.delRew}`, { method: 'DELETE' });
          showToast('Vale eliminado.', 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });
  }

  function renderAdminArchivePane(container, db) {
    const editing = db.archiveItems.find((a) => a.id === state.editingIds.archive) || null;
    container.innerHTML = `
      <div class="admin-box">
        <h3>Dedicatoria Final y Mensaje de Cierre</h3>
        <form id="adm-closing-form" class="inline-form">
          <label class="field-label">Mensaje oficial de felicitación:</label>
          <textarea id="cls-msg" rows="2" class="typewriter-textarea">${escapeHtml(db.config.closingMessage)}</textarea>
          <label class="field-label">Dedicatoria final personal (editable):</label>
          <textarea id="cls-dedication" rows="3" class="typewriter-textarea">${escapeHtml(db.config.finalDedication)}</textarea>
          <button type="submit" class="btn-dossier btn-military">GUARDAR DEDICATORIA Y CIERRE</button>
        </form>
      </div>

      <div class="admin-box">
        <h3>${editing ? 'Editar Elemento del Archivo Confidencial' : 'Añadir al Archivo Confidencial'}</h3>
        <form id="adm-archive-form" class="inline-form">
          <label class="field-label">Tipo de contenido:</label>
          <select id="arc-type" class="typewriter-select">
            <option value="mensaje" ${editing && editing.type === 'mensaje' ? 'selected' : ''}>Mensaje personal</option>
            <option value="foto" ${editing && editing.type === 'foto' ? 'selected' : ''}>Fotografía</option>
            <option value="documento" ${editing && editing.type === 'documento' ? 'selected' : ''}>Documento</option>
            <option value="video" ${editing && editing.type === 'video' ? 'selected' : ''}>Vídeo</option>
            <option value="pista" ${editing && editing.type === 'pista' ? 'selected' : ''}>Pista adicional</option>
            <option value="regalo" ${editing && editing.type === 'regalo' ? 'selected' : ''}>Información del regalo final</option>
          </select>
          <label class="field-label">Título:</label>
          <input type="text" id="arc-title" class="typewriter-input" value="${escapeHtml(editing ? editing.title : '')}" required />
          <label class="field-label">Contenido / Mensaje:</label>
          <textarea id="arc-content" rows="3" class="typewriter-textarea" required>${escapeHtml(editing ? editing.content : '')}</textarea>
          <label class="field-label">Archivo multimedia opcional (foto, vídeo MP4/WebM o PDF):</label>
          <input type="file" id="arc-file" accept="image/*,video/mp4,video/webm,application/pdf" />
          <input type="text" id="arc-url" class="typewriter-input" placeholder="/api/media/..." value="${escapeHtml(editing ? editing.mediaUrl : '')}" />
          <input type="hidden" id="arc-kind" value="${escapeHtml(editing ? editing.mediaKind : '')}" />
          <label class="field-label">Fases resueltas necesarias para mostrarlo:</label>
          <input type="number" min="0" id="arc-req" class="typewriter-input" value="${editing ? editing.unlockAfterMissions : 2}" />
          <label style="font-size:13px;">
            <input type="checkbox" id="arc-force" ${editing && editing.forceUnlocked ? 'checked' : ''} />
            Forzar desbloqueo inmediato
          </label>
          <button type="submit" class="btn-dossier btn-military">${editing ? 'GUARDAR DOCUMENTO' : 'AÑADIR AL ARCHIVO'}</button>
          ${editing ? '<button type="button" id="arc-cancel" class="btn-dossier">CANCELAR</button>' : ''}
        </form>
      </div>

      <div class="admin-box">
        <h3>Elementos en Archivo Confidencial (${db.archiveItems.length})</h3>
        ${db.archiveItems
          .map(
            (a) => `
          <div class="admin-list-row">
            <div><strong>[${escapeHtml(a.type.toUpperCase())}] ${escapeHtml(a.title)}</strong><br /><small>Desbloqueo: ${a.unlockAfterMissions} fase(s)</small></div>
            <div class="admin-row-actions">
              <button type="button" class="btn-small" data-edit-arc="${escapeHtml(a.id)}">Editar</button>
              <button type="button" class="btn-small danger" data-del-arc="${escapeHtml(a.id)}">Eliminar</button>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `;

    document.getElementById('adm-closing-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        await apiJson('/api/admin/config', {
          method: 'PUT',
          body: JSON.stringify({
            closingMessage: document.getElementById('cls-msg').value,
            finalDedication: document.getElementById('cls-dedication').value
          })
        });
        showToast('Dedicatoria y cierre guardados.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    document.getElementById('arc-file').addEventListener('change', (e) => {
      const f = e.target.files[0];
      if (!f) return;
      runAdminAction(async () => {
        const uploaded = await uploadFile(f);
        document.getElementById('arc-url').value = uploaded.url;
        let kind = 'image';
        if (f.type.startsWith('video/')) kind = 'video';
        else if (f.type === 'application/pdf') kind = 'pdf';
        document.getElementById('arc-kind').value = kind;
        showToast('Archivo multimedia subido.', 'unlock');
      });
    });

    document.getElementById('adm-archive-form').addEventListener('submit', (e) => {
      e.preventDefault();
      runAdminAction(async () => {
        const mediaUrl = document.getElementById('arc-url').value;
        const mediaKind = inferMediaKindFromUrl(mediaUrl, document.getElementById('arc-kind').value);
        await apiJson('/api/admin/archive', {
          method: 'POST',
          body: JSON.stringify({
            id: state.editingIds.archive,
            type: document.getElementById('arc-type').value,
            title: document.getElementById('arc-title').value,
            content: document.getElementById('arc-content').value,
            mediaUrl,
            mediaKind,
            unlockAfterMissions: Number(document.getElementById('arc-req').value),
            forceUnlocked: document.getElementById('arc-force').checked
          })
        });
        state.editingIds.archive = null;
        showToast('Elemento guardado en Archivo Confidencial.', 'unlock');
        await Promise.all([refreshDossier(), refreshAdminData()]);
      });
    });

    const cancelArc = document.getElementById('arc-cancel');
    if (cancelArc) {
      cancelArc.addEventListener('click', () => {
        state.editingIds.archive = null;
        renderAdminPane();
      });
    }

    container.querySelectorAll('[data-edit-arc]').forEach((b) => {
      b.addEventListener('click', () => {
        state.editingIds.archive = b.dataset.editArc;
        renderAdminPane();
      });
    });
    container.querySelectorAll('[data-del-arc]').forEach((b) => {
      b.addEventListener('click', () =>
        runAdminAction(async () => {
          if (!confirm('¿Eliminar este documento del archivo?')) return;
          await apiJson(`/api/admin/archive/${b.dataset.delArc}`, { method: 'DELETE' });
          showToast('Documento eliminado del archivo.', 'unlock');
          await Promise.all([refreshDossier(), refreshAdminData()]);
        })
      );
    });
  }

  // -------------------------------------------------------------------------
  // INICIALIZACIÓN
  // -------------------------------------------------------------------------
  document.addEventListener('DOMContentLoaded', () => {
    setupAuthListeners();
    setupNavigation();
    setupDonationModal();
    setupAdminListeners();
    initSession();
  });
})();
