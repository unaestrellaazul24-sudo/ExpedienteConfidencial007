/**
 * EXPEDIENTE CONFIDENCIAL — Servidor Backend Seguro
 * =================================================
 * Servidor HTTP en Node.js puro (sin dependencias externas) encargado de:
 * 1. Autenticación real en servidor con hash scrypt y cookies HttpOnly firmadas (HMAC-SHA256).
 * 2. Separación estricta de roles: 'agent' (destinatario) y 'admin' (administrador).
 * 3. Filtrado de datos clasificados: no envía respuestas correctas ni contenido bloqueado al cliente.
 * 4. Persistencia en disco (data/db.json) mediante escrituras atómicas.
 * 5. Subida segura y entrega protegida de fotografías, vídeos y documentos (uploads/).
 */

'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// 1. CARGA DE VARIABLES DE ENTORNO (.env opcional) Y RUTAS
// ---------------------------------------------------------------------------
const ROOT_DIR = __dirname;
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const UPLOADS_DIR = path.join(ROOT_DIR, 'uploads');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const AUTH_PATH = path.join(DATA_DIR, 'auth.json');

function loadDotEnv() {
  const envFile = path.join(ROOT_DIR, '.env');
  if (!fs.existsSync(envFile)) return;
  const lines = fs.readFileSync(envFile, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex === -1) continue;
    const key = line.slice(0, eqIndex).trim();
    let val = line.slice(eqIndex + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!process.env[key]) {
      process.env[key] = val;
    }
  }
}

loadDotEnv();

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE = 'exp_conf_session';
const SESSION_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 días
const MAX_JSON_BYTES = 2 * 1024 * 1024; // 2 MB para peticiones JSON
const MAX_UPLOAD_BYTES = 18 * 1024 * 1024; // 18 MB para imágenes/vídeos/PDF

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// 2. UTILIDADES DE ARCHIVO Y SEGURIDAD CRIPTOGRÁFICA
// ---------------------------------------------------------------------------
function atomicWriteJson(filePath, data) {
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function getOrCreateAuthConfig() {
  const envAgent = process.env.AGENT_PASSWORD;
  const envAdmin = process.env.ADMIN_PASSWORD;
  const envSecret = process.env.SESSION_SECRET;

  if (!fs.existsSync(AUTH_PATH)) {
    const initial = {
      agentHash: hashPassword(envAgent || 'Expediente2026'),
      adminHash: hashPassword(envAdmin || '07102023'),
      sessionSecret: envSecret || crypto.randomBytes(32).toString('hex'),
      agentOverriddenInPanel: false,
      adminOverriddenInPanel: false
    };
    atomicWriteJson(AUTH_PATH, initial);
    return initial;
  }

  const stored = JSON.parse(fs.readFileSync(AUTH_PATH, 'utf8'));
  let changed = false;

  if (envSecret && stored.sessionSecret !== envSecret) {
    stored.sessionSecret = envSecret;
    changed = true;
  }
  // Si las contraseñas vienen por variables de entorno y no han sido cambiadas desde el panel,
  // actualizamos los hashes si cambian las variables de entorno.
  if (envAgent && !stored.agentOverriddenInPanel && !verifyPassword(envAgent, stored.agentHash)) {
    stored.agentHash = hashPassword(envAgent);
    changed = true;
  }
  if (envAdmin && !stored.adminOverriddenInPanel && !verifyPassword(envAdmin, stored.adminHash)) {
    stored.adminHash = hashPassword(envAdmin);
    changed = true;
  }

  if (changed) atomicWriteJson(AUTH_PATH, stored);
  return stored;
}

let authConfig = getOrCreateAuthConfig();

function signSessionToken(role) {
  const now = Date.now();
  const payload = {
    role,
    iat: now,
    exp: now + SESSION_TTL_MS,
    jti: crypto.randomBytes(8).toString('hex')
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', authConfig.sessionSecret)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', authConfig.sessionSecret)
    .update(encoded)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) return null;
    if (payload.role !== 'agent' && payload.role !== 'admin') return null;
    return payload;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const result = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function getSession(req) {
  const cookies = parseCookies(req);
  return verifySessionToken(cookies[SESSION_COOKIE]);
}

function isHttpsRequest(req) {
  if (req.socket && req.socket.encrypted) return true;
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim() === 'https') return true;
  return process.env.COOKIE_SECURE === 'true';
}

function buildSessionCookieHeader(req, token, maxAgeSec) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${maxAgeSec}`
  ];
  if (maxAgeSec <= 0) {
    parts.push('Expires=Thu, 01 Jan 1970 00:00:00 GMT');
  }
  if (isHttpsRequest(req)) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

// Protección contra fuerza bruta en login
const loginAttempts = new Map();
const RATE_WINDOW_MS = 10 * 60 * 1000;
const RATE_MAX_FAILS = 12;

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry) return { allowed: true };
  if (now - entry.windowStart > RATE_WINDOW_MS) {
    loginAttempts.delete(ip);
    return { allowed: true };
  }
  if (entry.fails >= RATE_MAX_FAILS) {
    const retryMinutes = Math.ceil((RATE_WINDOW_MS - (now - entry.windowStart)) / 60000);
    return { allowed: false, retryMinutes };
  }
  return { allowed: true };
}

function recordLoginFailure(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now - entry.windowStart > RATE_WINDOW_MS) {
    loginAttempts.set(ip, { fails: 1, windowStart: now });
  } else {
    entry.fails += 1;
  }
}

function clearLoginFailures(ip) {
  loginAttempts.delete(ip);
}

// ---------------------------------------------------------------------------
// 3. DATOS INICIALES DEL EXPEDIENTE (SEED) Y ACCESO A BASE DE DATOS
// ---------------------------------------------------------------------------
function createInitialDb() {
  return {
    config: {
      fundraisingGoal: 500,
      fundraisingCurrent: 135,
      unlockMode: 'sequential', // 'sequential' | 'open'
      rewardsUnlockMode: 'all', // 'all' (al resolver todas las misiones) | 'min'
      rewardsModuleMinSolved: 4,
      archiveModuleMinSolved: 2,
      finalReward: {
        title: 'DESTINO REVELADO // OPERACIÓN ENTORNO NATURAL',
        imageUrl: '/assets/recompensa-final.jpg',
        description:
          'Has conectado todos los fragmentos de la pizarra de investigación y superado cada prueba del expediente. El escenario secreto de la operación es el Parque de la Naturaleza de Cabárceno.',
        clue:
          'PISTA PARA RECIBIR LA RECOMPENSA: Presenta este expediente verificado al Comité de Asuntos Internos de la Policia De Mi Casa para recoger el sobre sellado con tu regalo.',
        conditions: 'Válido tras resolver todas las pruebas de investigación. Uso personal.',
        manualStatus: 'auto' // 'auto' | 'unlocked' | 'pending'
      },
      finalDedication:
        'Gracias por seguir cada pista, superar cada prueba y formar parte de esta operación secreta. Lo mejor del expediente empieza fuera de esta pantalla.',
      closingMessage:
        'Enhorabuena, Agente. Has completado todas las fases de la investigación con éxito. El expediente queda oficialmente cerrado.'
    },
    boardItems: [
      {
        id: 'ev-1',
        title: 'Formación rocosa rojiza',
        caption: 'Sector Norte // Terreno kárstico y muro de piedra',
        annotation: 'Terreno antiguo de extracción mineral. ¿Dónde está?',
        imageUrl: '/assets/evidencia-01.jpg',
        refCode: 'IMG-01A',
        rotation: -2.2,
        connectedTo: ['ev-2', 'ev-3']
      },
      {
        id: 'ev-2',
        title: 'Avistamiento junto al agua',
        caption: 'Vaguada rodeada de peñas oscuras',
        annotation: 'Atención a las siluetas junto a la charca.',
        imageUrl: '/assets/evidencia-02.jpg',
        refCode: 'IMG-02B',
        rotation: 1.8,
        connectedTo: ['ev-4']
      },
      {
        id: 'ev-3',
        title: 'Pradera de tierra arcillosa',
        caption: 'Gran extensión abierta con manchas rojizas',
        annotation: 'Manada detectada en el centro del claro.',
        imageUrl: '/assets/evidencia-03.jpg',
        refCode: 'IMG-03C',
        rotation: -1.4,
        connectedTo: ['ev-5']
      },
      {
        id: 'ev-4',
        title: 'Perfil en zona elevada',
        caption: 'Ejemplar de gran altura observado entre copas',
        annotation: 'No es fauna autóctona de la zona...',
        imageUrl: '/assets/evidencia-04.jpg',
        refCode: 'IMG-04D',
        rotation: 2.5,
        connectedTo: ['ev-6']
      },
      {
        id: 'ev-5',
        title: 'Rastro en la hierba alta',
        caption: 'Depredador rayado en patrulla silenciosa',
        annotation: 'Coincide con el recinto oriental.',
        imageUrl: '/assets/evidencia-05.jpg',
        refCode: 'IMG-05E',
        rotation: -1.9,
        connectedTo: ['ev-6']
      },
      {
        id: 'ev-6',
        title: 'Vigilante entre rocas',
        caption: 'Felino de orejas puntiagudas en lo alto del peñasco',
        annotation: 'Identifica esta especie para avanzar.',
        imageUrl: '/assets/evidencia-06.jpg',
        refCode: 'IMG-06F',
        rotation: 1.3,
        connectedTo: []
      }
    ],
    witnesses: [
      {
        id: 'wit-1',
        statementNumber: 'DECL-001/26',
        dateLabel: '14/10/2026',
        age: 64,
        statement:
          'Vi a alguien guardar varias fotografías de rocas rojizas y animales salvajes en un sobre beige. Comentó que todas pertenecían a un mismo recinto enorme en el norte, pero tapó cualquier cartel para no delatarlo.'
      },
      {
        id: 'wit-2',
        statementNumber: 'DECL-002/26',
        dateLabel: '19/10/2026',
        age: 31,
        statement:
          'Puedo confirmar que llevaba una carpeta con el sello rojo de CONFIDENCIAL y mencionó la calle Olmos de Esgueva como punto de entrega en mano antes de desaparecer.'
      },
      {
        id: 'wit-3',
        statementNumber: 'DECL-003/26',
        dateLabel: '24/10/2026',
        age: 47,
        statement:
          'Escuché a dos colaboradores hablar de una antigua mina a cielo abierto en Cantabria transformada en reserva de fauna en semilibertad. Dijeron que la recompensa final esperaba al resolver las cuatro fases.'
      }
    ],
    missions: [
      {
        id: 'mis-1',
        order: 1,
        type: 'investigacion',
        title: 'FASE 01 // EL PUNTO DE ENTREGA',
        prompt:
          'Según los avisos del Comité de Asuntos Internos y las declaraciones de los testigos, ¿en qué calle debe entregarse en mano la aportación para la causa? (Escribe el nombre completo de la calle).',
        hint: 'Revisa el texto parcialmente censurado del botón de donación y la declaración DECL-002/26.',
        imageUrl: '',
        correctAnswer: 'olmos de esgueva|calle olmos de esgueva'
      },
      {
        id: 'mis-2',
        order: 2,
        type: 'foto',
        title: 'FASE 02 // RECONOCIMIENTO FOTOGRÁFICO',
        prompt:
          'Observa la fotografía IMG-06F extraída de la pizarra de investigación. ¿Qué animal aparece vigilando entre las rocas?',
        hint: 'Es un felino de tamaño medio con característicos pinceles negros en las orejas.',
        imageUrl: '/assets/evidencia-06.jpg',
        correctAnswer: 'lince|un lince|lince boreal|lince europeo|lince iberico'
      },
      {
        id: 'mis-3',
        order: 3,
        type: 'memoria',
        title: 'FASE 03 // OBSERVACIÓN DE CAMPO',
        prompt:
          'Vuelve a fijarte en la pradera de tierra arcillosa (evidencia IMG-03C) en la Pizarra de Investigación: ¿qué grandes mamíferos con trompa aparecen en el centro de la pradera?',
        hint: 'Puedes ampliar mentalmente la zona inferior central de la fotografía IMG-03C.',
        imageUrl: '/assets/evidencia-03.jpg',
        correctAnswer: 'elefante|elefantes|unos elefantes|tres elefantes|3 elefantes'
      },
      {
        id: 'mis-4',
        order: 4,
        type: 'acertijo',
        title: 'FASE 04 // IDENTIFICACIÓN DEL ESCENARIO SECRETO',
        prompt:
          'Acertijo final de inteligencia: Uniendo las rocas kársticas rojizas, la antigua explotación minera del norte (testigo DECL-003/26) y la presencia de osos, elefantes, jirafas, tigres y linces en semilibertad... ¿qué conocido parque natural es el escenario secreto de estas fotografías?',
        hint: 'Está situado en Cantabria, muy cerca de Santander.',
        imageUrl: '/assets/evidencia-01.jpg',
        correctAnswer:
          'cabarceno|parque de cabarceno|parque natural de cabarceno|parque de la naturaleza de cabarceno'
      }
    ],
    rewards: [
      {
        id: 'rew-1',
        title: 'VALE #01 // PISTA DE CAMPO PRIORITARIA',
        description:
          'Desbloquea acceso a una consumición o café confidencial cortesía del Comité de Asuntos Internos durante la próxima reunión operativa.',
        conditions: 'Canjeable tras completar la investigación. Presentar captura del expediente.',
        imageUrl: '/assets/vale-oficial.svg',
        unlockAfterMissions: 1,
        manualStatus: 'auto',
        forceUnlocked: false
      },
      {
        id: 'rew-2',
        title: 'VALE #02 // CENA O EXPERIENCIA EN CUBIERTO',
        description:
          'Vale válido para disfrutar de una velada especial elegida por el equipo de operaciones al alcanzar el ecuador de la investigación.',
        conditions: 'Válido sin fecha de caducidad.',
        imageUrl: '/assets/vale-oficial.svg',
        unlockAfterMissions: 2,
        manualStatus: 'auto',
        forceUnlocked: false
      },
      {
        id: 'rew-3',
        title: 'VALE #03 // GRAN RECOMPENSA: EXPEDICIÓN AL PARQUE',
        description:
          'Acceso completo a la sorpresa principal preparada durante meses por el equipo de operaciones. Presenta este vale al cierre del caso.',
        conditions: 'Solo desbloqueable al resolver todas las fases de la operación.',
        imageUrl: '/assets/vale-oficial.svg',
        unlockAfterMissions: 4,
        manualStatus: 'auto',
        forceUnlocked: false
      }
    ],
    archiveItems: [
      {
        id: 'arc-1',
        type: 'pista',
        title: 'NOTA INTERCEPTADA // NIVEL DE AUTORIZACIÓN 2',
        content:
          'Informe parcial del equipo de operaciones: todas las fotografías de la pizarra pertenecen a un mismo enclave kárstico de tierra rojiza y fauna en semilibertad.',
        mediaUrl: '',
        mediaKind: '',
        unlockAfterMissions: 2,
        forceUnlocked: false
      },
      {
        id: 'arc-2',
        type: 'documento',
        title: 'MEMORÁNDUM RESERVADO // PREPARATIVOS',
        content:
          'Documento interno del Comité: «El sujeto seleccionado está demostrando gran capacidad deductiva. Preparar el sobre con los detalles de la visita y el vale final para el cierre de la operación».',
        mediaUrl: '/assets/evidencia-02.jpg',
        mediaKind: 'image',
        unlockAfterMissions: 3,
        forceUnlocked: false
      },
      {
        id: 'arc-3',
        type: 'regalo',
        title: 'DOSSIER FINAL // REVELACIÓN DE LA SORPRESA',
        content:
          '¡Operación completada! Has descifrado todos los niveles de seguridad. Consulta el Módulo 3 (Recompensas) para ver la imagen desbloqueada y la pista para recoger tu regalo.',
        mediaUrl: '',
        mediaKind: '',
        unlockAfterMissions: 4,
        forceUnlocked: false
      }
    ],
    progress: {
      solvedMissionIds: [],
      activeMissionId: 'mis-1',
      attempts: 0,
      donationsCount: 0,
      history: [
        {
          timestamp: new Date().toISOString(),
          action: 'EXPEDIENTE_INICIADO',
          detail: 'Apertura inicial del archivo clasificado.'
        }
      ]
    }
  };
}

function normalizeDbSchema(db) {
  const defaults = createInitialDb();
  const next = db && typeof db === 'object' ? db : defaults;
  next.config = {
    ...defaults.config,
    ...(next.config || {}),
    finalReward: {
      ...defaults.config.finalReward,
      ...((next.config && next.config.finalReward) || {})
    }
  };
  if (!Array.isArray(next.boardItems)) next.boardItems = defaults.boardItems;
  if (!Array.isArray(next.witnesses)) next.witnesses = defaults.witnesses;
  if (!Array.isArray(next.missions)) next.missions = defaults.missions;
  if (!Array.isArray(next.rewards)) next.rewards = defaults.rewards;
  if (!Array.isArray(next.archiveItems)) next.archiveItems = defaults.archiveItems;
  if (!next.progress || typeof next.progress !== 'object') next.progress = defaults.progress;
  if (!Array.isArray(next.progress.solvedMissionIds)) next.progress.solvedMissionIds = [];
  if (!Array.isArray(next.progress.history)) next.progress.history = [];
  return next;
}

function loadDb() {
  if (!fs.existsSync(DB_PATH)) {
    const initial = createInitialDb();
    atomicWriteJson(DB_PATH, initial);
    return initial;
  }
  const parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  return normalizeDbSchema(parsed);
}

function saveDb(db) {
  atomicWriteJson(DB_PATH, db);
}

// ---------------------------------------------------------------------------
// 4. UTILIDADES HTTP Y NORMALIZACIÓN DE RESPUESTAS
// ---------------------------------------------------------------------------
function normalizeAnswer(str) {
  return String(str || '')
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[.,;:¡!¿?"'()]/g, '')
    .replace(/\s+/g, ' ');
}

function isAnswerCorrect(userInput, acceptedSpec) {
  const normUser = normalizeAnswer(userInput);
  if (!normUser) return false;
  const acceptedList = String(acceptedSpec || '')
    .split(/[|;\n]/)
    .map(normalizeAnswer)
    .filter(Boolean);
  return acceptedList.includes(normUser);
}

function getProfilePhotoInfo() {
  const profileNames = [
    'foto_perfil.jpg',
    'foto_perfil.jpeg',
    'foto_perfil.png',
    'foto_perfil.webp',
    'foto_perfil.gif'
  ];
  for (const name of profileNames) {
    const uploadedProfile = path.join(UPLOADS_DIR, name);
    if (fs.existsSync(uploadedProfile)) {
      return { exists: true, url: `/api/media/${name}?v=${fs.statSync(uploadedProfile).mtimeMs}` };
    }
  }
  for (const name of profileNames) {
    const publicProfile = path.join(PUBLIC_DIR, name);
    if (fs.existsSync(publicProfile)) {
      return { exists: true, url: `/${name}?v=${fs.statSync(publicProfile).mtimeMs}` };
    }
  }
  return { exists: false, url: null };
}

function removeUploadedProfilePhotos() {
  for (const file of fs.readdirSync(UPLOADS_DIR)) {
    if (file.startsWith('foto_perfil.')) {
      fs.unlinkSync(path.join(UPLOADS_DIR, file));
    }
  }
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_JSON_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function readBinaryBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_UPLOAD_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function getSafeMediaType(mime) {
  const map = {
    'image/jpeg': '.jpg',
    'image/jpg': '.jpg',
    'image/png': '.png',
    'image/webp': '.webp',
    'image/gif': '.gif',
    'image/svg+xml': '.svg',
    'video/mp4': '.mp4',
    'video/webm': '.webm',
    'application/pdf': '.pdf'
  };
  return map[String(mime || '').toLowerCase().split(';')[0].trim()] || null;
}

const MIME_BY_EXT = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.pdf': 'application/pdf',
  '.ico': 'image/x-icon'
};

function serveFile(req, res, filePath, cacheControl = 'public, max-age=300') {
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Archivo no encontrado');
    return;
  }
  const stat = fs.statSync(filePath);
  const total = stat.size;
  const ext = path.extname(filePath).toLowerCase();
  const mime = MIME_BY_EXT[ext] || 'application/octet-stream';
  const baseHeaders = {
    'Content-Type': mime,
    'Cache-Control': cacheControl,
    'Accept-Ranges': 'bytes',
    'X-Content-Type-Options': 'nosniff'
  };

  const rangeHeader = req.headers.range;
  if (rangeHeader && total > 0) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
    if (!match) {
      res.writeHead(416, { ...baseHeaders, 'Content-Range': `bytes */${total}` });
      res.end();
      return;
    }
    let start = match[1] ? Number(match[1]) : 0;
    let end = match[2] ? Number(match[2]) : total - 1;
    if (!match[1] && match[2]) {
      const suffixLen = Number(match[2]);
      start = Math.max(0, total - suffixLen);
      end = total - 1;
    }
    if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= total) {
      res.writeHead(416, { ...baseHeaders, 'Content-Range': `bytes */${total}` });
      res.end();
      return;
    }
    end = Math.min(end, total - 1);
    res.writeHead(206, {
      ...baseHeaders,
      'Content-Range': `bytes ${start}-${end}/${total}`,
      'Content-Length': end - start + 1
    });
    fs.createReadStream(filePath, { start, end }).pipe(res);
    return;
  }

  res.writeHead(200, {
    ...baseHeaders,
    'Content-Length': total
  });
  fs.createReadStream(filePath).pipe(res);
}

// ---------------------------------------------------------------------------
// 5. CONSTRUCCIÓN SEGURA DE LA VISTA DEL EXPEDIENTE PARA EL CLIENTE
// ---------------------------------------------------------------------------
function getSolvedMissionStats(db) {
  const solvedSet = new Set(db.progress.solvedMissionIds || []);
  const missionsSorted = [...(db.missions || [])].sort((a, b) => Number(a.order) - Number(b.order));
  const solvedCount = missionsSorted.filter((m) => solvedSet.has(m.id)).length;
  const totalMissions = missionsSorted.length;
  const allCompleted = totalMissions > 0 && solvedCount >= totalMissions;
  return { solvedSet, missionsSorted, solvedCount, totalMissions, allCompleted };
}

function isFinalRewardUnlocked(db, stats) {
  const fr = (db.config && db.config.finalReward) || {};
  if (fr.manualStatus === 'pending') return false;
  if (fr.manualStatus === 'unlocked') return true;
  return stats.allCompleted;
}

function isRewardItemUnlocked(reward, stats) {
  if (reward.manualStatus === 'pending') return false;
  if (reward.manualStatus === 'unlocked' || reward.forceUnlocked) return true;
  return stats.solvedCount >= Number(reward.unlockAfterMissions || 0);
}

function canAgentAccessMediaPath(db, mediaPath) {
  const cleanTarget = String(mediaPath || '').split('?')[0];
  if (!cleanTarget) return false;
  if (path.basename(cleanTarget).startsWith('foto_perfil.')) return true;

  const stats = getSolvedMissionStats(db);
  const stripQuery = (u) => String(u || '').split('?')[0];

  // Si está en la pizarra de investigación, es visible tras iniciar sesión
  if (db.boardItems.some((b) => stripQuery(b.imageUrl) === cleanTarget)) {
    return true;
  }

  // Comprobar si pertenece a una misión, recompensa o archivo desbloqueado
  let referencedAnywhere = false;
  let foundFirstUnsolved = false;
  for (const m of stats.missionsSorted) {
    const isSolved = stats.solvedSet.has(m.id);
    let isUnlocked = true;
    if (db.config.unlockMode !== 'open' && !isSolved) {
      if (!foundFirstUnsolved) {
        isUnlocked = true;
        foundFirstUnsolved = true;
      } else {
        isUnlocked = false;
      }
    }
    if (stripQuery(m.imageUrl) === cleanTarget) {
      referencedAnywhere = true;
      if (isUnlocked) return true;
    }
  }

  const fr = db.config.finalReward || {};
  if (stripQuery(fr.imageUrl) === cleanTarget) {
    referencedAnywhere = true;
    if (isFinalRewardUnlocked(db, stats)) return true;
  }

  for (const r of db.rewards) {
    if (stripQuery(r.imageUrl) === cleanTarget) {
      referencedAnywhere = true;
      if (isRewardItemUnlocked(r, stats)) return true;
    }
  }

  for (const item of db.archiveItems) {
    if (stripQuery(item.mediaUrl) === cleanTarget) {
      referencedAnywhere = true;
      const unlocked =
        Boolean(item.forceUnlocked) || stats.solvedCount >= Number(item.unlockAfterMissions || 0);
      if (unlocked) return true;
    }
  }

  // Si es un archivo subido aún no vinculado a ningún elemento bloqueado, permitir
  return !referencedAnywhere;
}

function isRewardsModuleUnlocked(db, stats) {
  if (isFinalRewardUnlocked(db, stats)) return true;
  if ((db.rewards || []).some((r) => r.manualStatus === 'unlocked' || r.forceUnlocked)) return true;
  if (db.config.rewardsUnlockMode === 'min') {
    return stats.solvedCount >= Number(db.config.rewardsModuleMinSolved || 0);
  }
  return stats.allCompleted;
}

function buildClientDossier(db, role) {
  const stats = getSolvedMissionStats(db);
  const { solvedSet, missionsSorted, solvedCount, totalMissions, allCompleted } = stats;

  // Determinar qué misiones están desbloqueadas según modo secuencial o abierto
  let foundFirstUnsolved = false;
  const sanitizedMissions = missionsSorted.map((m) => {
    const isSolved = solvedSet.has(m.id);
    let isUnlocked = true;

    if (db.config.unlockMode !== 'open' && !isSolved) {
      if (!foundFirstUnsolved) {
        isUnlocked = true;
        foundFirstUnsolved = true;
      } else {
        isUnlocked = false;
      }
    }

    let status = 'PENDIENTE';
    if (isSolved) {
      status = 'RESUELTO';
    } else if (isUnlocked) {
      status = db.progress.activeMissionId === m.id ? 'EN INVESTIGACIÓN' : 'DESBLOQUEADO';
    }

    // Seguridad: nunca enviamos correctAnswer al cliente en /api/dossier,
    // y si la misión está bloqueada ocultamos su enunciado e imagen.
    if (!isUnlocked) {
      return {
        id: m.id,
        order: m.order,
        type: m.type,
        title: `FASE ${String(m.order).padStart(2, '0')} // ACCESO RESTRINGIDO`,
        status,
        unlocked: false,
        solved: false
      };
    }

    return {
      id: m.id,
      order: m.order,
      type: m.type,
      title: m.title,
      prompt: m.prompt,
      hint: m.hint || '',
      imageUrl: m.imageUrl || '',
      status,
      unlocked: true,
      solved: isSolved
    };
  });

  const rewardsModuleUnlocked = isRewardsModuleUnlocked(db, stats);
  const finalRewardUnlocked = isFinalRewardUnlocked(db, stats);
  const archiveModuleUnlocked = solvedCount >= Number(db.config.archiveModuleMinSolved || 0);
  const fr = db.config.finalReward || {};

  const sanitizedFinalReward = finalRewardUnlocked
    ? {
        unlocked: true,
        status: 'DESBLOQUEADO',
        title: fr.title || 'RECOMPENSA FINAL DESBLOQUEADA',
        imageUrl: fr.imageUrl || '/assets/recompensa-final.jpg',
        description: fr.description || '',
        clue: fr.clue || '',
        conditions: fr.conditions || ''
      }
    : {
        unlocked: false,
        status: 'PENDIENTE'
      };

  const sanitizedRewards = db.rewards.map((r, index) => {
    const unlocked = isRewardItemUnlocked(r, stats);
    if (!unlocked) {
      return {
        id: r.id,
        index: index + 1,
        unlocked: false,
        unlockAfterMissions: Number(r.unlockAfterMissions || 0),
        status: 'PENDIENTE'
      };
    }
    return {
      id: r.id,
      index: index + 1,
      unlocked: true,
      unlockAfterMissions: Number(r.unlockAfterMissions || 0),
      status: 'DESBLOQUEADO',
      title: r.title,
      description: r.description,
      conditions: r.conditions,
      imageUrl: r.imageUrl || '/assets/vale-oficial.svg'
    };
  });

  const sanitizedArchive = db.archiveItems.map((item, index) => {
    const unlocked = Boolean(item.forceUnlocked) || solvedCount >= Number(item.unlockAfterMissions || 0);
    if (!unlocked) {
      return {
        id: item.id,
        index: index + 1,
        type: item.type,
        unlocked: false,
        unlockAfterMissions: Number(item.unlockAfterMissions || 0),
        status: 'PENDIENTE'
      };
    }
    return {
      id: item.id,
      index: index + 1,
      type: item.type,
      unlocked: true,
      unlockAfterMissions: Number(item.unlockAfterMissions || 0),
      status: 'DESBLOQUEADO',
      title: item.title,
      content: item.content,
      mediaUrl: item.mediaUrl || '',
      mediaKind: item.mediaKind || ''
    };
  });

  let overallStatus = 'PENDIENTE';
  if (allCompleted) {
    overallStatus = 'RESUELTO';
  } else if (solvedCount > 0 || db.progress.attempts > 0) {
    overallStatus = 'EN INVESTIGACIÓN';
  } else {
    overallStatus = 'DESBLOQUEADO';
  }

  return {
    role,
    profilePhoto: getProfilePhotoInfo(),
    config: {
      fundraisingGoal: Number(db.config.fundraisingGoal || 500),
      fundraisingCurrent: Number(db.config.fundraisingCurrent || 0),
      unlockMode: db.config.unlockMode || 'sequential',
      rewardsUnlockMode: db.config.rewardsUnlockMode || 'all',
      rewardsModuleMinSolved: Number(db.config.rewardsModuleMinSolved || 0),
      archiveModuleMinSolved: Number(db.config.archiveModuleMinSolved || 0)
    },
    progress: {
      solvedCount,
      totalMissions,
      percentage: totalMissions > 0 ? Math.round((solvedCount / totalMissions) * 100) : 0,
      overallStatus,
      allCompleted,
      donationsCount: Number(db.progress.donationsCount || 0)
    },
    modules: {
      access: { unlocked: true, status: 'DESBLOQUEADO' },
      missions: {
        unlocked: true,
        status: allCompleted ? 'RESUELTO' : solvedCount > 0 ? 'EN INVESTIGACIÓN' : 'DESBLOQUEADO'
      },
      rewards: {
        unlocked: rewardsModuleUnlocked,
        status: rewardsModuleUnlocked ? 'DESBLOQUEADO' : 'PENDIENTE',
        unlockMode: db.config.rewardsUnlockMode || 'all',
        requiredSolved:
          (db.config.rewardsUnlockMode || 'all') === 'all'
            ? totalMissions
            : Number(db.config.rewardsModuleMinSolved || 0)
      },
      archive: {
        unlocked: archiveModuleUnlocked,
        status: archiveModuleUnlocked ? 'DESBLOQUEADO' : 'PENDIENTE',
        requiredSolved: Number(db.config.archiveModuleMinSolved || 0)
      },
      admin: {
        unlocked: role === 'admin',
        status: role === 'admin' ? 'DESBLOQUEADO' : 'PENDIENTE'
      }
    },
    boardItems: db.boardItems,
    witnesses: db.witnesses,
    missions: sanitizedMissions,
    finalReward: sanitizedFinalReward,
    rewards: sanitizedRewards,
    archiveItems: sanitizedArchive,
    closing: allCompleted
      ? {
          unlocked: true,
          closingMessage: db.config.closingMessage,
          finalDedication: db.config.finalDedication
        }
      : {
          unlocked: false
        }
  };
}

// ---------------------------------------------------------------------------
// 6. ENRUTADOR PRINCIPAL DEL SERVIDOR HTTP
// ---------------------------------------------------------------------------
async function handleRequest(req, res) {
  let parsedUrl;
  let pathname;
  try {
    parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    pathname = decodeURIComponent(parsedUrl.pathname);
  } catch {
    return sendJson(res, 400, { error: 'URL inválida.' });
  }
  const method = req.method.toUpperCase();

  // ---- AUTH ENDPOINTS (PÚBLICOS) ----
  if (pathname === '/api/auth/status' && method === 'GET') {
    const session = getSession(req);
    return sendJson(res, 200, {
      authenticated: Boolean(session),
      role: session ? session.role : null
    });
  }

  if (pathname === '/api/auth/login' && method === 'POST') {
    const ip = getClientIp(req);
    const rate = checkRateLimit(ip);
    if (!rate.allowed) {
      return sendJson(res, 429, {
        error: `Demasiados intentos fallidos. Espera ${rate.retryMinutes} minuto(s) antes de reintentar.`
      });
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Solicitud inválida.' });
    }

    const requestedRole = body.role === 'admin' ? 'admin' : 'agent';
    const password = String(body.password || '');

    const valid =
      requestedRole === 'admin'
        ? verifyPassword(password, authConfig.adminHash)
        : verifyPassword(password, authConfig.agentHash);

    if (!valid) {
      recordLoginFailure(ip);
      return sendJson(res, 401, {
        error:
          requestedRole === 'admin'
            ? 'Clave de administración incorrecta. Acceso denegado por el Comité.'
            : 'Contraseña secreta incorrecta. Verifica el código del expediente e inténtalo de nuevo.'
      });
    }

    clearLoginFailures(ip);
    const token = signSessionToken(requestedRole);
    return sendJson(
      res,
      200,
      { authenticated: true, role: requestedRole },
      { 'Set-Cookie': buildSessionCookieHeader(req, token, Math.floor(SESSION_TTL_MS / 1000)) }
    );
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    return sendJson(
      res,
      200,
      { authenticated: false, role: null },
      { 'Set-Cookie': buildSessionCookieHeader(req, '', 0) }
    );
  }

  // ---- MEDIA PRIVADA PROTEGIDA POR SESIÓN ----
  if (pathname.startsWith('/api/media/') && method === 'GET') {
    const session = getSession(req);
    if (!session) {
      return sendJson(res, 401, { error: 'Acceso restringido. Inicia sesión para ver este archivo.' });
    }
    const safeName = path.basename(pathname.replace('/api/media/', ''));
    const fullPath = path.join(UPLOADS_DIR, safeName);
    if (!fullPath.startsWith(UPLOADS_DIR + path.sep)) {
      return sendJson(res, 403, { error: 'Ruta no permitida.' });
    }
    if (session.role !== 'admin') {
      const db = loadDb();
      if (!canAgentAccessMediaPath(db, `/api/media/${safeName}`)) {
        return sendJson(res, 403, { error: 'Recurso clasificado aún bloqueado.' });
      }
    }
    return serveFile(req, res, fullPath, 'private, no-store');
  }

  // ---- ENDPOINTS DE INVESTIGACIÓN (REQUIEREN SESIÓN AGENT O ADMIN) ----
  if (pathname === '/api/dossier' && method === 'GET') {
    const session = getSession(req);
    if (!session) {
      return sendJson(res, 401, { error: 'ACCESO RESTRINGIDO. Autenticación requerida.' });
    }
    const db = loadDb();
    return sendJson(res, 200, buildClientDossier(db, session.role));
  }

  if (pathname === '/api/missions/submit' && method === 'POST') {
    const session = getSession(req);
    if (!session) {
      return sendJson(res, 401, { error: 'ACCESO RESTRINGIDO. Sesión no válida.' });
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Datos inválidos.' });
    }

    const db = loadDb();
    const mission = db.missions.find((m) => m.id === body.missionId);
    if (!mission) {
      return sendJson(res, 404, { error: 'Misión no encontrada en el expediente.' });
    }

    // Verificar que la misión esté realmente desbloqueada
    const sorted = [...db.missions].sort((a, b) => Number(a.order) - Number(b.order));
    const solvedSet = new Set(db.progress.solvedMissionIds || []);
    if (db.config.unlockMode !== 'open' && !solvedSet.has(mission.id)) {
      const firstUnsolved = sorted.find((m) => !solvedSet.has(m.id));
      if (firstUnsolved && firstUnsolved.id !== mission.id) {
        return sendJson(res, 403, { error: 'Esta fase aún tiene ACCESO RESTRINGIDO.' });
      }
    }

    db.progress.attempts = Number(db.progress.attempts || 0) + 1;
    db.progress.activeMissionId = mission.id;

    if (solvedSet.has(mission.id)) {
      saveDb(db);
      return sendJson(res, 200, {
        correct: true,
        alreadySolved: true,
        message: 'Esta fase ya figuraba como RESUELTA en el expediente.',
        dossier: buildClientDossier(db, session.role)
      });
    }

    const correct = isAnswerCorrect(body.answer, mission.correctAnswer);
    if (!correct) {
      db.progress.history.unshift({
        timestamp: new Date().toISOString(),
        action: 'INTENTO_FALLIDO',
        detail: `Intento fallido en "${mission.title}".`
      });
      db.progress.history = db.progress.history.slice(0, 60);
      saveDb(db);
      return sendJson(res, 200, {
        correct: false,
        message: 'Respuesta incorrecta. Revisa la pizarra de investigación y vuelve a intentarlo.',
        dossier: buildClientDossier(db, session.role)
      });
    }

    // Respuesta correcta -> actualizar progreso y desbloquear siguiente fase
    const prevStats = getSolvedMissionStats(db);
    const prevRewardsUnlocked = isRewardsModuleUnlocked(db, prevStats);
    const prevArchiveUnlocked = prevStats.solvedCount >= Number(db.config.archiveModuleMinSolved || 0);

    db.progress.solvedMissionIds.push(mission.id);
    const nextUnsolved = sorted.find((m) => !db.progress.solvedMissionIds.includes(m.id));
    db.progress.activeMissionId = nextUnsolved ? nextUnsolved.id : null;

    db.progress.history.unshift({
      timestamp: new Date().toISOString(),
      action: 'FASE_RESUELTA',
      detail: `Misión completada: "${mission.title}".`
    });
    db.progress.history = db.progress.history.slice(0, 60);
    saveDb(db);

    const nextStats = getSolvedMissionStats(db);
    const notifications = [];
    if (!prevRewardsUnlocked && isRewardsModuleUnlocked(db, nextStats)) {
      notifications.push('¡MÓDULO 3 (RECOMPENSAS) DESBLOQUEADO! Nueva imagen y pista disponibles.');
    }
    if (!prevArchiveUnlocked && nextStats.solvedCount >= Number(db.config.archiveModuleMinSolved || 0)) {
      notifications.push('¡Nuevo módulo desbloqueado: MÓDULO 4 (ARCHIVO CONFIDENCIAL)!');
    }
    if (nextUnsolved) {
      notifications.push(`Nueva fase disponible: ${nextUnsolved.title}.`);
    } else {
      notifications.push('¡Has completado todas las fases! Expediente cerrado y dedicatoria desbloqueada.');
    }

    return sendJson(res, 200, {
      correct: true,
      message: '¡RESPUESTA VERIFICADA! Fase marcada como RESUELTA.',
      notifications,
      dossier: buildClientDossier(db, session.role)
    });
  }

  if (pathname === '/api/donate' && method === 'POST') {
    const session = getSession(req);
    if (!session) {
      return sendJson(res, 401, { error: 'ACCESO RESTRINGIDO.' });
    }
    const db = loadDb();
    db.config.fundraisingCurrent = Number(db.config.fundraisingCurrent || 0) + 5;
    db.progress.donationsCount = Number(db.progress.donationsCount || 0) + 1;
    db.progress.history.unshift({
      timestamp: new Date().toISOString(),
      action: 'APORTACION_SIMBOLICA',
      detail: 'Donación simbólica de +5 € registrada en la pizarra.'
    });
    db.progress.history = db.progress.history.slice(0, 60);
    saveDb(db);
    return sendJson(res, 200, {
      fundraisingCurrent: db.config.fundraisingCurrent,
      fundraisingGoal: db.config.fundraisingGoal
    });
  }

  // ---- ENDPOINTS EXCLUSIVOS DE ADMINISTRACIÓN (REQUIEREN ROLE === 'admin') ----
  if (pathname.startsWith('/api/admin/')) {
    const session = getSession(req);
    if (!session) {
      return sendJson(res, 401, { error: 'Autenticación requerida.' });
    }
    if (session.role !== 'admin') {
      return sendJson(res, 403, {
        error: 'ACCESO DENEGADO: Se requieren credenciales del Comité de Asuntos Internos (Admin).'
      });
    }

    // Obtener estado completo sin censura (incluye respuestas correctas e historial)
    if (pathname === '/api/admin/state' && method === 'GET') {
      const db = loadDb();
      return sendJson(res, 200, {
        db,
        profilePhoto: getProfilePhotoInfo(),
        uploadedFiles: fs.readdirSync(UPLOADS_DIR).filter((f) => !f.startsWith('.'))
      });
    }

    // Subir archivo (foto de pista, perfil, vale o archivo confidencial)
    if (pathname === '/api/admin/upload' && method === 'POST') {
      const ext = getSafeMediaType(req.headers['content-type']);
      if (!ext) {
        return sendJson(res, 400, {
          error: 'Formato no permitido. Usa JPG, PNG, WEBP, GIF, SVG, MP4, WEBM o PDF.'
        });
      }
      let buffer;
      try {
        buffer = await readBinaryBody(req);
      } catch (err) {
        if (err.message === 'PAYLOAD_TOO_LARGE') {
          return sendJson(res, 413, { error: 'El archivo supera el límite de 18 MB.' });
        }
        return sendJson(res, 400, { error: 'Error al leer el archivo.' });
      }
      if (!buffer || buffer.length === 0) {
        return sendJson(res, 400, { error: 'Archivo vacío.' });
      }

      const target = parsedUrl.searchParams.get('target');
      let filename;
      if (target === 'profile') {
        if (!['.jpg', '.png', '.webp', '.gif'].includes(ext)) {
          return sendJson(res, 400, {
            error: 'La fotografía del sujeto debe ser JPG, PNG, WEBP o GIF.'
          });
        }
        removeUploadedProfilePhotos();
        filename = `foto_perfil${ext}`;
      } else {
        filename = `evidencia-${Date.now()}-${crypto.randomBytes(4).toString('hex')}${ext}`;
      }

      fs.writeFileSync(path.join(UPLOADS_DIR, filename), buffer);
      return sendJson(res, 200, {
        url: `/api/media/${filename}?v=${Date.now()}`,
        filename
      });
    }

    if (pathname === '/api/admin/profile-photo' && method === 'DELETE') {
      removeUploadedProfilePhotos();
      return sendJson(res, 200, { ok: true, profilePhoto: getProfilePhotoInfo() });
    }

    if (pathname.startsWith('/api/admin/media/') && method === 'DELETE') {
      const safeName = path.basename(pathname.replace('/api/admin/media/', ''));
      const fullPath = path.join(UPLOADS_DIR, safeName);
      if (!safeName || !fullPath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(fullPath)) {
        return sendJson(res, 404, { error: 'Archivo no encontrado.' });
      }
      fs.unlinkSync(fullPath);
      return sendJson(res, 200, { ok: true, deleted: safeName });
    }

    // Guardar configuración general y orden de desbloqueo
    if (pathname === '/api/admin/config' && method === 'PUT') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      if (body.fundraisingGoal !== undefined) {
        db.config.fundraisingGoal = Math.max(10, Number(body.fundraisingGoal) || 500);
      }
      if (body.fundraisingCurrent !== undefined) {
        db.config.fundraisingCurrent = Math.max(0, Number(body.fundraisingCurrent) || 0);
      }
      if (body.unlockMode === 'sequential' || body.unlockMode === 'open') {
        db.config.unlockMode = body.unlockMode;
      }
      if (body.rewardsUnlockMode === 'all' || body.rewardsUnlockMode === 'min') {
        db.config.rewardsUnlockMode = body.rewardsUnlockMode;
      }
      if (body.rewardsModuleMinSolved !== undefined) {
        db.config.rewardsModuleMinSolved = Math.max(0, Number(body.rewardsModuleMinSolved) || 0);
      }
      if (body.archiveModuleMinSolved !== undefined) {
        db.config.archiveModuleMinSolved = Math.max(0, Number(body.archiveModuleMinSolved) || 0);
      }
      if (typeof body.finalDedication === 'string') {
        db.config.finalDedication = body.finalDedication;
      }
      if (typeof body.closingMessage === 'string') {
        db.config.closingMessage = body.closingMessage;
      }
      saveDb(db);
      return sendJson(res, 200, { ok: true, config: db.config });
    }

    // Cambiar contraseñas desde el panel de administración
    if (pathname === '/api/admin/passwords' && method === 'PUT') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const nextAgent = typeof body.agentPassword === 'string' ? body.agentPassword.trim() : '';
      const nextAdmin = typeof body.adminPassword === 'string' ? body.adminPassword.trim() : '';

      if (nextAgent && nextAgent.length < 4) {
        return sendJson(res, 400, { error: 'La contraseña del agente debe tener al menos 4 caracteres.' });
      }
      if (nextAdmin && nextAdmin.length < 6) {
        return sendJson(res, 400, { error: 'La contraseña de administrador debe tener al menos 6 caracteres.' });
      }
      if (nextAgent) {
        authConfig.agentHash = hashPassword(nextAgent);
        authConfig.agentOverriddenInPanel = true;
      }
      if (nextAdmin) {
        authConfig.adminHash = hashPassword(nextAdmin);
        authConfig.adminOverriddenInPanel = true;
      }
      atomicWriteJson(AUTH_PATH, authConfig);
      return sendJson(res, 200, { ok: true });
    }

    // CRUD Misiones
    if (pathname === '/api/admin/missions' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      const id = body.id || `mis-${crypto.randomBytes(4).toString('hex')}`;
      const mission = {
        id,
        order: Number(body.order) || db.missions.length + 1,
        type: body.type || 'investigacion',
        title: String(body.title || 'NUEVA FASE').trim(),
        prompt: String(body.prompt || '').trim(),
        hint: String(body.hint || '').trim(),
        imageUrl: String(body.imageUrl || '').trim(),
        correctAnswer: String(body.correctAnswer || '').trim()
      };
      const idx = db.missions.findIndex((m) => m.id === id);
      if (idx >= 0) db.missions[idx] = mission;
      else db.missions.push(mission);
      db.missions.sort((a, b) => Number(a.order) - Number(b.order));
      const solvedSet = new Set(db.progress.solvedMissionIds || []);
      const firstUnsolved = db.missions.find((m) => !solvedSet.has(m.id));
      if (!db.progress.activeMissionId || solvedSet.has(db.progress.activeMissionId)) {
        db.progress.activeMissionId = firstUnsolved ? firstUnsolved.id : null;
      }
      saveDb(db);
      return sendJson(res, 200, { ok: true, mission });
    }

    if (pathname.startsWith('/api/admin/missions/') && method === 'DELETE') {
      const id = pathname.replace('/api/admin/missions/', '');
      const db = loadDb();
      db.missions = db.missions.filter((m) => m.id !== id);
      db.progress.solvedMissionIds = db.progress.solvedMissionIds.filter((mid) => mid !== id);
      if (db.progress.activeMissionId === id) {
        const sorted = [...db.missions].sort((a, b) => Number(a.order) - Number(b.order));
        const next = sorted.find((m) => !db.progress.solvedMissionIds.includes(m.id));
        db.progress.activeMissionId = next ? next.id : null;
      }
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }

    // CRUD Testigos
    if (pathname === '/api/admin/witnesses' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      const id = body.id || `wit-${crypto.randomBytes(4).toString('hex')}`;
      const witness = {
        id,
        statementNumber: String(body.statementNumber || `DECL-00${db.witnesses.length + 1}/26`).trim(),
        dateLabel: String(body.dateLabel || new Date().toLocaleDateString('es-ES')).trim(),
        age: Math.max(1, Number(body.age) || 30),
        statement: String(body.statement || '').trim()
      };
      const idx = db.witnesses.findIndex((w) => w.id === id);
      if (idx >= 0) db.witnesses[idx] = witness;
      else db.witnesses.push(witness);
      saveDb(db);
      return sendJson(res, 200, { ok: true, witness });
    }

    if (pathname.startsWith('/api/admin/witnesses/') && method === 'DELETE') {
      const id = pathname.replace('/api/admin/witnesses/', '');
      const db = loadDb();
      db.witnesses = db.witnesses.filter((w) => w.id !== id);
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }

    // CRUD Pizarra de Investigación
    if (pathname === '/api/admin/board' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      const id = body.id || `ev-${crypto.randomBytes(4).toString('hex')}`;
      const item = {
        id,
        title: String(body.title || 'EVIDENCIA').trim(),
        caption: String(body.caption || '').trim(),
        annotation: String(body.annotation || '').trim(),
        imageUrl: String(body.imageUrl || '/assets/evidencia-01.jpg').trim(),
        refCode: String(body.refCode || `IMG-${db.boardItems.length + 1}`).trim(),
        rotation: Number.isFinite(Number(body.rotation)) ? Number(body.rotation) : -1.5,
        connectedTo: Array.isArray(body.connectedTo) ? body.connectedTo : []
      };
      const idx = db.boardItems.findIndex((b) => b.id === id);
      if (idx >= 0) db.boardItems[idx] = item;
      else db.boardItems.push(item);
      saveDb(db);
      return sendJson(res, 200, { ok: true, item });
    }

    if (pathname.startsWith('/api/admin/board/') && method === 'DELETE') {
      const id = pathname.replace('/api/admin/board/', '');
      const db = loadDb();
      db.boardItems = db.boardItems
        .filter((b) => b.id !== id)
        .map((b) => ({
          ...b,
          connectedTo: (b.connectedTo || []).filter((cid) => cid !== id)
        }));
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }

    // Configurar Recompensa Principal (imagen desbloqueada + pista al resolver todas las misiones)
    if (pathname === '/api/admin/final-reward' && method === 'PUT') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      const prev = db.config.finalReward || {};
      const manualStatus = ['auto', 'unlocked', 'pending'].includes(body.manualStatus)
        ? body.manualStatus
        : prev.manualStatus || 'auto';
      db.config.finalReward = {
        title: String(body.title ?? prev.title ?? 'RECOMPENSA FINAL').trim(),
        imageUrl: String(body.imageUrl ?? prev.imageUrl ?? '/assets/recompensa-final.jpg').trim(),
        description: String(body.description ?? prev.description ?? '').trim(),
        clue: String(body.clue ?? prev.clue ?? '').trim(),
        conditions: String(body.conditions ?? prev.conditions ?? '').trim(),
        manualStatus
      };
      saveDb(db);
      return sendJson(res, 200, { ok: true, finalReward: db.config.finalReward });
    }

    // CRUD Recompensas (Vales regalo)
    if (pathname === '/api/admin/rewards' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      const id = body.id || `rew-${crypto.randomBytes(4).toString('hex')}`;
      const manualStatus = ['auto', 'unlocked', 'pending'].includes(body.manualStatus)
        ? body.manualStatus
        : body.forceUnlocked
          ? 'unlocked'
          : 'auto';
      const reward = {
        id,
        title: String(body.title || 'VALE REGALO').trim(),
        description: String(body.description || '').trim(),
        conditions: String(body.conditions || '').trim(),
        imageUrl: String(body.imageUrl || '/assets/vale-oficial.svg').trim(),
        unlockAfterMissions: Math.max(0, Number(body.unlockAfterMissions) || 0),
        manualStatus,
        forceUnlocked: manualStatus === 'unlocked'
      };
      const idx = db.rewards.findIndex((r) => r.id === id);
      if (idx >= 0) db.rewards[idx] = reward;
      else db.rewards.push(reward);
      saveDb(db);
      return sendJson(res, 200, { ok: true, reward });
    }

    if (pathname.startsWith('/api/admin/rewards/') && pathname.endsWith('/status') && method === 'PATCH') {
      const id = pathname.slice('/api/admin/rewards/'.length, -'/status'.length);
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      if (!['auto', 'unlocked', 'pending'].includes(body.manualStatus)) {
        return sendJson(res, 400, { error: 'Estado inválido.' });
      }
      const db = loadDb();
      const reward = db.rewards.find((r) => r.id === id);
      if (!reward) {
        return sendJson(res, 404, { error: 'Recompensa no encontrada.' });
      }
      reward.manualStatus = body.manualStatus;
      reward.forceUnlocked = body.manualStatus === 'unlocked';
      saveDb(db);
      return sendJson(res, 200, { ok: true, reward });
    }

    if (pathname.startsWith('/api/admin/rewards/') && method === 'DELETE') {
      const id = pathname.replace('/api/admin/rewards/', '');
      const db = loadDb();
      db.rewards = db.rewards.filter((r) => r.id !== id);
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }

    // CRUD Archivo Confidencial
    if (pathname === '/api/admin/archive' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      const db = loadDb();
      const id = body.id || `arc-${crypto.randomBytes(4).toString('hex')}`;
      const item = {
        id,
        type: body.type || 'mensaje',
        title: String(body.title || 'DOCUMENTO CONFIDENCIAL').trim(),
        content: String(body.content || '').trim(),
        mediaUrl: String(body.mediaUrl || '').trim(),
        mediaKind: String(body.mediaKind || '').trim(),
        unlockAfterMissions: Math.max(0, Number(body.unlockAfterMissions) || 0),
        forceUnlocked: Boolean(body.forceUnlocked)
      };
      const idx = db.archiveItems.findIndex((a) => a.id === id);
      if (idx >= 0) db.archiveItems[idx] = item;
      else db.archiveItems.push(item);
      saveDb(db);
      return sendJson(res, 200, { ok: true, item });
    }

    if (pathname.startsWith('/api/admin/archive/') && method === 'DELETE') {
      const id = pathname.replace('/api/admin/archive/', '');
      const db = loadDb();
      db.archiveItems = db.archiveItems.filter((a) => a.id !== id);
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }

    // Reiniciar progreso del investigador
    if (pathname === '/api/admin/progress/reset' && method === 'POST') {
      const db = loadDb();
      const sorted = [...db.missions].sort((a, b) => Number(a.order) - Number(b.order));
      db.progress = {
        solvedMissionIds: [],
        activeMissionId: sorted[0] ? sorted[0].id : null,
        attempts: 0,
        donationsCount: 0,
        history: [
          {
            timestamp: new Date().toISOString(),
            action: 'EXPEDIENTE_REINICIADO',
            detail: 'Progreso reiniciado por el Comité de Asuntos Internos.'
          }
        ]
      };
      saveDb(db);
      return sendJson(res, 200, { ok: true, progress: db.progress });
    }

    // Exportar / Importar copia completa de db.json
    if (pathname === '/api/admin/backup' && method === 'GET') {
      const db = loadDb();
      return sendJson(res, 200, db);
    }

    if (pathname === '/api/admin/backup' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'JSON inválido.' });
      }
      if (
        !body ||
        typeof body !== 'object' ||
        !body.config ||
        !Array.isArray(body.missions) ||
        !Array.isArray(body.boardItems) ||
        !Array.isArray(body.witnesses) ||
        !Array.isArray(body.rewards) ||
        !Array.isArray(body.archiveItems) ||
        !body.progress ||
        typeof body.progress !== 'object'
      ) {
        return sendJson(res, 400, { error: 'Copia de seguridad inválida o incompleta.' });
      }
      saveDb(normalizeDbSchema(body));
      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { error: 'Ruta de administración no encontrada.' });
  }

  // ---- ARCHIVOS ESTÁTICOS PÚBLICOS Y RECURSOS PROTEGIDOS ----
  if (method === 'GET') {
    if (pathname === '/' || pathname === '/index.html') {
      return serveFile(req, res, path.join(PUBLIC_DIR, 'index.html'), 'no-cache');
    }
    const cleanRel = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
    const targetFile = path.join(PUBLIC_DIR, cleanRel);
    if (targetFile.startsWith(PUBLIC_DIR + path.sep) && fs.existsSync(targetFile) && fs.statSync(targetFile).isFile()) {
      // Proteger fotografías del expediente y pistas gráficas detrás de sesión real
      const isProtectedAsset =
        pathname.startsWith('/assets/') || path.basename(pathname).startsWith('foto_perfil.');
      if (isProtectedAsset) {
        const session = getSession(req);
        if (!session) {
          return sendJson(res, 401, { error: 'Acceso restringido. Inicia sesión para ver este recurso.' });
        }
        if (session.role !== 'admin') {
          const db = loadDb();
          if (!canAgentAccessMediaPath(db, pathname)) {
            return sendJson(res, 403, { error: 'Recurso clasificado aún bloqueado.' });
          }
        }
        return serveFile(req, res, targetFile, 'private, no-store');
      }
      return serveFile(req, res, targetFile);
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('404 - Recurso no encontrado');
}

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((err) => {
    console.error('[ERROR SERVIDOR]', err);
    if (!res.headersSent) {
      sendJson(res, 500, { error: 'Error interno en el servidor del expediente.' });
    }
  });
});

server.listen(PORT, () => {
  console.log('====================================================');
  console.log(` EXPEDIENTE CONFIDENCIAL activo en puerto ${PORT}`);
  console.log(` URL local: http://localhost:${PORT}`);
  console.log('====================================================');
});
