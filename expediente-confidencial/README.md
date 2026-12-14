# EXPEDIENTE CONFIDENCIAL

Plataforma web interactiva, privada y responsive con estética de investigación policial y archivo clasificado.

## Estructura del proyecto

```text
expediente-confidencial/
├── package.json              # Configuración de arranque Node.js (>=18)
├── server.js                 # Servidor seguro (autenticación, API, permisos y subida de archivos)
├── .env.example              # Plantilla de variables de entorno y contraseñas
├── .gitignore
├── README.md
├── public/
│   ├── index.html            # Estructura HTML del expediente y sus 5 módulos
│   ├── styles.css            # Estética policial (máx. 680 px, móvil-first)
│   ├── script.js             # Lógica interactiva de carpetas, pizarra y administración
│   ├── foto_perfil.jpg       # (Opcional) Fotografía Polaroid del sujeto
│   └── assets/               # Imágenes locales del expediente (reales de Cabárceno + iconos SVG)
│       ├── anonimo.svg
│       ├── evidencia-01.jpg
│       ├── evidencia-02.jpg
│       ├── evidencia-03.jpg
│       ├── evidencia-04.jpg
│       ├── evidencia-05.jpg
│       ├── evidencia-06.jpg
│       ├── recompensa-final.jpg
│       └── vale-oficial.svg
├── data/                     # Se crea automáticamente al iniciar
│   ├── db.json               # Base de datos persistente (misiones, testigos, progreso...)
│   └── auth.json             # Hashes scrypt de contraseñas y secreto de sesión
└── uploads/                  # Se crea automáticamente al subir fotos/vídeos/PDF desde Admin
```

## Ejecución en local

1. Instala Node.js (versión 18 o superior).
2. Copia `.env.example` a `.env` y define tus contraseñas privadas.
3. Ejecuta en la carpeta del proyecto:

```bash
npm start
```

4. Abre `http://localhost:3000`.

## Publicación y URL propia (para código QR)

Al requerir autenticación real en servidor y persistencia en disco, debes publicarlo en un servicio compatible con Node.js:

- **Railway**, **Render**, **Fly.io**, **Koyeb** o un servidor VPS.
- Configura el comando de inicio `npm start` y añade las variables de entorno `AGENT_PASSWORD`, `ADMIN_PASSWORD` y `SESSION_SECRET`.
- Si tu plataforma usa almacenamiento efímero en el plan gratuito, añade un volumen persistente montado en `/app/data` y `/app/uploads` (o descarga una copia JSON desde el Panel de Administración).
- Una vez publicada, genera un código QR apuntando a la URL HTTPS obtenida (ej. `https://tu-expediente.up.railway.app`).

## Contraseñas por defecto (si no configuras `.env`)

- **Acceso Agente (destinatario):** `Expediente2026`
- **Acceso Comité / Administración:** `07102023`

Cambia ambas inmediatamente antes de compartir el expediente, bien mediante variables de entorno o desde **Módulo 5 → Progreso → Configuración de Seguridad**.
