'use strict';

const { app, BrowserWindow, Menu, dialog, ipcMain, shell } = require('electron');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

// Prevent multiple simultaneous desktop instances from contending on the embedded SQLite DB
const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
  process.exit(0);
}

app.setName('SA Shield Investigator');

let mainWindow = null;
let embeddedServerHandle = null;
let desktopRuntimeInfo = null;
let isShuttingDown = false;
let mainDb = null;

function resolveDesktopDataDir() {
  if (process.env.SA_SHIELD_DATA_DIR && process.env.SA_SHIELD_DATA_DIR.trim()) {
    return path.resolve(process.env.SA_SHIELD_DATA_DIR.trim());
  }
  return path.join(app.getPath('userData'), 'data');
}

function resolveDistDir() {
  return path.join(__dirname, '..', 'dist');
}

function resolveIconPath() {
  const candidates = [
    path.join(__dirname, '..', 'build', process.platform === 'win32' ? 'icon.ico' : 'icon.png'),
    path.join(__dirname, '..', 'build', 'icon.png'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

function isSafeExternalHttpsUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

// Main process direct SQLite connection for IPC CRUD operations
function getDirectDb() {
  if (mainDb) return mainDb;
  const dataDir = resolveDesktopDataDir();
  fs.mkdirSync(dataDir, { recursive: true });
  const dbPath = path.join(dataDir, 'sa_shield_investigator.db');
  mainDb = new Database(dbPath);
  mainDb.pragma('journal_mode = WAL');
  mainDb.pragma('foreign_keys = ON');
  return mainDb;
}

async function bootEmbeddedBackend() {
  const dataDir = resolveDesktopDataDir();
  fs.mkdirSync(dataDir, { recursive: true });

  process.env.NODE_ENV = 'production';
  process.env.SA_SHIELD_DESKTOP = '1';
  process.env.SA_SHIELD_EMBEDDED = '1';
  process.env.SA_SHIELD_DATA_DIR = dataDir;
  process.env.SA_SHIELD_DIST_DIR = resolveDistDir();

  const userEnvPath = path.join(dataDir, '.env');
  if (fs.existsSync(userEnvPath)) {
    try {
      require('dotenv').config({ path: userEnvPath });
    } catch {}
  }

  const serverBundlePath = path.join(__dirname, '..', 'dist-desktop', 'server.cjs');
  if (!fs.existsSync(serverBundlePath)) {
    throw new Error(
      `Desktop server bundle not found at ${serverBundlePath}. Run "npm run desktop:prepare" before launching.`
    );
  }

  const serverModule = require(serverBundlePath);
  const startServer = serverModule.startServer || serverModule.default?.startServer;
  if (typeof startServer !== 'function') {
    throw new Error('Bundled server module does not export startServer().');
  }

  embeddedServerHandle = await startServer({
    host: '127.0.0.1',
    port: 0,
    distDir: resolveDistDir(),
    isProd: true,
  });

  desktopRuntimeInfo = {
    isDesktop: true,
    platform: process.platform,
    arch: process.arch,
    appVersion: app.getVersion(),
    electronVersion: process.versions.electron || '',
    nodeVersion: process.versions.node || '',
    dataDir,
    dbPath: path.join(dataDir, 'sa_shield_investigator.db'),
    evidenceDir: path.join(dataDir, 'evidence'),
    exportsDir: path.join(dataDir, 'exports'),
    backupsDir: path.join(dataDir, 'backups'),
    serverOrigin: embeddedServerHandle.url,
  };

  return desktopRuntimeInfo;
}

function buildApplicationMenu() {
  const template = [
    {
      label: 'File',
      submenu: [
        {
          label: 'Open Built-in SQLite Data Folder',
          click: () => {
            if (desktopRuntimeInfo?.dataDir) shell.openPath(desktopRuntimeInfo.dataDir);
          },
        },
        {
          label: 'Open SAPS PDF Exports Folder',
          click: () => {
            if (desktopRuntimeInfo?.exportsDir) shell.openPath(desktopRuntimeInfo.exportsDir);
          },
        },
        {
          label: 'Open SQLite Backups Folder',
          click: () => {
            if (desktopRuntimeInfo?.backupsDir) shell.openPath(desktopRuntimeInfo.backupsDir);
          },
        },
        { type: 'separator' },
        { role: 'quit', label: 'Quit SA Shield Investigator' },
      ],
    },
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        { role: 'selectAll' },
      ],
    },
    {
      label: 'View',
      submenu: [
        { role: 'reload' },
        { role: 'forceReload' },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
    {
      label: 'Help',
      submenu: [
        {
          label: 'About SA Shield Investigator',
          click: () => {
            dialog.showMessageBox(mainWindow || undefined, {
              type: 'info',
              title: 'SA Shield Investigator',
              message: `SA Shield Investigator v${app.getVersion()}`,
              detail: [
                'Developed by SA Shield NPO — Stand Together Against Cybercrime.',
                '',
                `Runtime: Standalone Desktop (${process.platform}/${process.arch})`,
                `Built-in SQLite DB: ${desktopRuntimeInfo?.dbPath || 'Initializing'}`,
              ].join('\n'),
              buttons: ['OK'],
            });
          },
        },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createMainWindow(serverOrigin) {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1080,
    minHeight: 700,
    title: 'SA Shield Investigator',
    backgroundColor: '#0B192C',
    icon: resolveIconPath(),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: !app.isPackaged,
    },
  });

  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    try {
      const parsed = new URL(targetUrl);
      const allowed = new URL(serverOrigin);
      if (parsed.origin !== allowed.origin) {
        event.preventDefault();
        if (isSafeExternalHttpsUrl(targetUrl)) {
          shell.openExternal(targetUrl);
        }
      }
    } catch {
      event.preventDefault();
    }
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (isSafeExternalHttpsUrl(url)) {
      shell.openExternal(url);
    }
    return { action: 'deny' };
  });

  mainWindow.once('ready-to-show', () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.show();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  mainWindow.loadURL(serverOrigin);
}

// IPC Handlers for Desktop Runtime & SQLite CRUD API
ipcMain.handle('sa-shield:get-runtime-info', async () => {
  return desktopRuntimeInfo;
});

ipcMain.handle('sa-shield:open-data-folder', async (_event, target) => {
  if (!desktopRuntimeInfo) {
    return { ok: false, error: 'Desktop runtime not initialized yet.' };
  }
  const dirMap = {
    data: desktopRuntimeInfo.dataDir,
    exports: desktopRuntimeInfo.exportsDir,
    backups: desktopRuntimeInfo.backupsDir,
  };
  const resolved = dirMap[target];
  if (!resolved) {
    return { ok: false, error: 'Unsupported directory target.' };
  }
  fs.mkdirSync(resolved, { recursive: true });
  const errStr = await shell.openPath(resolved);
  return errStr ? { ok: false, error: errStr } : { ok: true, path: resolved };
});

// SQLite IPC CRUD Handlers (Invoked from src/lib/sqlite.ts in renderer/preload)
ipcMain.handle('sqlite:query', async (_event, sql, params = []) => {
  try {
    const db = getDirectDb();
    const stmt = db.prepare(sql);
    const rows = stmt.all(...params);
    return { ok: true, rows };
  } catch (err) {
    return { ok: false, error: err?.message || 'SQLite query failed' };
  }
});

ipcMain.handle('sqlite:run', async (_event, sql, params = []) => {
  try {
    const db = getDirectDb();
    const stmt = db.prepare(sql);
    const info = stmt.run(...params);
    return { ok: true, changes: info.changes, lastInsertRowid: info.lastInsertRowid };
  } catch (err) {
    return { ok: false, error: err?.message || 'SQLite run failed' };
  }
});

async function shutdownGracefully() {
  if (isShuttingDown) return;
  isShuttingDown = true;
  if (mainDb) {
    try {
      mainDb.pragma('wal_checkpoint(TRUNCATE)');
      mainDb.close();
    } catch {}
    mainDb = null;
  }
  if (embeddedServerHandle && typeof embeddedServerHandle.close === 'function') {
    try {
      await embeddedServerHandle.close();
    } catch (err) {
      console.error('[Desktop Shutdown] Error closing embedded server:', err);
    }
    embeddedServerHandle = null;
  }
}

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});

app.whenReady().then(async () => {
  try {
    const info = await bootEmbeddedBackend();
    buildApplicationMenu();
    createMainWindow(info.serverOrigin);
  } catch (err) {
    console.error('[Desktop Boot Error]', err);
    dialog.showErrorBox(
      'SA Shield Investigator — Startup Error',
      err?.message || 'Unable to start the built-in SQLite investigation engine.'
    );
    app.quit();
  }
});

app.on('before-quit', async (event) => {
  if (!isShuttingDown && embeddedServerHandle) {
    event.preventDefault();
    await shutdownGracefully();
    app.quit();
  }
});

app.on('window-all-closed', () => {
  app.quit();
});
