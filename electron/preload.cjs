'use strict';

const { contextBridge, ipcRenderer } = require('electron');

const ALLOWED_FOLDER_TARGETS = new Set(['data', 'exports', 'backups']);

contextBridge.exposeInMainWorld('saShieldDesktop', Object.freeze({
  isDesktop: true,
  platform: process.platform,
  arch: process.arch,
  getRuntimeInfo: () => ipcRenderer.invoke('sa-shield:get-runtime-info'),
  openDataFolder: (target) => {
    if (!ALLOWED_FOLDER_TARGETS.has(target)) {
      return Promise.resolve({ ok: false, error: 'Unsupported directory target.' });
    }
    return ipcRenderer.invoke('sa-shield:open-data-folder', target);
  },
}));
