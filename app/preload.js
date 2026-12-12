'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('umbra', {
  invoke: (method, args) => ipcRenderer.invoke('umbra:invoke', method, args),
  on: (name, cb) => {
    const channel = 'umbra:' + name;
    const fn = (_e, payload) => cb(payload);
    ipcRenderer.on(channel, fn);
    return () => ipcRenderer.removeListener(channel, fn);
  },
});
