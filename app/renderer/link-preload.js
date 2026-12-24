'use strict';
// Preload of the hidden link page (renderer/link.html): one channel of bytes to the main
// process and back, nothing else. See src/p2p/browser-link.js.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('umbraLinkChannel', {
  send: (bytes) => ipcRenderer.send('umbra-link:up', bytes),
  onMessage: (fn) => {
    ipcRenderer.on('umbra-link:down', (_e, bytes) => fn(bytes));
  },
});
