// The viewer page needs nothing from the desktop shell: it talks to its own 127.0.0.1 server only.
// The bridge says that the page runs inside the app, and nothing else.
const { contextBridge } = require("electron");

contextBridge.exposeInMainWorld("casestrataDesktop", { isDesktop: true });
