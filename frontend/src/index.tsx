import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";
import { loadRuntimeConfig } from "./runtimeConfig";

// BF8: resolve /config.json before React mounts so the API client has a
// valid base URL for its first request. Top-level await keeps the boot
// path a single linear flow (ES2022 module, matches tsconfig target).
await loadRuntimeConfig();

const root = ReactDOM.createRoot(
  document.getElementById("root") as HTMLElement
);
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);