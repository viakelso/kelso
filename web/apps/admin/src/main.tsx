import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./app";
import "./index.css";
import { installPolicy } from "./trusted-types";

installPolicy(window as unknown as Parameters<typeof installPolicy>[0]);

const root = document.getElementById("root");
if (!root) {
  throw new Error("kelso: #root missing");
}
createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
