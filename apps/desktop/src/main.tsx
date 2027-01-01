import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import ViewErrorBoundary from "./components/ViewErrorBoundary";
import { I18nProvider } from "./i18n";
import "./index.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <I18nProvider>
      <ViewErrorBoundary>
        <App />
      </ViewErrorBoundary>
    </I18nProvider>
  </React.StrictMode>
);
