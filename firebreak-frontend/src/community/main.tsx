import { msg } from "@/i18n";
import { setNonce } from "get-nonce";
import { Component, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "@/styles/theme.css";
import "@/styles/visual-system.css";
import "@/styles/inventory.css";
import "@/styles/iso-devices.css";
import "@/styles/workspace.css";
import "@/styles/component-standard.css";
import "@/styles/optical-system.css";
import "../../branding/wordmark.css";
import { ThemeProvider } from "@/Theme";
import { Community } from "./Community";
import "./community.css";
import "./login.css";
import "./analysis.css";
import "./semantic.css";
import "./controls.css";

const nonce = document.querySelector<HTMLScriptElement>("script[nonce]")?.nonce;
if (nonce) setNonce(nonce);

// A tab opened before an upgrade may still refer to an old lazy-loaded map.
// Keep the current route and let the operator reload the new entry explicitly.
class ConsoleBoundary extends Component<{ children: ReactNode }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div id="ce-start" role="alert">
        <strong>{msg("万径 · 止戈")}</strong>
        <p>{msg("控制台暂时无法显示，请重新加载当前页面。")}</p>
        <button type="button" onClick={() => location.reload()}>
          {msg("重新加载")}
        </button>
      </div>
    );
  }
}

createRoot(document.getElementById("root")!).render(
  <ConsoleBoundary>
    <ThemeProvider>
      <Community />
    </ThemeProvider>
  </ConsoleBoundary>,
);
