// HEAVEN: AI Assistant page.
//
// A grounded security chatbot over the LLM gateway. Works with a local model
// (Ollama / OpenAI-compatible, private, no rate limits) or a cloud key, and can
// answer about the active engagement's findings. Streams replies token-by-token.

import React, { useEffect, useState } from "react";
import NavIcon from "../components/NavIcons.jsx";
import { Link } from "react-router";
import { Settings } from "../api";
import { useChat } from "../hooks/useChat.js";
import ChatPanel from "../components/ChatPanel.jsx";

export default function Chat() {
  const [grounded, setGrounded] = useState(true);
  const [local, setLocal] = useState(null);       // aiLocalStatus()
  const chat = useChat({ grounded });

  useEffect(() => {
    Settings.aiLocalStatus().then(setLocal).catch(() => setLocal(null));
  }, []);

  const localReady = local && local.reachable && (local.models || []).length > 0;
  const showSetupHint = local && !localReady;

  return (
    <div className="page">
      <div className="page-head" style={{ display: "flex", justifyContent: "space-between",
        alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
        <div>
          <h1>AI Assistant</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            Ask about your findings, CVEs, attack chains, and fixes. Runs on your
            configured model, a local one keeps everything private and rate-limit-free.
          </p>
        </div>
        <label className="chat-toggle" title="Feed the active engagement's findings to the assistant">
          <input type="checkbox" checked={grounded}
            onChange={(e) => setGrounded(e.target.checked)} />
          <span>Ground in engagement</span>
        </label>
      </div>

      {showSetupHint && (
        <div className="card chat-setup-hint">
          <strong><NavIcon name="leads" size={14} /> Tip: run a free local model</strong>, no API key and no rate limits.
          Set it up in <Link to="/settings">Settings → AI / LLM</Link> (detect, download, use),
          or run <code>heaven ai setup</code> in your terminal (installs Ollama + pulls{" "}
          <code>{local.default_model || "qwen2.5:7b"}</code>). Already using a cloud key? You can ignore this.
        </div>
      )}

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <ChatPanel chat={chat} />
      </div>

      <div style={{ marginTop: 12, display: "flex", gap: 8 }}>
        <button className="btn btn-ghost btn-small" type="button" onClick={chat.clear}>
          Clear conversation
        </button>
      </div>
    </div>
  );
}
