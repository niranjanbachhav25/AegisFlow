import React, { useState } from 'react';
import { Bot, Send, X } from 'lucide-react';
import { socApi } from '../api/socApi';

const QUICK_PROMPTS = ['Blocked IPs?', 'Last Alert?', 'ML Accuracy?'];

function formatInline(text) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) => {
    if (part.startsWith('**') && part.endsWith('**')) return <strong key={i}>{part.slice(2, -2)}</strong>;
    if (part.startsWith('`') && part.endsWith('`')) return <code key={i}>{part.slice(1, -1)}</code>;
    return part;
  });
}

function FormattedReply({ text }) {
  const lines = String(text || '').split(/\r?\n/).filter((l) => l.trim() !== '');
  return (
    <div className="soc-chat-formatted">
      {lines.map((line, i) => {
        const clean = line.trim();
        if (/^[-*•]\s+/.test(clean)) {
          return (
            <div key={i} className="soc-chat-bullet">
              • {formatInline(clean.replace(/^[-*•]\s+/, ''))}
            </div>
          );
        }
        return <div key={i} className="soc-chat-line">{formatInline(clean)}</div>;
      })}
    </div>
  );
}

export default function SocChatbot({ feed = [], targetDomain = 'All Sites', activeSiteId = 'all' }) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [messages, setMessages] = useState([
    {
      role: 'bot',
      text: "Hi! I'm AegisFlow AI Assistant. How can I help you today?",
      mode: null,
    },
  ]);

  const sendMessage = async (text) => {
    const q = (text ?? input).trim();
    if (!q || busy) return;
    setInput('');
    setMessages((prev) => [...prev, { role: 'user', text: q }]);
    setBusy(true);
    try {
      const res = await socApi.askSocChat(q, activeSiteId);
      setMessages((prev) => [...prev, { role: 'bot', text: res.reply, mode: res.mode }]);
    } catch {
      const list = feed.filter((r) => r.status === 'BLOCKED').slice(0, 4).map((r) => `- \`${r.ip}\` (${r.type})`).join('\n');
      setMessages((prev) => [
        ...prev,
        { role: 'bot', text: `Backend offline right now.\n${list || '- No cached blocks'}`, mode: 'offline' },
      ]);
    } finally {
      setBusy(false);
    }
  };

  if (!open) {
    return (
      <button
        type="button"
        className="soc-chat-fab btn-3d"
        onClick={() => setOpen(true)}
        title="Open AegisFlow SOC Assistant"
        aria-label="Open AegisFlow SOC Assistant"
      >
        <Bot size={24} />
      </button>
    );
  }

  return (
    <div className="soc-chat-box">
      <div className="soc-chat-header">
        <span style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600, fontSize: 13.5 }}>
          <Bot size={16} color="#22e6f5" /> AegisFlow AI
          <span className="delta-pill cyan" style={{ fontSize: 10, padding: '1px 6px' }}>{targetDomain}</span>
        </span>
        <button type="button" className="card-expand-btn" onClick={() => setOpen(false)}>
          <X size={13} />
        </button>
      </div>

      <div className="soc-chat-chips">
        {QUICK_PROMPTS.map((q) => (
          <button key={q} type="button" className="btn-3d ghost" style={{ padding: '4px 8px', fontSize: 11 }} onClick={() => sendMessage(q)}>
            {q}
          </button>
        ))}
      </div>

      <div className="soc-chat-messages">
        {messages.map((m, i) => (
          <div key={i} className={`soc-chat-msg ${m.role}`}>
            {m.role === 'bot' ? <FormattedReply text={m.text} /> : <div>{m.text}</div>}
            {m.mode && m.role === 'bot' && <span className="soc-chat-mode">{m.mode}</span>}
          </div>
        ))}
        {busy && <div className="soc-chat-msg bot">Checking MySQL &amp; AI...</div>}
      </div>

      <form className="soc-chat-form" onSubmit={(e) => { e.preventDefault(); sendMessage(); }}>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask anything (SOC logs or general questions)..."
        />
        <button type="submit" className="btn-3d" style={{ padding: '7px 10px' }} disabled={busy}>
          <Send size={14} />
        </button>
      </form>
    </div>
  );
}
