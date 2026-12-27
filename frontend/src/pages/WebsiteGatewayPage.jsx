import React, { useEffect, useState } from 'react';
import {
  Globe,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Send,
  UserCheck,
  Skull,
  RefreshCw,
  ExternalLink,
  BellRing,
  Terminal,
} from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function WebsiteGatewayPage({
  targetDomain,
  sites = [],
  activeSiteId = 'all',
  activeSite = null,
  onAfterVisit,
  onNavigate,
  onRaiseLiveAlert,
}) {
  const [mode, setMode] = useState('simulator'); // 'simulator' | 'nginx'
  const [selectedHost, setSelectedHost] = useState(targetDomain);
  const [visitorIp, setVisitorIp] = useState('172.16.88.24');
  const [path, setPath] = useState('/home');
  const [method, setMethod] = useState('GET');
  const [userAgent, setUserAgent] = useState('Mozilla/5.0 Chrome/131');
  const [payload, setPayload] = useState('');
  const [failedAttempts, setFailedAttempts] = useState(0);

  const [nginxRawText, setNginxRawText] = useState(
    '172.16.88.24 - - [01/Dec/2026:20:05:00 +0530] "GET /home HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n' +
    '198.51.100.44 - - [01/Dec/2026:20:05:02 +0530] "POST /login HTTP/1.1" 401 312 "-" "curl/8.4.0"\n' +
    '198.51.100.77 - - [01/Dec/2026:20:05:05 +0530] "GET /.env HTTP/1.1" 404 198 "-" "sqlmap/1.7"'
  );
  const [nginxResults, setNginxResults] = useState(null);

  const [submitting, setSubmitting] = useState(false);
  const [gateResult, setGateResult] = useState(null);
  const [logs, setLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({
    allowedCount: 0,
    suspiciousCount: 0,
    hackerBlockedCount: 0,
    unreadAlerts: 0,
  });
  const [verdictFilter, setVerdictFilter] = useState('ALL');

  const loadLogs = async () => {
    try {
      const res = await socApi.getGatewayLogs(activeSiteId);
      setLogs(res.logs || []);
      setAlerts(res.alerts || []);
      if (res.stats) setStats(res.stats);
    } catch {
      // handled gracefully
    }
  };

  useEffect(() => {
    setSelectedHost(targetDomain);
  }, [targetDomain]);

  useEffect(() => {
    loadLogs();
    const timer = setInterval(loadLogs, 2000);
    return () => clearInterval(timer);
  }, [activeSiteId]);

  const inspectRequest = async (overrides = {}) => {
    const reqBody = {
      ip: overrides.ip ?? visitorIp.trim(),
      siteId: activeSite ? activeSite.id : undefined,
      host: overrides.host ?? selectedHost ?? targetDomain,
      path: overrides.path ?? path.trim(),
      method: overrides.method ?? method,
      userAgent: overrides.userAgent ?? userAgent.trim(),
      payload: overrides.payload ?? payload.trim(),
      failedAttempts: overrides.failedAttempts ?? Number(failedAttempts || 0),
    };
    setSubmitting(true);
    setNginxResults(null);
    try {
      const response = await fetch('/api/gateway/visit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...reqBody,
          siteId: activeSite
            ? activeSite.id
            : sites.find((s) => s.domain === reqBody.host)?.id,
        }),
      });
      const data = await response.json();
      setGateResult(data);
      if (!data.allowed && data.verdict !== 'CHALLENGE_CAPTCHA' && onRaiseLiveAlert) {
        onRaiseLiveAlert({
          title: data.threatType || 'Intrusion Blocked',
          message: data.message,
          ip: reqBody.ip,
        });
      }
      await loadLogs();
      await onAfterVisit();
    } catch (err) {
      setGateResult({ allowed: false, verdict: 'ERROR', message: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const handleIngestNginx = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await socApi.ingestNginxLogs(
        nginxRawText,
        activeSite ? activeSite.id : undefined,
        selectedHost || targetDomain
      );
      setNginxResults(res.results || []);
      const last = res.results?.[res.results.length - 1];
      if (last && last.verdict === 'HACKER_BLOCKED' && onRaiseLiveAlert) {
        onRaiseLiveAlert({
          title: last.threatType || 'Nginx Intrusion Blocked',
          message: `Nginx log ingestion blocked ${last.parsed?.ip} (${last.mlScore}%)`,
          ip: last.parsed?.ip,
        });
      }
      await loadLogs();
      await onAfterVisit();
    } catch (err) {
      setGateResult({ allowed: false, verdict: 'ERROR', message: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const applyPreset = (preset) => {
    setVisitorIp(preset.ip);
    setPath(preset.path);
    setMethod(preset.method);
    setUserAgent(preset.userAgent);
    setPayload(preset.payload);
    setFailedAttempts(preset.failedAttempts || 0);
    inspectRequest(preset);
  };

  const filteredLogs = logs.filter((l) => {
    if (verdictFilter === 'ALL') return true;
    if (verdictFilter === 'ALLOWED') return l.verdict === 'ALLOWED';
    if (verdictFilter === 'SUSPICIOUS') return l.verdict === 'CHALLENGE_CAPTCHA';
    return l.verdict === 'HACKER_BLOCKED' || l.verdict === 'IP_ALREADY_BLOCKED';
  });

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Website Gateway &amp; Live Log Tracker</h1>
              <p className="page-subtitle">
                3-Tier Graduated Gatekeeper for{' '}
                <strong style={{ color: '#22e6f5' }}>{activeSite ? activeSite.domain : `All Sites (${sites.length || 1})`}</strong> — Safe (&lt;20) Allow • Suspicious (20–80) CAPTCHA • Malicious (&gt;80) Auto-Block
              </p>
        </div>

        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <span className="delta-pill up">Allowed: {stats.allowedCount}</span>
          <span className="delta-pill amber">Challenged: {stats.suspiciousCount || 0}</span>
          <span className="delta-pill down">Blocked: {stats.hackerBlockedCount}</span>
          <button type="button" className="btn-3d ghost" onClick={loadLogs}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
      </div>

      {/* Top Row */}
      <div className="subpage-hero-grid">
        <Card3D
          title={mode === 'simulator' ? 'Incoming Visitor / Hacker Simulator' : 'Raw Nginx access.log Parser (FR-01 / FR-02)'}
          disableTilt
          headerRight={
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className={`btn-3d ${mode === 'simulator' ? '' : 'ghost'}`}
                style={{ padding: '4px 10px', fontSize: 11 }}
                onClick={() => setMode('simulator')}
              >
                Request Tester
              </button>
              <button
                type="button"
                className={`btn-3d ${mode === 'nginx' ? '' : 'ghost'}`}
                style={{ padding: '4px 10px', fontSize: 11 }}
                onClick={() => setMode('nginx')}
              >
                <Terminal size={12} /> Nginx Log Parser
              </button>
            </div>
          }
        >
          {mode === 'simulator' ? (
            <>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7, marginBottom: 12 }}>
                <button
                  type="button"
                  className="btn-3d"
                  style={{ borderColor: 'rgba(16, 185, 129, 0.5)', color: '#6ee7b7', fontSize: 11, padding: '5px 9px' }}
                  onClick={() =>
                    applyPreset({
                      ip: '172.16.88.24',
                      path: '/home',
                      method: 'GET',
                      userAgent: 'Mozilla/5.0 Chrome/131',
                      payload: '',
                      failedAttempts: 0,
                    })
                  }
                >
                  <UserCheck size={12} /> Valid User (&lt;20)
                </button>

                <button
                  type="button"
                  className="btn-3d"
                  style={{ borderColor: 'rgba(245, 158, 11, 0.55)', color: '#fcd34d', fontSize: 11, padding: '5px 9px' }}
                  onClick={() =>
                    applyPreset({
                      ip: '198.51.100.44',
                      path: '/login',
                      method: 'POST',
                      userAgent: 'Mozilla/5.0 Chrome/131',
                      payload: 'forgot_password_retry',
                      failedAttempts: 2,
                    })
                  }
                >
                  <ShieldQuestion size={12} /> Suspicious (20–80)
                </button>

                <button
                  type="button"
                  className="btn-3d"
                  style={{ borderColor: 'rgba(239, 68, 68, 0.55)', color: '#fca5a5', fontSize: 11, padding: '5px 9px' }}
                  onClick={() =>
                    applyPreset({
                      ip: '198.51.100.77',
                      path: '/login',
                      method: 'POST',
                      userAgent: 'python-requests/2.31',
                      payload: "admin' OR 1=1 --",
                      failedAttempts: 0,
                    })
                  }
                >
                  <Skull size={12} /> SQL Injection (&gt;80)
                </button>

                <button
                  type="button"
                  className="btn-3d"
                  style={{ borderColor: 'rgba(239, 68, 68, 0.55)', color: '#fca5a5', fontSize: 11, padding: '5px 9px' }}
                  onClick={() =>
                    applyPreset({
                      ip: '198.51.100.88',
                      path: '/.env',
                      method: 'GET',
                      userAgent: 'sqlmap/1.7',
                      payload: 'dump_secrets',
                      failedAttempts: 0,
                    })
                  }
                >
                  <Skull size={12} /> Secret Breach (/.env)
                </button>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  inspectRequest();
                }}
                style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
              >
                {!activeSite && sites.length > 0 && (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Target Tenant Site</span>
                    <select
                      value={selectedHost}
                      onChange={(e) => setSelectedHost(e.target.value)}
                      style={{
                        background: 'rgba(6, 20, 26, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.25)',
                        borderRadius: 8,
                        padding: '7px 10px',
                        color: '#22e6f5',
                        fontFamily: 'var(--font-mono)',
                        fontSize: 12,
                      }}
                    >
                      {sites.map((s) => (
                        <option key={s.id} value={s.domain}>
                          {s.domain} — {s.name} ({s.environment})
                        </option>
                      ))}
                    </select>
                  </label>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 84px', gap: 8 }}>
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Visitor IP</span>
                    <input
                      type="text"
                      value={visitorIp}
                      onChange={(e) => setVisitorIp(e.target.value)}
                      style={{
                        background: 'rgba(6, 20, 26, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.25)',
                        borderRadius: 8,
                        padding: '7px 10px',
                        color: '#22e6f5',
                        fontFamily: 'var(--font-mono)',
                        fontSize: 12,
                      }}
                    />
                  </label>

                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Visited URL Path</span>
                    <input
                      type="text"
                      value={path}
                      onChange={(e) => setPath(e.target.value)}
                      style={{
                        background: 'rgba(6, 20, 26, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.25)',
                        borderRadius: 8,
                        padding: '7px 10px',
                        color: '#eab308',
                        fontFamily: 'var(--font-mono)',
                        fontSize: 12,
                      }}
                    />
                  </label>

                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Method</span>
                    <select
                      value={method}
                      onChange={(e) => setMethod(e.target.value)}
                      style={{
                        background: 'rgba(6, 20, 26, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.25)',
                        borderRadius: 8,
                        padding: '7px 8px',
                        color: '#eef8fa',
                        fontSize: 12,
                      }}
                    >
                      <option value="GET">GET</option>
                      <option value="POST">POST</option>
                    </select>
                  </label>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>User-Agent</span>
                    <input
                      type="text"
                      value={userAgent}
                      onChange={(e) => setUserAgent(e.target.value)}
                      style={{
                        background: 'rgba(6, 20, 26, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.25)',
                        borderRadius: 8,
                        padding: '7px 10px',
                        color: '#eef8fa',
                        fontSize: 12,
                      }}
                    />
                  </label>

                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Request Payload / Query</span>
                    <input
                      type="text"
                      placeholder="Optional payload"
                      value={payload}
                      onChange={(e) => setPayload(e.target.value)}
                      style={{
                        background: 'rgba(6, 20, 26, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.25)',
                        borderRadius: 8,
                        padding: '7px 10px',
                        color: '#eef8fa',
                        fontFamily: 'var(--font-mono)',
                        fontSize: 12,
                      }}
                    />
                  </label>
                </div>

                <button type="submit" className="btn-3d" disabled={submitting} style={{ justifyContent: 'center', marginTop: 4 }}>
                  <Send size={14} /> {submitting ? 'Scoring Request...' : `Send Request to ${selectedHost || targetDomain}`}
                </button>
              </form>
            </>
          ) : (
            <form onSubmit={handleIngestNginx} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Paste raw Nginx Combined <code>access.log</code> lines — parsed into JSON &amp; routed through the ML/3-tier gatekeeper:
              </div>
              <textarea
                rows={5}
                value={nginxRawText}
                onChange={(e) => setNginxRawText(e.target.value)}
                style={{
                  width: '100%',
                  background: 'rgba(6, 20, 26, 0.92)',
                  border: '1px solid rgba(56, 189, 208, 0.25)',
                  borderRadius: 9,
                  padding: '9px 11px',
                  color: '#7ffdf4',
                  fontFamily: 'var(--font-mono)',
                  fontSize: 11.5,
                  resize: 'vertical',
                }}
              />
              <button type="submit" className="btn-3d" disabled={submitting} style={{ justifyContent: 'center' }}>
                <Terminal size={14} /> {submitting ? 'Parsing & Scoring Logs...' : 'Parse & Ingest Nginx Logs'}
              </button>
            </form>
          )}
        </Card3D>

        {/* Right Decision / Nginx Output Panel */}
        <Card3D title={`Protected Website Gatekeeper (${targetDomain})`}>
          {nginxResults ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 230, overflowY: 'auto' }}>
              {nginxResults.map((r, idx) => (
                <div key={idx} className="ml-mini-tile" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: '#22e6f5' }}>
                      {r.parsed?.ip || 'Invalid line'} → {r.parsed?.method} {r.parsed?.path} ({r.parsed?.statusCode})
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                      {r.error || `${r.threatType} • Score: ${r.mlScore}%`}
                    </div>
                  </div>
                  <span className={`status-chip ${r.verdict === 'ALLOWED' ? 'blocked' : r.verdict === 'CHALLENGE_CAPTCHA' ? 'medium' : 'high'}`}>
                    {r.verdict || 'ERR'}
                  </span>
                </div>
              ))}
            </div>
          ) : !gateResult ? (
            <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
              <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 200 }}>
                <Scene3DWidget mode="firewall" height="100%" />
              </div>
              <div style={{ textAlign: 'center', fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 10 }}>
                Test Safe, Suspicious, or Malicious traffic — or inspect live requests from <strong>AeroTrail</strong> &amp; <strong>Nginx</strong>.
              </div>
            </div>
          ) : gateResult.allowed ? (
            <div
              style={{
                padding: 16,
                borderRadius: 12,
                background: 'linear-gradient(155deg, rgba(16, 185, 129, 0.16) 0%, rgba(6, 36, 34, 0.85) 100%)',
                border: '1px solid rgba(16, 185, 129, 0.5)',
                display: 'flex',
                flexDirection: 'column',
                gap: 12,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <ShieldCheck size={24} color="#34d399" />
                  <div>
                    <div style={{ fontWeight: 700, color: '#6ee7b7', fontSize: 15 }}>ACCESS GRANTED — VALID USER</div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{gateResult.message}</div>
                  </div>
                </div>
                <span className="status-chip blocked">200 OK</span>
              </div>

              <div style={{ padding: 14, borderRadius: 10, background: 'rgba(5, 19, 24, 0.88)', border: '1px solid rgba(56, 189, 208, 0.22)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <span style={{ display: 'flex', alignItems: 'center', gap: 6, color: '#22e6f5', fontWeight: 600, fontSize: 13 }}>
                    <Globe size={15} /> https://{targetDomain}{gateResult.log?.path || '/home'}
                  </span>
                  <span style={{ fontSize: 11, color: '#34d399' }}>Engine: {gateResult.engine}</span>
                </div>
                <div style={{ fontSize: 12.5, color: '#d7edf2', lineHeight: 1.5 }}>
                  Welcome to <strong>{targetDomain}</strong>! Verified safe (Score: <code style={{ color: '#34d399' }}>{gateResult.mlScore}%</code>).
                </div>
              </div>
            </div>
          ) : gateResult.verdict === 'CHALLENGE_CAPTCHA' ? (
            <div
              style={{
                padding: 16,
                borderRadius: 12,
                background: 'linear-gradient(155deg, rgba(245, 158, 11, 0.18) 0%, rgba(40, 26, 8, 0.88) 100%)',
                border: '1px solid rgba(245, 158, 11, 0.55)',
                display: 'flex',
                flexDirection: 'column',
                gap: 12,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <ShieldQuestion size={24} color="#fbbf24" />
                  <div>
                    <div style={{ fontWeight: 700, color: '#fcd34d', fontSize: 15 }}>SUSPICIOUS — CAPTCHA CHALLENGE</div>
                    <div style={{ fontSize: 12, color: '#fde68a' }}>{gateResult.message}</div>
                  </div>
                </div>
                <span className="status-chip medium">CHALLENGE</span>
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Graduated Response (Score <strong>{gateResult.mlScore}%</strong>): IP is temporarily challenged instead of permanently banned to eliminate false positives.
              </div>
            </div>
          ) : (
            <div
              style={{
                padding: 16,
                borderRadius: 12,
                background: 'linear-gradient(155deg, rgba(239, 68, 68, 0.2) 0%, rgba(42, 10, 16, 0.88) 100%)',
                border: '1px solid rgba(239, 68, 68, 0.58)',
                display: 'flex',
                flexDirection: 'column',
                gap: 12,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <ShieldAlert size={24} color="#f87171" />
                  <div>
                    <div style={{ fontWeight: 700, color: '#fca5a5', fontSize: 15 }}>SECURITY ALERT — HACKER BLOCKED</div>
                    <div style={{ fontSize: 12, color: '#fecaca' }}>{gateResult.message}</div>
                  </div>
                </div>
                <span className="status-chip high">403 BLOCKED</span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 8 }}>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Threat Type</span></div>
                  <div style={{ fontSize: 13, fontWeight: 600, color: '#fca5a5' }}>{gateResult.threatType || 'Intrusion'}</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>MITRE ATT&amp;CK</span></div>
                  <div style={{ fontSize: 12, fontWeight: 600 }}>
                    {gateResult.attackTechnique ? (
                      <span className="attack-pill critical">{gateResult.attackTechnique}</span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)' }}>—</span>
                    )}
                  </div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>ML Risk Score</span></div>
                  <div style={{ fontSize: 13, fontWeight: 600, fontFamily: 'var(--font-mono)', color: '#f59e0b' }}>{gateResult.mlScore ?? 0}%</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Scorer</span></div>
                  <div style={{ fontSize: 12, fontWeight: 600, color: '#22e6f5' }}>{gateResult.engine || 'AegisFlow ML'}</div>
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button type="button" className="btn-3d ghost" onClick={() => onNavigate('admin')}>
                  <ExternalLink size={13} /> Inspect / Unblock in Admin Panel
                </button>
              </div>
            </div>
          )}
        </Card3D>
      </div>

      {/* Bottom Split */}
      <div className="subpage-split-2">
        <Card3D
          title="Tracked Website Access Logs (MySQL)"
          disableTilt
          headerRight={
            <div style={{ display: 'flex', gap: 5 }}>
              {[
                { id: 'ALL', label: 'ALL' },
                { id: 'ALLOWED', label: 'VALID' },
                { id: 'SUSPICIOUS', label: 'CHALLENGE' },
                { id: 'HACKER_BLOCKED', label: 'BLOCKED' },
              ].map((f) => (
                <button
                  key={f.id}
                  type="button"
                  className={`btn-3d ${verdictFilter === f.id ? '' : 'ghost'}`}
                  style={{ padding: '4px 8px', fontSize: 10.5 }}
                  onClick={() => setVerdictFilter(f.id)}
                >
                  {f.label}
                </button>
              ))}
            </div>
          }
        >
          <div style={{ maxHeight: 340, overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Visitor IP</th>
                  <th>Request</th>
                  <th>Classification</th>
                  <th>ATT&amp;CK</th>
                  <th>Custom Rule ID</th>
                  <th>Rule Action</th>
                  <th>Verdict</th>
                </tr>
              </thead>
              <tbody>
                {filteredLogs.map((log) => (
                  <tr key={log.id}>
                    <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{log.ip}</td>
                    <td>
                      <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginRight: 6 }}>{log.method}</span>
                      <span style={{ color: '#eab308' }}>{log.path}</span>
                    </td>
                    <td>{log.threat_type}</td>
                    <td>
                      {log.attack_technique ? (
                        <span className="attack-pill" title={log.tactic || ''}>{log.attack_technique}</span>
                      ) : (
                        <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>—</span>
                      )}
                    </td>
                                        <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>
                      {log.custom_rule_id ?? '—'}
                    </td>
                    <td>
                      {log.custom_rule_action ? (
                        <span className="attack-pill">{log.custom_rule_action}</span>
                      ) : (
                        <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>—</span>
                      )}
                    </td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{log.ml_score}%</td>
                    <td>
                      <span
                        className={`status-chip ${
                          log.verdict === 'ALLOWED' ? 'blocked' : log.verdict === 'CHALLENGE_CAPTCHA' ? 'medium' : 'high'
                        }`}
                      >
                        {log.verdict}
                      </span>
                    </td>
                  </tr>
                ))}
                {filteredLogs.length === 0 && (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                      No website requests logged in MySQL for this scope yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card3D>

        <Card3D title="Real-Time Privacy &amp; Intrusion Alerts" disableTilt>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 340, overflowY: 'auto' }}>
            {alerts.length === 0 ? (
              <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20, fontSize: 12.5 }}>
                No security alerts in MySQL yet.
              </div>
            ) : (
              alerts.map((al) => (
              <div
                key={al.id}
                className="ml-mini-tile"
                style={{
                  borderColor: al.severity === 'Medium' ? 'rgba(245, 158, 11, 0.35)' : 'rgba(239, 68, 68, 0.35)',
                  background: al.severity === 'Medium' ? 'rgba(40, 28, 10, 0.5)' : 'rgba(42, 14, 20, 0.55)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ display: 'flex', alignItems: 'center', gap: 6, color: al.severity === 'Medium' ? '#fcd34d' : '#fca5a5', fontWeight: 600, fontSize: 12.5 }}>
                    <BellRing size={13} color={al.severity === 'Medium' ? '#fbbf24' : '#f87171'} /> {al.title}
                  </span>
                  <span className={`status-chip ${al.severity === 'Medium' ? 'medium' : 'high'}`} style={{ fontSize: 10 }}>
                    {al.severity}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: '#e4f3f6', marginTop: 4 }}>{al.message}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>
                  IP: {al.ip} • {al.host}{al.path}
                </div>
              </div>
            ))
            )}
          </div>
        </Card3D>
      </div>
    </div>
  );
}
