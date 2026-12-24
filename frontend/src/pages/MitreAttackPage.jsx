import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Grid3x3,
  ShieldCheck,
  Target,
  Activity,
  ShieldBan,
  RefreshCw,
  Download,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  Crosshair,
} from 'lucide-react';
import Card3D from '../components/Card3D';
import { socApi } from '../api/socApi';

const HEAT_LEGEND = [
  { level: 0, label: 'None (0)', cls: 'mitre-heat-0' },
  { level: 1, label: 'Low (1–2)', cls: 'mitre-heat-1' },
  { level: 2, label: 'Moderate (3–5)', cls: 'mitre-heat-2' },
  { level: 3, label: 'High (6–12)', cls: 'mitre-heat-3' },
  { level: 4, label: 'Critical (13+)', cls: 'mitre-heat-4' },
];

const FALLBACK_TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance', shortName: 'Recon', color: '#38bdf8', description: 'Adversary gathers information about endpoints and services.' },
  { id: 'TA0001', name: 'Initial Access', shortName: 'Initial Access', color: '#f87171', description: 'Adversary exploits public-facing web applications.' },
  { id: 'TA0002', name: 'Execution', shortName: 'Execution', color: '#fb923c', description: 'Adversary executes malicious commands or scripts.' },
  { id: 'TA0003', name: 'Persistence', shortName: 'Persistence', color: '#e879f9', description: 'Adversary plants web shells to maintain access.' },
  { id: 'TA0006', name: 'Credential Access', shortName: 'Credential Access', color: '#facc15', description: 'Adversary guesses passwords or steals secret files.' },
  { id: 'TA0007', name: 'Discovery', shortName: 'Discovery', color: '#2dd4bf', description: 'Adversary maps server files and directories.' },
  { id: 'TA0011', name: 'Command and Control', shortName: 'C2', color: '#818cf8', description: 'Adversary communicates via automated HTTP bots.' },
  { id: 'TA0040', name: 'Impact', shortName: 'Impact', color: '#ef4444', description: 'Adversary disrupts availability via DDoS / HTTP floods.' },
];

const FALLBACK_TECHNIQUES = [
  { id: 'T1595', name: 'Active Scanning', tacticId: 'TA0043', tactic: 'Reconnaissance', severity: 'Medium', description: 'Automated scanning with Nmap, Nikto, or Masscan.', detectionSignals: ['Scanner User-Agent'], aegisRules: ['SCAN-01', 'XGB+SCAN-14'], mitigation: 'Block scanner signatures at Nginx WAF.', url: 'https://attack.mitre.org/techniques/T1595/' },
  { id: 'T1595.003', name: 'Wordlist Scanning', tacticId: 'TA0043', tactic: 'Reconnaissance', severity: 'High', description: 'Probing CMS/honeypot paths (/wp-admin, /phpmyadmin).', detectionSignals: ['Honeypot trap hits'], aegisRules: ['TRAP-WP-01', 'XGB+HONEYPOT-WP'], mitigation: 'Auto-ban requesting IPs in MySQL blocklist.', url: 'https://attack.mitre.org/techniques/T1595/003/' },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tacticId: 'TA0001', tactic: 'Initial Access', severity: 'Critical', description: 'SQL Injection and Cross-Site Scripting against web APIs.', detectionSignals: ['SQLi / XSS payloads'], aegisRules: ['SQLI-01', 'XSS-01', 'XGB+SQLI-77'], mitigation: 'Use parameterized queries, CSP, and WAF scoring.', url: 'https://attack.mitre.org/techniques/T1190/' },
  { id: 'T1059', name: 'Command and Scripting Interpreter', tacticId: 'TA0002', tactic: 'Execution', severity: 'Critical', description: 'OS command injection probes in request parameters.', detectionSignals: ['Shell metacharacters'], aegisRules: ['CMD-01'], mitigation: 'Never pass user input to shell interpreters.', url: 'https://attack.mitre.org/techniques/T1059/' },
  { id: 'T1505', name: 'Server Software Component', tacticId: 'TA0003', tactic: 'Persistence', severity: 'Critical', description: 'Web shell probes targeting /shell.php or /cmd.php.', detectionSignals: ['Webshell route probes'], aegisRules: ['SHELL-01'], mitigation: 'Disable script execution in upload directories.', url: 'https://attack.mitre.org/techniques/T1505/' },
  { id: 'T1110', name: 'Brute Force', tacticId: 'TA0006', tactic: 'Credential Access', severity: 'High', description: 'Password guessing and credential stuffing on /api/login.', detectionSignals: ['Repeated 401/403 login failures'], aegisRules: ['WAF-AUTH-09', 'AUTH-BRUTE', 'XGB+AUTH-09'], mitigation: 'Graduated CAPTCHA (20–80) and auto-ban (>80).', url: 'https://attack.mitre.org/techniques/T1110/' },
  { id: 'T1552', name: 'Unsecured Credentials', tacticId: 'TA0006', tactic: 'Credential Access', severity: 'Critical', description: 'Exposed secret probing (/.env, /.git, wp-config, /etc/passwd).', detectionSignals: ['Secret file requests'], aegisRules: ['PRIV-01', 'XGB+PRIV-01'], mitigation: 'Deny dotfiles at Nginx and protect secrets.', url: 'https://attack.mitre.org/techniques/T1552/' },
  { id: 'T1083', name: 'File and Directory Discovery', tacticId: 'TA0007', tactic: 'Discovery', severity: 'Medium', description: 'Path traversal (../) and backup archive enumeration.', detectionSignals: ['../, db.sql, backup.zip'], aegisRules: ['DISC-01'], mitigation: 'Normalize paths and disable directory listing.', url: 'https://attack.mitre.org/techniques/T1083/' },
  { id: 'T1071', name: 'Application Layer Protocol', tacticId: 'TA0011', tactic: 'Command and Control', severity: 'Medium', description: 'Automated HTTP clients/bots (curl, python-requests, headless).', detectionSignals: ['Automated bot UA'], aegisRules: ['BOT-CHECK', 'XGB+BOT-CHECK'], mitigation: 'Challenge automated clients with CAPTCHA.', url: 'https://attack.mitre.org/techniques/T1071/' },
  { id: 'T1498', name: 'Network Denial of Service', tacticId: 'TA0040', tactic: 'Impact', severity: 'Critical', description: 'Volumetric DDoS/SYN floods classified by XGBoost.', detectionSignals: ['DDoS/DoS flow burst'], aegisRules: ['RL-SYN-402'], mitigation: 'Enable edge rate-limiting and firewall drop.', url: 'https://attack.mitre.org/techniques/T1498/' },
  { id: 'T1499', name: 'Endpoint Denial of Service', tacticId: 'TA0040', tactic: 'Impact', severity: 'High', description: 'HTTP request floods exhausting a specific endpoint.', detectionSignals: ['≥15 req/30s from one IP'], aegisRules: ['XGB+RL-402'], mitigation: 'Throttle per-endpoint velocity and auto-ban.', url: 'https://attack.mitre.org/techniques/T1499/' },
];

function getHeatLevel(n) {
  if (n <= 0) return 0;
  if (n <= 2) return 1;
  if (n <= 5) return 2;
  if (n <= 12) return 3;
  return 4;
}

function buildFallbackMatrix(feed = []) {
  const stats = {};
  for (const t of FALLBACK_TECHNIQUES) {
    stats[t.id] = { ...t, logHits: 0, blockedCount: 0, totalHits: 0, heatLevel: 0, lastSeen: null, sampleIps: [], samplePaths: [] };
  }
  for (const row of feed) {
    const id = row.attackTechnique;
    if (!id || !stats[id]) continue;
    stats[id].totalHits += 1;
    if (row.status === 'BLOCKED') stats[id].blockedCount += 1;
    if (row.ip && !stats[id].sampleIps.includes(row.ip)) stats[id].sampleIps.push(row.ip);
    if (row.path && !stats[id].samplePaths.includes(row.path)) stats[id].samplePaths.push(row.path);
    stats[id].lastSeen = row.time || stats[id].lastSeen;
  }
  const techniques = Object.values(stats).map((s) => ({ ...s, heatLevel: getHeatLevel(s.totalHits) }));
  const tactics = FALLBACK_TACTICS.map((tac) => {
    const col = techniques.filter((t) => t.tacticId === tac.id);
    const coveredCount = col.filter((t) => t.totalHits > 0).length;
    const totalHits = col.reduce((a, b) => a + b.totalHits, 0);
    const blockedCount = col.reduce((a, b) => a + b.blockedCount, 0);
    return {
      ...tac,
      techniqueCount: col.length,
      coveredCount,
      coveragePct: col.length ? Math.round((coveredCount / col.length) * 100) : 0,
      logHits: 0,
      blockedCount,
      totalHits,
      heatLevel: getHeatLevel(totalHits),
      techniques: col,
    };
  });
  const coveredTechniques = techniques.filter((t) => t.totalHits > 0).length;
  const coveredTactics = tactics.filter((t) => t.totalHits > 0).length;
  return {
    generatedAt: new Date().toISOString(),
    fallback: true,
    summary: {
      totalTaggedLogs: 0,
      totalTaggedBlocks: feed.filter((r) => r.attackTechnique).length,
      totalTaggedEvents: feed.filter((r) => r.attackTechnique).length,
      coveredTechniques,
      totalTechniques: techniques.length,
      coveragePct: Math.round((coveredTechniques / techniques.length) * 100),
      coveredTactics,
      totalTactics: tactics.length,
      topTechnique: techniques.sort((a, b) => b.totalHits - a.totalHits)[0] || null,
      topTactic: null,
    },
    tactics,
    techniques,
    recentTagged: feed
      .filter((r) => r.attackTechnique)
      .slice(0, 15)
      .map((r) => ({
        id: r.id,
        ip: r.ip,
        host: r.host,
        path: r.path,
        method: 'REQ',
        threatType: r.type,
        attackTechnique: r.attackTechnique,
        techniqueName: stats[r.attackTechnique]?.name || r.attackTechnique,
        tactic: r.tactic || stats[r.attackTechnique]?.tactic || 'Reconnaissance',
        mlScore: r.confidence || 96,
        verdict: r.status,
        createdAt: r.time,
      })),
  };
}

export default function MitreAttackPage({ feed = [], activeSiteId = 'all', activeSite = null, searchQuery = '', onNavigate }) {
  const [matrix, setMatrix] = useState(() => buildFallbackMatrix(feed));
  const [loading, setLoading] = useState(false);
  const [isLiveDb, setIsLiveDb] = useState(false);
  const [selectedTactic, setSelectedTactic] = useState('ALL');
  const [coverageFilter, setCoverageFilter] = useState('ALL'); // ALL | COVERED | UNCOVERED
  const [selectedTechId, setSelectedTechId] = useState('T1190');

  const fetchMatrix = useCallback(async () => {
    setLoading(true);
    try {
      const data = await socApi.getMitreMatrix(activeSiteId);
      if (data && Array.isArray(data.tactics)) {
        setMatrix(data);
        setIsLiveDb(true);
        if (data.summary?.topTechnique?.id) {
          setSelectedTechId((curr) => curr || data.summary.topTechnique.id);
        }
      }
    } catch {
      setMatrix(buildFallbackMatrix(feed));
      setIsLiveDb(false);
    } finally {
      setLoading(false);
    }
  }, [feed, activeSiteId]);

  useEffect(() => {
    fetchMatrix();
  }, [fetchMatrix]);

  const q = searchQuery.toLowerCase().trim();

  const visibleTactics = useMemo(() => {
    return (matrix.tactics || []).filter((tac) => selectedTactic === 'ALL' || tac.id === selectedTactic);
  }, [matrix.tactics, selectedTactic]);

  const selectedTech = useMemo(() => {
    return (
      (matrix.techniques || []).find((t) => t.id === selectedTechId) ||
      (matrix.techniques || [])[0] ||
      null
    );
  }, [matrix.techniques, selectedTechId]);

  const filteredRecent = useMemo(() => {
    return (matrix.recentTagged || []).filter((r) => {
      if (selectedTactic !== 'ALL') {
        const tacObj = (matrix.tactics || []).find((t) => t.id === selectedTactic);
        if (tacObj && r.tactic !== tacObj.name) return false;
      }
      if (!q) return true;
      return (
        String(r.attackTechnique || '').toLowerCase().includes(q) ||
        String(r.tactic || '').toLowerCase().includes(q) ||
        String(r.threatType || '').toLowerCase().includes(q) ||
        String(r.ip || '').includes(q) ||
        String(r.path || '').toLowerCase().includes(q)
      );
    });
  }, [matrix.recentTagged, matrix.tactics, selectedTactic, q]);

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(matrix, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisflow-mitre-attack-matrix-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const { summary } = matrix;

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">MITRE ATT&amp;CK Matrix &amp; Coverage Heatmap</h1>
          <p className="page-subtitle">
            Automated mapping of AegisFlow ML &amp; WAF detections{activeSite ? ` (${activeSite.domain})` : ' (All Sites)'}
            {' • '}
            <span style={{ color: isLiveDb ? '#34d399' : '#fbbf24', fontFamily: 'var(--font-mono)', fontSize: 12 }}>
              {isLiveDb ? 'LIVE MySQL DATA' : 'OFFLINE PREVIEW'}
            </span>
          </p>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" className="btn-3d ghost" onClick={fetchMatrix} disabled={loading}>
            <RefreshCw size={13} style={{ transform: loading ? 'rotate(180deg)' : 'none', transition: 'transform 0.35s ease' }} />
            Refresh
          </button>
          <button type="button" className="btn-3d" onClick={handleExport}>
            <Download size={13} /> Export Matrix JSON
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="subpage-cards-4">
        <Card3D title="Technique Coverage">
          <div className="kpi-footer">
            <div>
              <span className="kpi-value">
                {summary.coveredTechniques} / {summary.totalTechniques}
              </span>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 2 }}>
                {summary.coveragePct}% mapped detections observed
              </div>
            </div>
            <Grid3x3 size={22} color="#22e6f5" />
          </div>
        </Card3D>

        <Card3D title="Active Tactics">
          <div className="kpi-footer">
            <div>
              <span className="kpi-value">
                {summary.coveredTactics} / {summary.totalTactics}
              </span>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 2 }}>
                Enterprise tactic columns hit
              </div>
            </div>
            <Target size={22} color="#f59e0b" />
          </div>
        </Card3D>

        <Card3D title="Tagged Detections">
          <div className="kpi-footer">
            <div>
              <span className="kpi-value">{summary.totalTaggedLogs}</span>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 2 }}>
                In MySQL <code style={{ color: '#22e6f5' }}>website_logs</code>
              </div>
            </div>
            <Activity size={22} color="#10b981" />
          </div>
        </Card3D>

        <Card3D title="Tagged Blocked IPs">
          <div className="kpi-footer">
            <div>
              <span className="kpi-value">{summary.totalTaggedBlocks}</span>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 2 }}>
                {summary.topTechnique ? `Top: ${summary.topTechnique.id}` : 'No blocks yet'}
              </div>
            </div>
            <ShieldBan size={22} color="#ef4444" />
          </div>
        </Card3D>
      </div>

      {/* Tactic Coverage Heatmap Bar */}
      <Card3D
        title="Tactic Coverage Heatmap"
        disableTilt
        style={{ marginBottom: 16 }}
        headerRight={
          <div className="mitre-legend">
            {HEAT_LEGEND.map((item) => (
              <span key={item.level} className="mitre-legend-item">
                <span className={`mitre-swatch ${item.cls}`} />
                {item.label}
              </span>
            ))}
          </div>
        }
      >
        <div className="mitre-heatmap-strip">
          {(matrix.tactics || []).map((tac) => {
            const isSel = selectedTactic === tac.id;
            return (
              <button
                key={tac.id}
                type="button"
                className={`mitre-heat-tile mitre-heat-${tac.heatLevel} ${isSel ? 'selected' : ''}`}
                onClick={() => setSelectedTactic((curr) => (curr === tac.id ? 'ALL' : tac.id))}
                title={`${tac.name} — Click to filter matrix`}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 10.5, fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                  <span>{tac.id}</span>
                  <span style={{ color: '#fff', fontWeight: 700 }}>{tac.totalHits}</span>
                </div>
                <div style={{ fontSize: 12.5, fontWeight: 600, marginTop: 4, color: '#eef8fa' }}>
                  {tac.shortName}
                </div>
                <div style={{ fontSize: 10.5, color: 'var(--text-secondary)', marginTop: 2 }}>
                  {tac.coveredCount}/{tac.techniqueCount} techniques ({tac.coveragePct}%)
                </div>
                <div className="mitre-heat-track">
                  <div
                    className="mitre-heat-fill"
                    style={{
                      width: `${tac.totalHits > 0 ? Math.max(18, tac.coveragePct) : 0}%`,
                      backgroundColor: tac.color,
                    }}
                  />
                </div>
              </button>
            );
          })}
        </div>
      </Card3D>

      {/* Interactive ATT&CK Enterprise Matrix */}
      <Card3D
        title="Enterprise Technique Matrix"
        disableTilt
        style={{ marginBottom: 16 }}
        headerRight={
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {selectedTactic !== 'ALL' && (
              <button
                type="button"
                className="btn-3d ghost"
                style={{ padding: '4px 9px', fontSize: 11 }}
                onClick={() => setSelectedTactic('ALL')}
              >
                Show All Tactics
              </button>
            )}
            {[
              { id: 'ALL', label: 'All' },
              { id: 'COVERED', label: 'Observed Only' },
              { id: 'UNCOVERED', label: 'Unseen Only' },
            ].map((f) => (
              <button
                key={f.id}
                type="button"
                className={`btn-3d ${coverageFilter === f.id ? '' : 'ghost'}`}
                style={{ padding: '4px 10px', fontSize: 11 }}
                onClick={() => setCoverageFilter(f.id)}
              >
                {f.label}
              </button>
            ))}
          </div>
        }
      >
        <div className="mitre-matrix-scroll">
          <div
            className="mitre-matrix-grid"
            style={{
              gridTemplateColumns:
                visibleTactics.length === 1
                  ? 'minmax(280px, 420px)'
                  : `repeat(${visibleTactics.length}, minmax(152px, 1fr))`,
              minWidth: visibleTactics.length === 1 ? 'auto' : Math.min(1240, visibleTactics.length * 160),
            }}
          >
            {visibleTactics.map((tac) => {
              const cells = (tac.techniques || []).filter((t) => {
                if (coverageFilter === 'COVERED' && t.totalHits <= 0) return false;
                if (coverageFilter === 'UNCOVERED' && t.totalHits > 0) return false;
                if (!q) return true;
                return (
                  t.id.toLowerCase().includes(q) ||
                  t.name.toLowerCase().includes(q) ||
                  t.tactic.toLowerCase().includes(q)
                );
              });

              return (
                <div key={tac.id} className="mitre-col">
                  <div className="mitre-col-header" style={{ borderTopColor: tac.color }}>
                    <div className="mitre-col-id">{tac.id}</div>
                    <div className="mitre-col-name">{tac.name}</div>
                    <div className="mitre-col-meta">
                      {tac.totalHits} hits • {tac.blockedCount} blocked
                    </div>
                  </div>

                  {cells.length === 0 ? (
                    <div
                      className="ml-mini-tile"
                      style={{ fontSize: 11, color: 'var(--text-muted)', textAlign: 'center', padding: 14 }}
                    >
                      No matching techniques
                    </div>
                  ) : (
                    cells.map((tech) => (
                      <button
                        key={tech.id}
                        type="button"
                        className={`mitre-cell mitre-heat-${tech.heatLevel} ${selectedTech?.id === tech.id ? 'selected' : ''}`}
                        onClick={() => setSelectedTechId(tech.id)}
                      >
                        <div className="mitre-cell-top">
                          <span className="mitre-tech-id">{tech.id}</span>
                          <span className="mitre-hit-badge">{tech.totalHits}</span>
                        </div>
                        <div className="mitre-tech-name">{tech.name}</div>
                        <div className="mitre-tech-sub">
                          {tech.blockedCount} blocked • {tech.logHits} logs
                        </div>
                      </button>
                    ))
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </Card3D>

      {/* Selected Technique Details */}
      {selectedTech && (
        <Card3D
          title={`Technique Intelligence • ${selectedTech.id} — ${selectedTech.name}`}
          disableTilt
          style={{ marginBottom: 16 }}
          headerRight={
            <a
              href={selectedTech.url}
              target="_blank"
              rel="noreferrer"
              className="btn-3d ghost"
              style={{ textDecoration: 'none', padding: '5px 10px', fontSize: 11.5 }}
            >
              <ExternalLink size={12} /> View on attack.mitre.org
            </a>
          }
        >
          <div className="mitre-detail-panel">
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="attack-pill critical">{selectedTech.id}</span>
                <span className="delta-pill cyan">{selectedTech.tactic} ({selectedTech.tacticId})</span>
                <span className={`status-chip ${selectedTech.severity === 'Critical' || selectedTech.severity === 'High' ? 'high' : 'medium'}`}>
                  {selectedTech.severity} Severity
                </span>
              </div>

              <p style={{ margin: 0, fontSize: 13, lineHeight: 1.55, color: '#dcecf0' }}>
                {selectedTech.description}
              </p>

              <div className="ml-mini-tile">
                <div className="ml-mini-top">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <Crosshair size={13} color="#22e6f5" /> Detection Signals
                  </span>
                </div>
                <ul style={{ margin: '4px 0 0', paddingLeft: 18, fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                  {(selectedTech.detectionSignals || []).map((sig) => (
                    <li key={sig}>{sig}</li>
                  ))}
                </ul>
              </div>

              <div className="ml-mini-tile" style={{ borderColor: 'rgba(16, 185, 129, 0.3)' }}>
                <div className="ml-mini-top">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#6ee7b7' }}>
                    <ShieldCheck size={13} color="#34d399" /> Recommended Mitigation
                  </span>
                </div>
                <div style={{ fontSize: 12.5, color: '#d1fae5' }}>{selectedTech.mitigation}</div>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Total Hits</span></div>
                  <div className="ml-mini-val">{selectedTech.totalHits}</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Logs</span></div>
                  <div className="ml-mini-val" style={{ color: '#22e6f5' }}>{selectedTech.logHits}</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Blocked</span></div>
                  <div className="ml-mini-val" style={{ color: '#f87171' }}>{selectedTech.blockedCount}</div>
                </div>
              </div>

              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Mapped AegisFlow Rule IDs</span></div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                  {(selectedTech.aegisRules || []).map((rule) => (
                    <span key={rule} className="delta-pill cyan" style={{ fontSize: 11 }}>
                      {rule}
                    </span>
                  ))}
                </div>
              </div>

              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Observed Source IPs</span></div>
                {selectedTech.sampleIps && selectedTech.sampleIps.length > 0 ? (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                    {selectedTech.sampleIps.map((ip) => (
                      <span key={ip} style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5, color: '#eab308' }}>
                        {ip}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No detections recorded yet</div>
                )}
              </div>

              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Targeted Paths</span></div>
                {selectedTech.samplePaths && selectedTech.samplePaths.length > 0 ? (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                    {selectedTech.samplePaths.map((p) => (
                      <span key={p} style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5, color: '#67e8f9' }}>
                        {p}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No routes targeted yet</div>
                )}
              </div>

              {onNavigate && (
                <button
                  type="button"
                  className="btn-3d"
                  style={{ justifyContent: 'center' }}
                  onClick={() => onNavigate('gateway')}
                >
                  <AlertTriangle size={14} /> Test Detection in Live Website Monitor
                </button>
              )}
            </div>
          </div>
        </Card3D>
      )}

      {/* Recent ATT&CK Tagged Events Table */}
      <Card3D
        title="Recent ATT&CK-Tagged Detections"
        disableTilt
        headerRight={
          <span className="delta-pill up">
            <CheckCircle2 size={12} /> {filteredRecent.length} tagged events
          </span>
        }
      >
        <div style={{ maxHeight: 320, overflowY: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Technique</th>
                <th>Tactic</th>
                <th>Source IP</th>
                <th>Request Path</th>
                <th>Threat Type</th>
                <th>Risk</th>
                <th>Verdict</th>
              </tr>
            </thead>
            <tbody>
              {filteredRecent.map((row) => (
                <tr key={`${row.id}-${row.ip}`} onClick={() => setSelectedTechId(row.attackTechnique)}>
                  <td>
                    <span className="attack-pill">{row.attackTechnique}</span>
                  </td>
                  <td style={{ color: '#e4f3f6', fontSize: 12.5 }}>{row.tactic}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{row.ip}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#eab308' }}>
                    {row.method} {row.path}
                  </td>
                  <td>{row.threatType}</td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{row.mlScore}%</td>
                  <td>
                    <span
                      className={`status-chip ${
                        row.verdict === 'ALLOWED'
                          ? 'blocked'
                          : row.verdict === 'CHALLENGE_CAPTCHA'
                          ? 'medium'
                          : 'high'
                      }`}
                    >
                      {row.verdict}
                    </span>
                  </td>
                </tr>
              ))}
              {filteredRecent.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                    No ATT&amp;CK-tagged detections match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card3D>
    </div>
  );
}
