import React from 'react';
import { Cloud } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { NginxVolumeChart, ThreatActivityTimeline } from '../components/ThreatCharts';

export default function TrafficPage({ targetDomain, liveAnalytics }) {
  const kpis = liveAnalytics?.kpis || { requestsPerMin: 0, nginxEvents: 0 };
  const charts = liveAnalytics?.charts || { timelineBars: [], timelineWave: [], nginxBars: [] };
  const endpoints = liveAnalytics?.endpointStats || [];

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Nginx Traffic &amp; Cloud Telemetry</h1>
          <p className="page-subtitle">
            Real-Time Request Telemetry for <strong style={{ color: '#22e6f5' }}>{targetDomain}</strong>
          </p>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Real-Time Traffic Waveform">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 240 }}>
            <Scene3DWidget mode="traffic" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Ingress Mesh: AeroTrail (:3000) + Nginx (:8888)</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>{kpis.requestsPerMin} REQ/MIN</span>
          </div>
        </Card3D>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <Card3D title="Monitored Traffic Volume">
            <NginxVolumeChart events={kpis.nginxEvents} bars={charts.nginxBars} />
          </Card3D>
          <div className="kpi-2x2-grid">
            <Card3D title="Requests / Min">
              <div className="kpi-footer">
                <span className="kpi-value">{kpis.requestsPerMin}</span>
                <span className="delta-pill cyan">Last 60s</span>
              </div>
            </Card3D>
            <Card3D title="Total Logged">
              <div className="kpi-footer">
                <span className="kpi-value">{kpis.nginxEvents}</span>
                <Cloud size={18} color="#22e6f5" />
              </div>
            </Card3D>
          </div>
        </div>
      </div>

      <div className="subpage-split-2">
        <Card3D title="Top Observed Endpoints (From MySQL)">
          <table className="data-table">
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Requests</th>
                <th>Allowed</th>
                <th>Blocked / Challenge</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep) => (
                <tr key={ep.path}>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#eab308' }}>{ep.path}</td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{ep.total}</td>
                  <td style={{ color: '#34d399' }}>{ep.okPct}</td>
                  <td style={{ color: '#f87171' }}>{ep.blockedPct}</td>
                </tr>
              ))}
              {endpoints.length === 0 && (
                <tr>
                  <td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                    No endpoints logged yet — browse AeroTrail (:8888) to generate live telemetry.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </Card3D>

        <Card3D title="Burst Correlation Timeline">
          <ThreatActivityTimeline bars={charts.timelineBars} wave={charts.timelineWave} />
        </Card3D>
      </div>
    </div>
  );
}
