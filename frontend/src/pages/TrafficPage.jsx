import React from 'react';
import { Cloud, ArrowUp } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { NginxVolumeChart, ThreatActivityTimeline } from '../components/ThreatCharts';

export default function TrafficPage({ targetDomain }) {
  const endpoints = [
    { path: '/api/login', rps: '420 req/s', status2xx: '64%', status4xx: '36%', latency: '28 ms' },
    { path: '/api/bookings', rps: '390 req/s', status2xx: '91%', status4xx: '9%', latency: '41 ms' },
    { path: '/wp-admin', rps: '142 req/s', status2xx: '0%', status4xx: '100%', latency: '11 ms' },
    { path: '/api/destinations', rps: '288 req/s', status2xx: '99%', status4xx: '1%', latency: '9 ms' },
  ];

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Nginx Traffic &amp; Cloud Telemetry</h1>
          <p className="page-subtitle">
            3D Volumetric Request Mesh for <strong style={{ color: '#22e6f5' }}>{targetDomain}</strong>
          </p>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Real-Time Traffic Waveform">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 240 }}>
            <Scene3DWidget mode="traffic" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Ingress Mesh: AeroTrail Travel App + Nginx Log Parser</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>1,240 REQ/MIN</span>
          </div>
        </Card3D>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <Card3D title="Nginx Traffic Volume">
            <NginxVolumeChart events="983,431" />
          </Card3D>
          <div className="kpi-2x2-grid">
            <Card3D title="Requests / Min">
              <div className="kpi-footer">
                <span className="kpi-value">1,240</span>
                <span className="delta-pill up">
                  <ArrowUp size={11} /> 1,340
                </span>
              </div>
            </Card3D>
            <Card3D title="Edge Cache Hit">
              <div className="kpi-footer">
                <span className="kpi-value">94.2%</span>
                <Cloud size={18} color="#22e6f5" />
              </div>
            </Card3D>
          </div>
        </div>
      </div>

      <div className="subpage-split-2">
        <Card3D title="Hot Endpoints Under Inspection" disableTilt>
          <table className="data-table">
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Throughput</th>
                <th>2xx OK</th>
                <th>4xx/Blocked</th>
                <th>Avg Latency</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep) => (
                <tr key={ep.path}>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#eab308' }}>{ep.path}</td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{ep.rps}</td>
                  <td style={{ color: '#34d399' }}>{ep.status2xx}</td>
                  <td style={{ color: '#f87171' }}>{ep.status4xx}</td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{ep.latency}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card3D>

        <Card3D title="Burst Correlation Timeline">
          <ThreatActivityTimeline />
        </Card3D>
      </div>
    </div>
  );
}
