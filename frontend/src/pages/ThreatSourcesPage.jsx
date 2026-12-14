import React from 'react';
import { Globe2 } from 'lucide-react';
import Card3D from '../components/Card3D';
import Globe3D from '../components/Globe3D';
import { ActiveThreatGauge } from '../components/ThreatCharts';
import { THREAT_SOURCES_DATA } from '../data/socData';

export default function ThreatSourcesPage({ searchQuery, onInspectItem }) {
  const filtered = THREAT_SOURCES_DATA.filter((s) => {
    const q = searchQuery.toLowerCase().trim();
    return (
      !q ||
      s.ip.includes(q) ||
      s.country.toLowerCase().includes(q) ||
      s.asn.toLowerCase().includes(q) ||
      s.vector.toLowerCase().includes(q)
    );
  });

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Active Threat Sources</h1>
          <p className="page-subtitle">Global 3D Attacker Geolocation, ASN Intelligence &amp; Reputation</p>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Global Origin Vector Map">
          <div style={{ flex: 1, minHeight: 255 }}>
            <Globe3D height="100%" />
          </div>
        </Card3D>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <Card3D title="Active Threat Sources">
            <ActiveThreatGauge count={983} />
          </Card3D>
          <div className="kpi-2x2-grid">
            <Card3D title="Top Origin">
              <div className="kpi-footer">
                <span className="kpi-value" style={{ fontSize: 20 }}>EU / DE</span>
                <Globe2 size={18} color="#22e6f5" />
              </div>
            </Card3D>
            <Card3D title="Tor / Proxy IPs">
              <div className="kpi-footer">
                <span className="kpi-value" style={{ fontSize: 20 }}>318</span>
                <span className="delta-pill amber">Tracked</span>
              </div>
            </Card3D>
          </div>
        </div>
      </div>

      <Card3D title="Tracked Attacker IPs & ASNs" disableTilt>
        <table className="data-table">
          <thead>
            <tr>
              <th>Attacker IP</th>
              <th>Country</th>
              <th>ASN</th>
              <th>Vector</th>
              <th>Hits</th>
              <th>Risk Score</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((src) => (
              <tr
                key={src.ip}
                onClick={() =>
                  onInspectItem({
                    ip: src.ip,
                    host: 'aerotrail-travel.com',
                    path: '/',
                    type: src.vector,
                    status: src.status,
                    time: 'Live',
                    country: src.country,
                    confidence: src.reputation,
                    rule: src.asn,
                  })
                }
              >
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{src.ip}</td>
                <td>{src.country}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{src.asn}</td>
                <td>{src.vector}</td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{src.hits}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#f59e0b' }}>{src.reputation}/100</td>
                <td>
                  <span
                    className={`status-chip ${
                      src.status === 'BLOCKED' ? 'blocked' : src.status === 'WATCHING' ? 'high' : 'medium'
                    }`}
                  >
                    {src.status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
