import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ClipboardList } from 'lucide-react';
import Card3D from '../components/Card3D';
import { socApi } from '../api/socApi';

export default function AuditHistoryPage({ activeSiteId = 'all' }) {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await socApi.listAuditLogs(activeSiteId);
      setLogs(Array.isArray(res?.items) ? res.items : []);
    } catch (err) {
      setError(err.message || 'Failed to load audit history.');
    } finally {
      setLoading(false);
    }
  }, [activeSiteId]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const formatDate = (value) => {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Audit History</h1>
          <p className="page-subtitle">
            Admin Activity Tracking &amp; Security Audit Trail
          </p>
        </div>
        <button type="button" className="btn-3d" onClick={loadLogs} disabled={loading}>
          <RefreshCw size={15} /> Refresh
        </button>
      </div>

      <Card3D title="Administrator Activity Logs">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
          <ClipboardList size={20} color="#22e6f5" />
          <span style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
            Total Records: {logs.length}
          </span>
        </div>

        {loading ? (
          <p style={{ color: 'var(--text-secondary)' }}>Loading audit history...</p>
        ) : error ? (
          <p style={{ color: '#f87171' }}>{error}</p>
        ) : logs.length === 0 ? (
          <p style={{ color: 'var(--text-secondary)' }}>No audit records found.</p>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: 12 }}>
              <thead>
                <tr>
                  {['Date & Time', 'Admin / Actor', 'Action', 'Target', 'Details', 'Site'].map((heading) => (
                    <th key={heading} style={{ padding: '12px 10px', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border-color, #334155)', whiteSpace: 'nowrap' }}>
                      {heading}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {logs.map((log) => (
                  <tr key={log.id}>
                    <td style={{ padding: 10, whiteSpace: 'nowrap' }}>{formatDate(log.created_at)}</td>
                    <td style={{ padding: 10 }}>{log.actor || '—'}</td>
                    <td style={{ padding: 10, color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>{log.action || '—'}</td>
                    <td style={{ padding: 10 }}>{log.target || '—'}</td>
                    <td style={{ padding: 10 }}>{log.details || '—'}</td>
                    <td style={{ padding: 10 }}>{log.site_domain || 'All Sites'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card3D>
    </div>
  );
}