import React, { useEffect, useState } from 'react';
import { Shield, Plus, Power, Trash2, RefreshCw, Pencil, X } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function FirewallPage({ feed = [], activeSiteId = 'all', activeSite = null, firewallRules = [], onRefreshAnalytics, onTriggerAutoBlock }) {
  const [rules, setRules] = useState([]);
  const [name, setName] = useState('');
  const [conditions, setConditions] = useState([{ field: 'ip', operator: 'contains', value: '' }]);
  const [logic, setLogic] = useState('AND');
  const [action, setAction] = useState('MONITOR');
  const [priority, setPriority] = useState(100);
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState(null);
  const [selectedTestRule, setSelectedTestRule] = useState(null);
  const [testSample, setTestSample] = useState(JSON.stringify({
    ip: '198.51.100.10',
    host: 'example.com',
    path: '/admin',
    method: 'GET',
    userAgent: 'Test-Agent',
    payload: '',
    statusCode: 200
  }, null, 2));
  const [testResult, setTestResult] = useState(null);

  const inputStyle = {
    width: '100%', minWidth: 0, height: 42, padding: '0 13px',
    borderRadius: 8, border: '1px solid rgba(34,211,238,0.22)',
    background: '#102832', color: '#e2f3f7', fontSize: 13,
    outline: 'none', colorScheme: 'dark', boxSizing: 'border-box',
  };

  const labelStyle = {
    display: 'block', fontSize: 10, fontWeight: 700,
    letterSpacing: 1, color: '#75b9c8', marginBottom: 7,
  };

  const loadRules = async () => {
    try {
      const data = await socApi.listCustomRules(activeSiteId);
      setRules(data.items || []);
    } catch (err) {
      setMessage(err.message || 'Unable to load custom rules');
    }
  };

  useEffect(() => {
    loadRules();
  }, [activeSiteId]);

  const totalCustomRules = rules.length;
  const activeCustomRules = rules.filter(
    rule => Number(rule.enabled) === 1
  ).length;
  const disabledCustomRules = totalCustomRules - activeCustomRules;

  const updateCondition = (index, key, val) => {
    setConditions(prev => prev.map((c, i) =>
      i === index ? { ...c, [key]: val } : c
    ));
  };

  const addCondition = () => {
    setConditions(prev => [...prev, {
      field: 'path', operator: 'contains', value: ''
    }]);
  };

  const removeCondition = (index) => {
    setConditions(prev => prev.filter((_, i) => i !== index));
  };

  const resetForm = () => {
    setName('');
    setConditions([{ field: 'ip', operator: 'contains', value: '' }]);
    setLogic('AND');
    setAction('MONITOR');
    setPriority(100);
    setEditingRuleId(null);
  };

  const getRuleConditions = (rule) => {
    return typeof rule.conditions_json === 'string'
      ? JSON.parse(rule.conditions_json)
      : rule.conditions_json;
  };

  const saveRule = async (e) => {
    e.preventDefault();

    if (!name.trim() || conditions.length === 0 ||
        conditions.some(c => !String(c.value ?? '').trim())) {
      setMessage('Rule name and all condition values are required.');
      return;
    }

    setLoading(true);
    try {
      const payload = {
        name: name.trim(),
        logic,
        action,
        priority: Number(priority),
        conditions,
      };

      if (editingRuleId) {
        await socApi.updateCustomRule(editingRuleId, payload);
        setMessage('Custom rule updated successfully.');
      } else {
        await socApi.createCustomRule({
          ...payload,
          siteId: activeSiteId === 'all' ? null : Number(activeSiteId),
        });
        setMessage('Custom rule created successfully.');
      }

      resetForm();
      setTestResult(null);
      await loadRules();
    } catch (err) {
      setMessage(err.message || 'Unable to save custom rule.');
    } finally {
      setLoading(false);
    }
  };

  const editCustomRule = (rule) => {
    try {
      setName(rule.name);
      setConditions(getRuleConditions(rule) || []);
      setLogic(rule.logic || 'AND');
      setAction(rule.action || 'MONITOR');
      setPriority(rule.priority || 100);
      setEditingRuleId(rule.id);
      setTestResult(null);
      setSelectedTestRule(null);
      setMessage(`Editing "${rule.name}".`);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      setMessage('Unable to load rule for editing.');
    }
  };

  const cancelEdit = () => {
    resetForm();
    setMessage('Edit cancelled.');
  };

  const selectRuleForTest = (rule) => {
    try {
      setConditions(getRuleConditions(rule) || []);
      setLogic(rule.logic || 'AND');
      setAction(rule.action || 'MONITOR');
      setSelectedTestRule(rule.id);
      setTestResult(null);
      setMessage(`Loaded "${rule.name}" for testing.`);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      setMessage('Unable to load rule for testing.');
    }
  };

    const testRule = async () => {
    try {
      if (!conditions.length || conditions.some(c => !String(c.value ?? '').trim())) {
        setTestResult(null);
        setMessage('Please enter a value for every rule condition before testing.');
        return;
      }

      const sample = JSON.parse(testSample);

      const result = await socApi.testCustomRule({
        conditions,
        logic,
        action,
        sample,
      });

      setTestResult(result);
      setMessage(result.message || 'Rule test completed.');
    } catch (err) {
      setTestResult(null);
      setMessage(err.message || 'Rule test failed. Check Sample JSON.');
    }
  };

  const toggleCustomRule = async (rule) => {
    try {
      await socApi.updateCustomRule(rule.id, { enabled: !rule.enabled });
      setMessage('Rule status updated.');
      await loadRules();
    } catch (err) {
      setMessage(err.message || 'Unable to update rule.');
    }
  };

  const deleteCustomRule = async (id) => {
    if (!window.confirm('Delete this custom rule?')) return;
    try {
      await socApi.deleteCustomRule(id);
      setMessage('Rule deleted.');
      if (editingRuleId === id) resetForm();
      if (selectedTestRule === id) setSelectedTestRule(null);
      await loadRules();
    } catch (err) {
      setMessage(err.message || 'Unable to delete rule.');
    }
  };

  const toggleRule = async (id) => {
    try {
      await socApi.toggleFirewallRule(id, activeSiteId);
      if (onRefreshAnalytics) await onRefreshAnalytics();
    } catch (err) {
      setMessage(err.message || 'Unable to toggle firewall rule.');
    }
  };

  const blockedFeed = feed.filter(f => f.status === 'BLOCKED');

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Firewall &amp; Auto-Remediation</h1>
          <p className="page-subtitle">
            3D Packet Inspection Layers - {activeSite ? activeSite.domain : 'All Sites'}
          </p>
        </div>
        <button type="button" className="btn-3d" onClick={onTriggerAutoBlock}>
          <Plus size={15} /> Test Firewall API Block
        </button>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Edge Firewall Inspection Planes">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 230 }}>
            <Scene3DWidget mode="firewall" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Graduated ML Threat Response</span>
            <span style={{ color: '#34d399' }}>
              {firewallRules.filter(r => r.enabled).length} RULES ACTIVE
            </span>
          </div>
        </Card3D>

        <Card3D title="Recent API Remediation Stream (MySQL)" disableTilt>
          <div className="feed-list">
            {blockedFeed.length === 0 ? (
              <div style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)' }}>
                No blocked IPs in MySQL yet.
              </div>
            ) : blockedFeed.slice(0, 5).map(row => (
              <div key={row.id} className="feed-row">
                <div className="feed-time-cell">
                  <span>{row.time}</span>
                  <span className="feed-node-dot" />
                </div>
                <div className="feed-target">
                  {row.ip} <span className="path">- {row.host}</span>
                </div>
                <div>{row.type}</div>
                <div style={{ textAlign: 'right' }}>
                  <span className="status-chip blocked">{row.status}</span>
                </div>
              </div>
            ))}
          </div>
        </Card3D>
      </div>

      <Card3D title={editingRuleId ? 'Edit Custom Firewall Rule' : 'Custom Rule Engine - ML Policy Signals'} disableTilt>
                <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit,minmax(160px,1fr))',
          gap: 12,
          padding: 16
        }}>
          <div className="stat-card">
            <span>Total Custom Rules</span>
            <h2>{totalCustomRules}</h2>
          </div>
          <div className="stat-card">
            <span>Active Custom Rules</span>
            <h2 style={{ color: '#34d399' }}>{activeCustomRules}</h2>
          </div>
          <div className="stat-card">
            <span>Disabled Custom Rules</span>
            <h2 style={{ color: '#f87171' }}>{disabledCustomRules}</h2>
          </div>
        </div>
        <form onSubmit={saveRule} style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit,minmax(190px,1fr))',
          gap: 14, padding: 16, background: 'rgba(8,25,35,0.45)',
          borderRadius: 10, margin: 12,
          border: '1px solid rgba(34,211,238,0.10)',
        }}>
          <div style={{ gridColumn: '1 / -1' }}>
            <label style={labelStyle}>RULE NAME</label>
            <input style={inputStyle} placeholder="Enter rule name" value={name} onChange={e => setName(e.target.value)} />
          </div>

          {conditions.map((condition, index) => (
            <div key={index} style={{
              gridColumn: '1 / -1', display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit,minmax(170px,1fr))',
              gap: 12, padding: 14,
              border: '1px solid rgba(34,211,238,0.18)',
              borderRadius: 9, background: 'rgba(16,40,50,0.45)',
            }}>
              <div>
                <label style={labelStyle}>CONDITION {index + 1} FIELD</label>
                <select style={inputStyle} value={condition.field} onChange={e => updateCondition(index, 'field', e.target.value)}>
                  {['ip','host','path','method','userAgent','payload','statusCode'].map(x => <option key={x} value={x}>{x}</option>)}
                </select>
              </div>

              <div>
                <label style={labelStyle}>OPERATOR</label>
                <select style={inputStyle} value={condition.operator} onChange={e => updateCondition(index, 'operator', e.target.value)}>
                  {['equals','contains','startsWith','endsWith'].map(x => <option key={x} value={x}>{x}</option>)}
                </select>
              </div>

              <div>
                <label style={labelStyle}>CONDITION VALUE</label>
                <input style={inputStyle} placeholder="Enter condition value" value={condition.value} onChange={e => updateCondition(index, 'value', e.target.value)} />
              </div>

              <div style={{ display: 'flex', alignItems: 'flex-end', gap: 8, flexWrap: 'wrap' }}>
                {index === conditions.length - 1 && (
                  <button type="button" className="btn-3d ghost" onClick={addCondition} style={{ height: 42 }}>
                    <Plus size={15} /> Add Condition
                  </button>
                )}
                <button type="button" className="btn-3d ghost" disabled={conditions.length === 1} onClick={() => removeCondition(index)} style={{ height: 42 }}>
                  <Trash2 size={14} /> Remove
                </button>
              </div>
            </div>
          ))}

          <div>
            <label style={labelStyle}>LOGIC</label>
            <select style={inputStyle} value={logic} onChange={e => setLogic(e.target.value)}>
              <option value="AND">AND</option>
              <option value="OR">OR</option>
            </select>
          </div>

          <div>
            <label style={labelStyle}>ACTION SIGNAL</label>
            <select style={inputStyle} value={action} onChange={e => setAction(e.target.value)}>
              {['ALLOW','MONITOR','CHALLENGE','BLOCK'].map(x => <option key={x}>{x}</option>)}
            </select>
          </div>

          <div>
            <label style={labelStyle}>PRIORITY</label>
            <input style={inputStyle} type="number" min="1" value={priority} onChange={e => setPriority(e.target.value)} />
          </div>

          <div style={{ display: 'flex', alignItems: 'flex-end', gap: 8 }}>
            <button className="btn-3d" type="submit" disabled={loading} style={{ width: '100%', height: 42, justifyContent: 'center' }}>
              <Plus size={15} /> {loading ? 'Saving...' : editingRuleId ? 'Update Rule' : 'Create Rule'}
            </button>
            {editingRuleId && (
              <button type="button" className="btn-3d ghost" onClick={cancelEdit} style={{ height: 42 }}>
                <X size={15} /> Cancel
              </button>
            )}
          </div>

          <div style={{ gridColumn: '1 / -1', marginTop: 12 }}>
            <label style={labelStyle}>TEST SAMPLE REQUEST (JSON)</label>
            <textarea
              value={testSample}
              onChange={e => setTestSample(e.target.value)}
              rows={7}
              style={{ ...inputStyle, height: 'auto', padding: 12, fontFamily: 'monospace', resize: 'vertical' }}
            />
            <button type="button" className="btn-3d ghost" onClick={testRule} style={{ marginTop: 10, height: 40 }}>
              Test Rule
            </button>

            {testResult && (
              <div style={{
                marginTop: 12, padding: 14, borderRadius: 8,
                background: '#102832', color: '#e2f3f7',
                border: '1px solid rgba(34,211,238,0.25)'
              }}>
                <strong>
                  Result: {testResult.matched ? 'MATCHED' : 'NOT MATCHED'}
                </strong>
                <p>Logic: {testResult.logic} | Action Signal: {testResult.action || 'None'}</p>
                {testResult.results?.map((r, i) => (
                  <p key={i}>
                    {r.field} {r.operator} "{r.expected}" — {r.matched ? 'PASS' : 'FAIL'}
                  </p>
                ))}
              </div>
            )}
          </div>
        </form>

        {message && (
          <p style={{ padding: '8px 16px', color: 'var(--text-secondary)', fontSize: 13 }}>
            {message}
          </p>
        )}

        <p style={{ padding: '0 16px', fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.6 }}>
          Custom rules identify request patterns and provide policy signals. Final Block, Challenge or Allow decision remains controlled by ML threat score and configured thresholds.
        </p>

        <div style={{ display: 'flex', justifyContent: 'flex-end', padding: 12 }}>
          <button type="button" className="btn-3d ghost" onClick={loadRules}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th><th>Rule Name</th><th>Logic</th>
                <th>Action Signal</th><th>Priority</th><th>Hits</th>
                <th>State</th><th>Test</th><th>Edit</th><th>Delete</th>
              </tr>
            </thead>
            <tbody>
              {rules.map(rule => (
                <tr key={rule.id}>
                  <td>{rule.id}</td>
                  <td>{rule.name}</td>
                  <td>{rule.logic}</td>
                  <td>{rule.action}</td>
                  <td>{rule.priority}</td>
                  <td>{rule.hits}</td>
                  <td>
                    <button type="button" className="btn-3d ghost" onClick={() => toggleCustomRule(rule)}>
                      <Power size={12} /> {rule.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </td>
                  <td>
                    <button type="button" className="btn-3d ghost" onClick={() => selectRuleForTest(rule)}>
                      Test
                    </button>
                  </td>
                  <td>
                    <button type="button" className="btn-3d ghost" onClick={() => editCustomRule(rule)}>
                      <Pencil size={13} /> Edit
                    </button>
                  </td>
                  <td>
                    <button type="button" className="btn-3d ghost" onClick={() => deleteCustomRule(rule.id)}>
                      <Trash2 size={13} />
                    </button>
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr><td colSpan={10} style={{ textAlign: 'center', padding: 20 }}>No custom rules found.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </Card3D>

      <Card3D title="Existing Firewall Rules (Live MySQL Hit Counts)" disableTilt>
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Rule ID</th><th>Policy Name</th><th>Target Scope</th>
                <th>Action</th><th>Blocked Hits</th><th>State</th>
              </tr>
            </thead>
            <tbody>
              {firewallRules.map(r => (
                <tr key={r.id}>
                  <td>{r.id}</td>
                  <td><Shield size={14} /> {r.name}</td>
                  <td>{r.scope}</td>
                  <td>{r.action}</td>
                  <td>{Number(r.hits || 0).toLocaleString()}</td>
                  <td>
                    <button type="button" className={r.enabled ? 'btn-3d' : 'btn-3d ghost'} onClick={() => toggleRule(r.id)}>
                      <Power size={12} /> {r.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </td>
                </tr>
              ))}
              {firewallRules.length === 0 && (
                <tr><td colSpan={6} style={{ textAlign: 'center', padding: 20 }}>Loading firewall rules...</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </Card3D>
    </div>
  );
}