import React, { useState } from 'react';
import { Lock, User, KeyRound, Eye, EyeOff, ShieldAlert, ArrowRight } from 'lucide-react';
import Card3D from './Card3D';
import Scene3DWidget from './Scene3DWidget';

export default function AdminLogin3D({ onLogin, dbOnline }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await onLogin(username.trim(), password);
    } catch (err) {
      setError(err.message || 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  const fillDefaults = () => {
    setUsername('admin');
    setPassword('Admin@123');
    setError('');
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Admin Panel Authentication</h1>
          <p className="page-subtitle">
            Restricted SOC Governance &amp; SQLite IP Blocklist Control — Sign in to continue
          </p>
        </div>
        <span className={`delta-pill ${dbOnline ? 'up' : 'amber'}`}>
          <Lock size={12} /> {dbOnline ? 'SQLite Auth Active' : 'Local Auth Mode'}
        </span>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(280px, 1fr) minmax(340px, 460px)',
          gap: 20,
          alignItems: 'center',
          maxWidth: 960,
          margin: '16px auto 0',
        }}
      >
        <Card3D title="3D Security Clearance Vault">
          <Scene3DWidget mode="shield" height={280} />
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', textAlign: 'center', marginTop: 6 }}>
            Salted <code style={{ color: '#22e6f5' }}>scrypt</code> credential verification &amp; 12h session tokens
          </div>
        </Card3D>

        <Card3D title="SOC Admin Sign In" disableTilt>
          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 10,
                padding: '10px 12px',
                borderRadius: 10,
                background: 'rgba(34, 230, 245, 0.08)',
                border: '1px solid rgba(34, 230, 245, 0.22)',
                fontSize: 12,
                color: 'var(--text-secondary)',
              }}
            >
              <ShieldAlert size={18} color="#22e6f5" style={{ flexShrink: 0 }} />
              <span>Enter administrator username and password to manage blocked IPs and whitelist rules.</span>
            </div>

            {error && (
              <div
                style={{
                  padding: '9px 12px',
                  borderRadius: 9,
                  background: 'rgba(239, 68, 68, 0.16)',
                  border: '1px solid rgba(239, 68, 68, 0.45)',
                  color: '#fca5a5',
                  fontSize: 12.5,
                }}
              >
                {error}
              </div>
            )}

            <label style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5 }}>
              <span style={{ color: 'var(--text-secondary)' }}>Admin Username</span>
              <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                <User
                  size={15}
                  color="#587882"
                  style={{ position: 'absolute', left: 11, pointerEvents: 'none' }}
                />
                <input
                  type="text"
                  required
                  autoComplete="username"
                  placeholder="Enter username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  style={{
                    width: '100%',
                    background: 'rgba(6, 20, 26, 0.92)',
                    border: '1px solid rgba(56, 189, 208, 0.28)',
                    borderRadius: 9,
                    padding: '10px 12px 10px 36px',
                    color: '#eef8fa',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 13,
                    outline: 'none',
                  }}
                />
              </div>
            </label>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5 }}>
              <span style={{ color: 'var(--text-secondary)' }}>Password</span>
              <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                <KeyRound
                  size={15}
                  color="#587882"
                  style={{ position: 'absolute', left: 11, pointerEvents: 'none' }}
                />
                <input
                  type={showPass ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  placeholder="Enter password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  style={{
                    width: '100%',
                    background: 'rgba(6, 20, 26, 0.92)',
                    border: '1px solid rgba(56, 189, 208, 0.28)',
                    borderRadius: 9,
                    padding: '10px 38px 10px 36px',
                    color: '#eef8fa',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 13,
                    outline: 'none',
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowPass((s) => !s)}
                  style={{
                    position: 'absolute',
                    right: 10,
                    background: 'none',
                    border: 'none',
                    color: '#8aaab3',
                    cursor: 'pointer',
                    padding: 4,
                  }}
                  title={showPass ? 'Hide password' : 'Show password'}
                >
                  {showPass ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </label>

            <button
              type="submit"
              className="btn-3d"
              disabled={loading}
              style={{ justifyContent: 'center', padding: '10px 16px', marginTop: 4 }}
            >
              <Lock size={14} />
              {loading ? 'Verifying Credentials...' : 'Unlock Admin Panel'}
              <ArrowRight size={14} />
            </button>

            <div
              className="ml-mini-tile"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                fontSize: 11.5,
              }}
            >
              <div style={{ color: 'var(--text-secondary)' }}>
                Default Admin: <code style={{ color: '#22e6f5' }}>admin</code> /{' '}
                <code style={{ color: '#22e6f5' }}>Admin@123</code>
              </div>
              <button
                type="button"
                className="btn-3d ghost"
                style={{ padding: '4px 9px', fontSize: 11 }}
                onClick={fillDefaults}
              >
                Auto-fill
              </button>
            </div>
          </form>
        </Card3D>
      </div>
    </div>
  );
}
