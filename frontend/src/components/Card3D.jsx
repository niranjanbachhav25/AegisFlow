import React from 'react';
import { Maximize2 } from 'lucide-react';

// Clean 3D glass SOC panel; stays steady on hover while only interactive controls animate
export default function Card3D({
  title,
  onExpand,
  headerRight,
  children,
  className = '',
  style = {},
}) {
  return (
    <div className={`card-3d-wrapper ${className}`} style={style}>
      <div className="card-3d" style={{ height: '100%' }}>
        <div className="card-3d-content" style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
          {(title || onExpand || headerRight) && (
            <div className="card-header">
              {title ? <h3 className="card-title">{title}</h3> : <span />}
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {headerRight}
                {onExpand && (
                  <button
                    type="button"
                    className="card-expand-btn"
                    onClick={onExpand}
                    title={`Inspect ${title || 'panel'}`}
                  >
                    <Maximize2 size={12} />
                  </button>
                )}
              </div>
            </div>
          )}
          {children}
        </div>
      </div>
    </div>
  );
}
