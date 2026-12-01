import React, { useRef, useState } from 'react';
import { Maximize2 } from 'lucide-react';

export default function Card3D({
  title,
  onExpand,
  headerRight,
  children,
  className = '',
  style = {},
  tiltStrength = 7,
  disableTilt = false,
}) {
  const cardRef = useRef(null);
  const [transform, setTransform] = useState('rotateX(0deg) rotateY(0deg) translateZ(0px)');

  const handleMouseMove = (e) => {
    if (disableTilt || !cardRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const px = x / rect.width;
    const py = y / rect.height;
    const rotateY = (px - 0.5) * tiltStrength * 2;
    const rotateX = (0.5 - py) * tiltStrength * 2;

    cardRef.current.style.setProperty('--mouse-x', `${x}px`);
    cardRef.current.style.setProperty('--mouse-y', `${y}px`);
    setTransform(`rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) translateZ(8px)`);
  };

  const handleMouseLeave = () => {
    setTransform('rotateX(0deg) rotateY(0deg) translateZ(0px)');
  };

  return (
    <div className={`card-3d-wrapper ${className}`} style={style}>
      <div
        ref={cardRef}
        className="card-3d"
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        style={{ transform, height: '100%' }}
      >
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
