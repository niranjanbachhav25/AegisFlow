import React, { useEffect, useRef } from 'react';

export default function Background3D() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let animId;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const mouse = { x: width / 2, y: height / 2 };

    const particles = Array.from({ length: 58 }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      z: Math.random() * 1.5 + 0.4,
      vx: (Math.random() - 0.5) * 0.3,
      vy: (Math.random() - 0.5) * 0.3,
      r: Math.random() * 1.8 + 0.6,
    }));

    const onResize = () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    const onMove = (e) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    };

    window.addEventListener('resize', onResize);
    window.addEventListener('mousemove', onMove);

    const draw = () => {
      ctx.clearRect(0, 0, width, height);

      // Subtle 3D perspective floor grid at bottom
      ctx.save();
      ctx.strokeStyle = 'rgba(34, 230, 245, 0.05)';
      ctx.lineWidth = 1;
      const horizonY = height * 0.68;
      const vanishX = width * 0.5 + (mouse.x - width * 0.5) * 0.04;

      for (let i = -10; i <= 10; i++) {
        ctx.beginPath();
        ctx.moveTo(vanishX + i * 28, horizonY);
        ctx.lineTo(vanishX + i * 240, height);
        ctx.stroke();
      }
      for (let row = 0; row < 8; row++) {
        const t = Math.pow(row / 8, 1.8);
        const y = horizonY + t * (height - horizonY);
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }
      ctx.restore();

      // Floating depth particles
      const pxOffset = (mouse.x - width * 0.5) * 0.015;
      const pyOffset = (mouse.y - height * 0.5) * 0.015;

      for (const p of particles) {
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0) p.x = width;
        if (p.x > width) p.x = 0;
        if (p.y < 0) p.y = height;
        if (p.y > height) p.y = 0;

        const sx = p.x - pxOffset * p.z;
        const sy = p.y - pyOffset * p.z;

        ctx.beginPath();
        ctx.arc(sx, sy, p.r * p.z, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(34, 230, 245, ${0.18 * p.z})`;
        ctx.fill();
      }

      animId = requestAnimationFrame(draw);
    };

    draw();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('mousemove', onMove);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 1,
        pointerEvents: 'none',
      }}
    />
  );
}
