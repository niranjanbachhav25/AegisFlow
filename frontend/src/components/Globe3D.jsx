import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

function latLonToVec3(lat, lon, radius) {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -(radius * Math.sin(phi) * Math.cos(theta)),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  );
}

// Approximate continent bounding polygons / elliptical blobs so the globe shows recognizable continents
const CONTINENT_BLOBS = [
  // North America
  { lat: 48, lon: -105, rx: 24, ry: 18 },
  { lat: 36, lon: -95, rx: 18, ry: 12 },
  { lat: 23, lon: -102, rx: 9, ry: 8 },
  { lat: 62, lon: -135, rx: 18, ry: 8 },
  // South America
  { lat: -8, lon: -60, rx: 14, ry: 14 },
  { lat: -24, lon: -62, rx: 10, ry: 14 },
  { lat: -42, lon: -68, rx: 6, ry: 10 },
  // Europe
  { lat: 50, lon: 14, rx: 16, ry: 10 },
  { lat: 61, lon: 18, rx: 12, ry: 8 },
  // Africa
  { lat: 18, lon: 14, rx: 20, ry: 13 },
  { lat: 0, lon: 22, rx: 12, ry: 12 },
  { lat: -18, lon: 24, rx: 10, ry: 12 },
  // Asia
  { lat: 56, lon: 75, rx: 38, ry: 16 },
  { lat: 36, lon: 102, rx: 26, ry: 15 },
  { lat: 22, lon: 78, rx: 10, ry: 11 },
  { lat: 14, lon: 102, rx: 9, ry: 9 },
  // Australia
  { lat: -25, lon: 134, rx: 13, ry: 9 },
  // Greenland
  { lat: 73, lon: -42, rx: 10, ry: 7 },
];

function isLand(lat, lon) {
  for (const b of CONTINENT_BLOBS) {
    const dx = (lon - b.lon) / b.rx;
    const dy = (lat - b.lat) / b.ry;
    const d = dx * dx + dy * dy;
    const jitter = Math.sin(lat * 0.35 + lon * 0.25) * 0.22 + Math.cos(lon * 0.4 - lat * 0.3) * 0.16;
    if (d + jitter < 1.0) return true;
  }
  return false;
}

const ATTACK_ARCS = [
  { from: [50.1, 8.6], to: [37.7, -122.4], color: 0x22e6f5 }, // Frankfurt -> SF
  { from: [52.3, 4.9], to: [40.7, -74.0], color: 0x34d399 },  // Amsterdam -> NYC
  { from: [55.7, 37.6], to: [51.5, -0.1], color: 0xf59e0b },  // Moscow -> London
  { from: [1.3, 103.8], to: [35.6, 139.6], color: 0x22e6f5 }, // Singapore -> Tokyo
  { from: [-23.5, -46.6], to: [38.9, -77.0], color: 0x22e6f5 }, // Sao Paulo -> DC
];

export default function Globe3D({ height = 370, activeThreatPulse = 0 }) {
  const mountRef = useRef(null);
  const [isHovered, setIsHovered] = useState(false);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const fallbackHeight = typeof height === 'number' ? height : 320;
    const width = container.clientWidth || 500;
    const h = container.clientHeight || fallbackHeight;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, width / h, 0.1, 1000);
    camera.position.z = 5.1;

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setSize(width, h);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    const globeGroup = new THREE.Group();
    scene.add(globeGroup);

    // Inner dark glowing sphere core
    const coreGeo = new THREE.SphereGeometry(1.52, 48, 48);
    const coreMat = new THREE.MeshBasicMaterial({
      color: 0x051a22,
      transparent: true,
      opacity: 0.72,
    });
    globeGroup.add(new THREE.Mesh(coreGeo, coreMat));

    // Atmospheric halo ring
    const haloGeo = new THREE.SphereGeometry(1.68, 40, 40);
    const haloMat = new THREE.MeshBasicMaterial({
      color: 0x22e6f5,
      transparent: true,
      opacity: 0.08,
      side: THREE.BackSide,
    });
    globeGroup.add(new THREE.Mesh(haloGeo, haloMat));

    // Point-cloud globe dots
    const dotPositions = [];
    const dotColors = [];
    const radius = 1.56;
    const totalPoints = 4600;
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));

    for (let i = 0; i < totalPoints; i++) {
      const y = 1 - (i / (totalPoints - 1)) * 2;
      const r = Math.sqrt(1 - y * y);
      const theta = goldenAngle * i;
      const x = Math.cos(theta) * r;
      const z = Math.sin(theta) * r;

      const lat = Math.asin(y) * (180 / Math.PI);
      const lon = Math.atan2(z, x) * (180 / Math.PI);
      const land = isLand(lat, lon);

      if (land || i % 7 === 0) {
        dotPositions.push(x * radius, y * radius, z * radius);
        if (land) {
          dotColors.push(0.28, 0.94, 0.98);
        } else {
          dotColors.push(0.06, 0.35, 0.42);
        }
      }
    }

    const dotGeo = new THREE.BufferGeometry();
    dotGeo.setAttribute('position', new THREE.Float32BufferAttribute(dotPositions, 3));
    dotGeo.setAttribute('color', new THREE.Float32BufferAttribute(dotColors, 3));
    const dotMat = new THREE.PointsMaterial({
      size: 0.036,
      vertexColors: true,
      transparent: true,
      opacity: 0.95,
      blending: THREE.AdditiveBlending,
    });
    globeGroup.add(new THREE.Points(dotGeo, dotMat));

    // Outer Polygonal Constellation Mesh (as seen in screenshot)
    const icoGeo = new THREE.IcosahedronGeometry(2.08, 1);
    const wireGeo = new THREE.WireframeGeometry(icoGeo);
    const wireMat = new THREE.LineBasicMaterial({
      color: 0x22e6f5,
      transparent: true,
      opacity: 0.28,
    });
    const outerMesh = new THREE.LineSegments(wireGeo, wireMat);
    globeGroup.add(outerMesh);

    // Outer constellation glowing nodes
    const icoPos = icoGeo.attributes.position;
    const seen = new Set();
    const nodePositions = [];
    for (let i = 0; i < icoPos.count; i++) {
      const key = `${icoPos.getX(i).toFixed(2)},${icoPos.getY(i).toFixed(2)},${icoPos.getZ(i).toFixed(2)}`;
      if (!seen.has(key)) {
        seen.add(key);
        nodePositions.push(icoPos.getX(i), icoPos.getY(i), icoPos.getZ(i));
      }
    }
    const nodeGeo = new THREE.BufferGeometry();
    nodeGeo.setAttribute('position', new THREE.Float32BufferAttribute(nodePositions, 3));
    const nodeMat = new THREE.PointsMaterial({
      color: 0x7ffdf4,
      size: 0.075,
      transparent: true,
      opacity: 0.9,
      blending: THREE.AdditiveBlending,
    });
    globeGroup.add(new THREE.Points(nodeGeo, nodeMat));

    // Animated Threat Attack Arcs & Moving Packets
    const packetTrackers = [];
    ATTACK_ARCS.forEach((arc, idx) => {
      const start = latLonToVec3(arc.from[0], arc.from[1], 1.58);
      const end = latLonToVec3(arc.to[0], arc.to[1], 1.58);
      const mid = start.clone().add(end).multiplyScalar(0.5).normalize().multiplyScalar(2.15);

      const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
      const points = curve.getPoints(44);
      const arcGeo = new THREE.BufferGeometry().setFromPoints(points);
      const arcMat = new THREE.LineBasicMaterial({
        color: arc.color,
        transparent: true,
        opacity: 0.45,
      });
      globeGroup.add(new THREE.Line(arcGeo, arcMat));

      const packetGeo = new THREE.SphereGeometry(0.036, 10, 10);
      const packetMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
      const packet = new THREE.Mesh(packetGeo, packetMat);
      globeGroup.add(packet);
      packetTrackers.push({ curve, packet, offset: idx * 0.21 });
    });

    // Ambient Starfield
    const starPos = [];
    for (let i = 0; i < 240; i++) {
      starPos.push((Math.random() - 0.5) * 14, (Math.random() - 0.5) * 10, (Math.random() - 0.5) * 8 - 2);
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.Float32BufferAttribute(starPos, 3));
    const starMat = new THREE.PointsMaterial({
      color: 0x8be9f5,
      size: 0.028,
      transparent: true,
      opacity: 0.45,
    });
    scene.add(new THREE.Points(starGeo, starMat));

    // Rotate initially so Americas/Atlantic are prominently centered like screenshot
    globeGroup.rotation.y = -1.1;
    globeGroup.rotation.x = 0.24;

    let isDragging = false;
    let prevX = 0;
    let prevY = 0;
    let targetRotX = 0.24;
    let targetRotY = -1.1;

    const onPointerDown = (e) => {
      isDragging = true;
      prevX = e.clientX;
      prevY = e.clientY;
    };
    const onPointerMove = (e) => {
      const rect = container.getBoundingClientRect();
      const nx = (e.clientX - rect.left) / rect.width - 0.5;
      const ny = (e.clientY - rect.top) / rect.height - 0.5;
      if (isDragging) {
        const dx = e.clientX - prevX;
        const dy = e.clientY - prevY;
        targetRotY += dx * 0.008;
        targetRotX = Math.max(-0.9, Math.min(0.9, targetRotX + dy * 0.006));
        prevX = e.clientX;
        prevY = e.clientY;
      } else {
        targetRotX = 0.24 + ny * 0.22;
        globeGroup.position.x = nx * 0.14;
        globeGroup.position.y = -ny * 0.12;
      }
    };
    const onPointerUp = () => {
      isDragging = false;
    };

    const dom = renderer.domElement;
    dom.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', onPointerUp);

    const onResize = () => {
      if (!container) return;
      const w = container.clientWidth || 500;
      const ch = container.clientHeight || fallbackHeight;
      camera.aspect = w / ch;
      camera.updateProjectionMatrix();
      renderer.setSize(w, ch);
    };
    window.addEventListener('resize', onResize);
    const ro = new ResizeObserver(onResize);
    ro.observe(container);

    const clock = new THREE.Clock();
    let animId;

    const animate = () => {
      animId = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();

      if (!isDragging) {
        targetRotY += 0.0022;
      }
      globeGroup.rotation.y += (targetRotY - globeGroup.rotation.y) * 0.08;
      globeGroup.rotation.x += (targetRotX - globeGroup.rotation.x) * 0.08;
      outerMesh.rotation.y = -t * 0.06;

      packetTrackers.forEach(({ curve, packet, offset }) => {
        const progress = (t * 0.38 + offset) % 1;
        packet.position.copy(curve.getPoint(progress));
      });

      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      dom.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('resize', onResize);
      ro.disconnect();
      renderer.dispose();
    };
  }, [height, activeThreatPulse]);

  return (
    <div
      style={{
        position: 'relative',
        width: '100%',
        height,
        cursor: isHovered ? 'grab' : 'default',
      }}
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
    >
      <div
        ref={mountRef}
        style={{ width: '100%', height: '100%' }}
        title="Drag to rotate 3D threat globe"
      />
      <div
        style={{
          position: 'absolute',
          top: 8,
          right: 12,
          fontSize: 10.5,
          color: 'rgba(138, 170, 179, 0.75)',
          background: 'rgba(6, 20, 26, 0.6)',
          border: '1px solid rgba(34, 230, 245, 0.18)',
          padding: '3px 8px',
          borderRadius: 999,
          pointerEvents: 'none',
        }}
      >
        Interactive 3D • Drag to Orbit
      </div>
    </div>
  );
}
