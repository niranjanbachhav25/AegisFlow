import React, { useEffect, useRef } from 'react';
import * as THREE from 'three';

/**
 * Interactive 3D WebGL scene tailored for every subpage in the menu so the entire
 * website feels deeply 3D with hover-reactive camera & smooth object animations.
 */
export default function Scene3DWidget({ mode = 'shield', height = 250 }) {
  const containerRef = useRef(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const fallbackHeight = typeof height === 'number' ? height : 240;
    const width = el.clientWidth || 440;
    const h = el.clientHeight || fallbackHeight;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / h, 0.1, 100);
    camera.position.set(0, 0.6, 5.2);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setSize(width, h);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    el.innerHTML = '';
    el.appendChild(renderer.domElement);

    const root = new THREE.Group();
    scene.add(root);

    const cyanWire = new THREE.MeshBasicMaterial({
      color: 0x22e6f5,
      wireframe: true,
      transparent: true,
      opacity: 0.48,
    });
    const emeraldWire = new THREE.MeshBasicMaterial({
      color: 0x10b981,
      wireframe: true,
      transparent: true,
      opacity: 0.42,
    });

    const updaters = [];

    if (mode === 'threats' || mode === 'shield') {
      // Rotating 3D Layered Cyber Shield / Octahedron Core + Orbiting Threat Rings
      const core = new THREE.Mesh(new THREE.OctahedronGeometry(1.25, 1), cyanWire);
      const inner = new THREE.Mesh(
        new THREE.OctahedronGeometry(0.75, 0),
        new THREE.MeshBasicMaterial({ color: 0xf59e0b, wireframe: true, transparent: true, opacity: 0.6 })
      );
      const ring1 = new THREE.Mesh(
        new THREE.TorusGeometry(1.75, 0.02, 12, 72),
        new THREE.MeshBasicMaterial({ color: 0x22e6f5, transparent: true, opacity: 0.55 })
      );
      const ring2 = new THREE.Mesh(
        new THREE.TorusGeometry(2.0, 0.015, 12, 72),
        new THREE.MeshBasicMaterial({ color: 0xef4444, transparent: true, opacity: 0.45 })
      );
      ring1.rotation.x = 1.1;
      ring2.rotation.y = 0.8;
      root.add(core, inner, ring1, ring2);
      updaters.push((t) => {
        core.rotation.y = t * 0.55;
        inner.rotation.y = -t * 0.9;
        inner.rotation.x = t * 0.4;
        ring1.rotation.z = t * 0.5;
        ring2.rotation.x = t * 0.45;
      });
    } else if (mode === 'firewall') {
      // 3D Stacked Firewall Gate Planes & Blocked Packet Cubes
      for (let i = -1; i <= 1; i++) {
        const wall = new THREE.Mesh(
          new THREE.PlaneGeometry(2.8, 1.8, 8, 6),
          i === 0 ? emeraldWire : cyanWire
        );
        wall.position.z = i * 0.75;
        root.add(wall);
      }
      const packets = [];
      for (let p = 0; p < 10; p++) {
        const box = new THREE.Mesh(
          new THREE.BoxGeometry(0.14, 0.14, 0.14),
          new THREE.MeshBasicMaterial({ color: p % 3 === 0 ? 0xef4444 : 0x22e6f5 })
        );
        box.userData = { speed: 0.6 + (p % 4) * 0.25, offset: p * 0.6, y: ((p % 5) - 2) * 0.3 };
        root.add(box);
        packets.push(box);
      }
      root.rotation.y = -0.45;
      updaters.push((t) => {
        packets.forEach((b) => {
          const cycle = ((t * b.userData.speed + b.userData.offset) % 3.2) - 1.6;
          b.position.set(0, b.userData.y, cycle > 0 ? 0.1 : cycle);
          b.rotation.x = t * 2;
          b.rotation.y = t * 2;
        });
      });
    } else if (mode === 'ml') {
      // 3D Neural / Decision Tree Lattice Cube
      const points = [];
      const nodes = new THREE.Group();
      for (let x = -1; x <= 1; x++) {
        for (let y = -1; y <= 1; y++) {
          for (let z = -1; z <= 1; z++) {
            points.push(new THREE.Vector3(x * 0.9, y * 0.9, z * 0.9));
            const s = new THREE.Mesh(
              new THREE.SphereGeometry(0.065, 10, 10),
              new THREE.MeshBasicMaterial({
                color: x === 1 ? 0x10b981 : x === 0 ? 0x22e6f5 : 0xf59e0b,
              })
            );
            s.position.set(x * 0.9, y * 0.9, z * 0.9);
            nodes.add(s);
          }
        }
      }
      const lineGeo = new THREE.BufferGeometry();
      const segs = [];
      for (let i = 0; i < points.length; i++) {
        for (let j = i + 1; j < points.length; j++) {
          if (points[i].distanceTo(points[j]) <= 1.05) {
            segs.push(points[i].x, points[i].y, points[i].z, points[j].x, points[j].y, points[j].z);
          }
        }
      }
      lineGeo.setAttribute('position', new THREE.Float32BufferAttribute(segs, 3));
      const lines = new THREE.LineSegments(
        lineGeo,
        new THREE.LineBasicMaterial({ color: 0x22e6f5, transparent: true, opacity: 0.35 })
      );
      root.add(nodes, lines);
      updaters.push((t) => {
        root.rotation.y = t * 0.42;
        root.rotation.x = Math.sin(t * 0.4) * 0.25;
      });
    } else if (mode === 'traffic') {
      // 3D Animated Volumetric Wave Terrain (Nginx HTTP/S Traffic)
      const planeGeo = new THREE.PlaneGeometry(4.4, 3.0, 26, 18);
      const mesh = new THREE.Mesh(planeGeo, cyanWire);
      mesh.rotation.x = -1.05;
      root.add(mesh);
      const basePos = planeGeo.attributes.position.array.slice();
      updaters.push((t) => {
        const pos = planeGeo.attributes.position;
        for (let i = 0; i < pos.count; i++) {
          const bx = basePos[i * 3];
          const by = basePos[i * 3 + 1];
          const z = Math.sin(bx * 1.6 + t * 2.1) * 0.32 + Math.cos(by * 1.8 - t * 1.7) * 0.24;
          pos.setZ(i, z);
        }
        pos.needsUpdate = true;
      });
    } else {
      // 3D Connected Torus Knot / Workflow Topology (Sources, Reports, Automation, Settings)
      const knot = new THREE.Mesh(new THREE.TorusKnotGeometry(1.05, 0.28, 96, 14), cyanWire);
      const outer = new THREE.Mesh(new THREE.IcosahedronGeometry(1.85, 1), emeraldWire);
      root.add(knot, outer);
      updaters.push((t) => {
        knot.rotation.y = t * 0.48;
        knot.rotation.x = t * 0.25;
        outer.rotation.y = -t * 0.22;
      });
    }

    let mouseX = 0;
    let mouseY = 0;
    const onMove = (e) => {
      const rect = el.getBoundingClientRect();
      mouseX = ((e.clientX - rect.left) / rect.width - 0.5) * 0.8;
      mouseY = ((e.clientY - rect.top) / rect.height - 0.5) * 0.6;
    };
    el.addEventListener('pointermove', onMove);

    const onResize = () => {
      if (!el) return;
      const w = el.clientWidth || 440;
      const ch = el.clientHeight || fallbackHeight;
      camera.aspect = w / ch;
      camera.updateProjectionMatrix();
      renderer.setSize(w, ch);
    };
    const ro = new ResizeObserver(onResize);
    ro.observe(el);

    const clock = new THREE.Clock();
    let animId;
    const animate = () => {
      animId = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();
      updaters.forEach((fn) => fn(t));
      camera.position.x += (mouseX - camera.position.x) * 0.07;
      camera.position.y += (0.6 - mouseY - camera.position.y) * 0.07;
      camera.lookAt(0, 0, 0);
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      el.removeEventListener('pointermove', onMove);
      ro.disconnect();
      renderer.dispose();
    };
  }, [mode, height]);

  return (
    <div
      ref={containerRef}
      style={{
        width: '100%',
        height,
        position: 'relative',
      }}
    />
  );
}
