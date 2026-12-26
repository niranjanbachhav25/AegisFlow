import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

export default function AdvancedGlobe3D({ height = 370, blockedIps = [] }) {
  const mountRef = useRef(null);
  const [hoveredIp, setHoveredIp] = useState(null);
  const [geoLocations, setGeoLocations] = useState({});

  const feedItems = Array.isArray(blockedIps) ? blockedIps : [];
  /*const feedItems = [
  ...(Array.isArray(blockedIps) ? blockedIps : []),
  { ip: '8.8.8.8', country: 'US', testOnly: true }
];*/

  const dataKey = JSON.stringify(feedItems);

  // Fetch actual IP geolocation
  useEffect(() => {
    let cancelled = false;

    const lookupLocations = async () => {
      const items = feedItems.slice(0, 10);

      for (const item of items) {
        const ip = item.ip || item.IP || item.source_ip;
        if (!ip || geoLocations[ip]) continue;

        try {
          const response = await fetch(
            `https://ipwho.is/${encodeURIComponent(ip)}`
          );

          const result = await response.json();

          if (
            !cancelled &&
            result.success &&
            Number.isFinite(result.latitude) &&
            Number.isFinite(result.longitude)
          ) {
            setGeoLocations(prev => ({
              ...prev,
              [ip]: {
                lat: result.latitude,
                lon: result.longitude,
                country: result.country,
                countryCode: result.country_code,
                city: result.city
              }
            }));
          }
        } catch (error) {
          console.error('IP geolocation failed:', ip, error);
        }
      }
    };

    lookupLocations();

    return () => {
      cancelled = true;
    };
  }, [dataKey]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const scene = new THREE.Scene();

    const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 1000);
    camera.position.z = 3.2;

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true
    });

    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    container.appendChild(renderer.domElement);

    const group = new THREE.Group();
    scene.add(group);

    // Earth Texture
    const textureLoader = new THREE.TextureLoader();
    const earthTexture = textureLoader.load('/textures/earth.png');

    const earth = new THREE.Mesh(
      new THREE.SphereGeometry(1, 64, 64),
      new THREE.MeshPhongMaterial({
        map: earthTexture,
        shininess: 25
      })
    );

    group.add(earth);

    // Blue Atmosphere
    const atmosphere = new THREE.Mesh(
      new THREE.SphereGeometry(1.045, 64, 64),
      new THREE.MeshBasicMaterial({
        color: 0x168cff,
        transparent: true,
        opacity: 0.18,
        side: THREE.BackSide
      })
    );

    group.add(atmosphere);

    // Lighting
    scene.add(new THREE.AmbientLight(0xffffff, 1.5));

    const light = new THREE.DirectionalLight(0xffffff, 2);
    light.position.set(4, 3, 5);
    scene.add(light);

    // Stars
    const starGeometry = new THREE.BufferGeometry();
    const starPositions = [];

    for (let i = 0; i < 1200; i++) {
      starPositions.push(
        (Math.random() - 0.5) * 30,
        (Math.random() - 0.5) * 30,
        (Math.random() - 0.5) * 30
      );
    }

    starGeometry.setAttribute(
      'position',
      new THREE.Float32BufferAttribute(starPositions, 3)
    );

    const stars = new THREE.Points(
      starGeometry,
      new THREE.PointsMaterial({
        color: 0xffffff,
        size: 0.018
      })
    );

    scene.add(stars);

    // India Server Location
    const targetLocation = [78, 22];

    // Country fallback coordinates
    const countryOrigins = {
      US: [-74, 40],
      CN: [116, 39],
      DE: [13, 52],
      RU: [37, 55],
      BR: [-46, -23],
      IN: [77, 28],
      UK: [-2, 54],
      FR: [2, 48]
    };

    // Demo Attacks
    const demoAttacks = [
      { ip: '192.168.1.10', country: 'US' },
      { ip: '103.25.10.20', country: 'CN' },
      { ip: '45.80.20.10', country: 'DE' },
      { ip: '185.10.20.30', country: 'RU' },
      { ip: '177.50.10.20', country: 'BR' }
    ];

    const isDemo = feedItems.length === 0;

    const attackData = isDemo
      ? demoAttacks
      : feedItems.slice(0, 10);

    // Prepare Attack Locations
    const attacks = attackData.map((item, index) => {
      const ip = item.ip || item.IP || item.source_ip || `Demo-${index + 1}`;
      const geo = geoLocations[ip];

      const country = String(
        geo?.countryCode ||
        item.country ||
        item.country_code ||
        ''
      ).toUpperCase();

      const origin = geo
        ? [geo.lon, geo.lat]
        : countryOrigins[country] || [0, 0];

      return {
        from: origin,
        to: targetLocation,
        ip,
        city: geo?.city || '',
        country: geo?.country || item.country || country || 'Unknown',
        isGeoVerified: Boolean(geo),
        isDemo
      };
    });

    // Latitude Longitude to 3D Position
    function getPoint(lon, lat, radius = 1.025) {
      const phi = (90 - lat) * Math.PI / 180;
      const theta = (lon + 180) * Math.PI / 180;

      return new THREE.Vector3(
        -radius * Math.sin(phi) * Math.cos(theta),
        radius * Math.cos(phi),
        radius * Math.sin(phi) * Math.sin(theta)
      );
    }

    const packetObjects = [];
    const attackMarkers = [];

    // Attack Markers and Arcs
    attacks.forEach((attack, index) => {
      const start = getPoint(...attack.from);
      const end = getPoint(...attack.to);

      const middle = start.clone().add(end).multiplyScalar(0.5);
      middle.normalize().multiplyScalar(1.45);

      const curve = new THREE.QuadraticBezierCurve3(
        start,
        middle,
        end
      );

      const points = curve.getPoints(80);
      const geometry = new THREE.BufferGeometry().setFromPoints(points);

      const material = new THREE.LineBasicMaterial({
        color: index % 2 ? 0x00eaff : 0x8b5cf6,
        transparent: true,
        opacity: 0.9
      });

      group.add(new THREE.Line(geometry, material));

      // Red Attack Marker
      const marker = new THREE.Mesh(
        new THREE.SphereGeometry(0.045, 24, 24),
        new THREE.MeshBasicMaterial({
          color: 0xff1744
        })
      );

      marker.position.copy(start);
      marker.userData = {
        ip: attack.ip,
        country: attack.country,
        city: attack.city,
        isDemo: attack.isDemo,
        isGeoVerified: attack.isGeoVerified
      };

      group.add(marker);
      attackMarkers.push(marker);

      // India Server Marker
      const serverMarker = new THREE.Mesh(
        new THREE.SphereGeometry(0.025, 16, 16),
        new THREE.MeshBasicMaterial({
          color: 0x00ffae
        })
      );

      serverMarker.position.copy(end);
      group.add(serverMarker);

      // Moving Attack Packet
      const packet = new THREE.Mesh(
        new THREE.SphereGeometry(0.018, 12, 12),
        new THREE.MeshBasicMaterial({
          color: 0xffffff
        })
      );

      group.add(packet);

      packetObjects.push({
        packet,
        curve,
        offset: index * 0.2
      });
    });

    // Mouse Interaction
    const raycaster = new THREE.Raycaster();
    const mouse = new THREE.Vector2();

    let dragging = false;
    let previousX = 0;
    let previousY = 0;
    let animationId;

    const onPointerDown = (event) => {
      dragging = true;
      previousX = event.clientX;
      previousY = event.clientY;
      container.style.cursor = 'grabbing';

      renderer.domElement.setPointerCapture(event.pointerId);
    };

    const onPointerMove = (event) => {
      if (dragging) {
        group.rotation.y += (event.clientX - previousX) * 0.006;
        group.rotation.x += (event.clientY - previousY) * 0.006;

        previousX = event.clientX;
        previousY = event.clientY;
        return;
      }

      const rect = renderer.domElement.getBoundingClientRect();

      mouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      mouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;

      raycaster.setFromCamera(mouse, camera);

      const intersects = raycaster.intersectObjects(attackMarkers, false);

      const marker = intersects.length > 0
        ? intersects[0].object
        : null;

      const ip = marker ? marker.userData.ip : null;

      setHoveredIp(current => current === ip ? current : ip);
      container.style.cursor = marker ? 'pointer' : 'grab';
    };

    const onPointerUp = () => {
      dragging = false;
      container.style.cursor = 'grab';
    };

    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('pointerup', onPointerUp);
    renderer.domElement.addEventListener('pointercancel', onPointerUp);

    // Responsive Resize
    const resize = () => {
      const width = container.clientWidth;
      const actualHeight = container.clientHeight || height;

      if (!width || !actualHeight) return;

      camera.aspect = width / actualHeight;
      camera.updateProjectionMatrix();

      renderer.setSize(width, actualHeight);
    };

    const observer = new ResizeObserver(resize);
    observer.observe(container);
    resize();

    // Continuous Earth Rotation and Animation
    const clock = new THREE.Clock();

    const animate = () => {
      animationId = requestAnimationFrame(animate);

      const time = clock.getElapsedTime();

      if (!dragging) {
        group.rotation.y += 0.003;
      }

      packetObjects.forEach(({ packet, curve, offset }) => {
        const progress = (time * 0.18 + offset) % 1;
        packet.position.copy(curve.getPoint(progress));
      });

      renderer.render(scene, camera);
    };

    animate();

    // Cleanup
    return () => {
      cancelAnimationFrame(animationId);
      observer.disconnect();

      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('pointercancel', onPointerUp);

      earthTexture.dispose();

      scene.traverse((object) => {
        if (object.geometry) {
          object.geometry.dispose();
        }

        if (object.material) {
          if (Array.isArray(object.material)) {
            object.material.forEach(material => material.dispose());
          } else {
            object.material.dispose();
          }
        }
      });

      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [height, dataKey, geoLocations]);

  // Tooltip
  const hoveredMarker = hoveredIp
    ? attackDataForTooltip(blockedIps, hoveredIp)
    : null;

  return (
    <div
      ref={mountRef}
      style={{
        width: '100%',
        height,
        minHeight: 255,
        overflow: 'hidden',
        cursor: 'grab',
        position: 'relative'
      }}
    >
      {hoveredIp && (
        <div
          style={{
            position: 'absolute',
            top: '15px',
            left: '50%',
            transform: 'translateX(-50%)',
            background: 'rgba(10, 20, 45, 0.95)',
            color: '#ffffff',
            padding: '10px 18px',
            borderRadius: '8px',
            border: '1px solid #00eaff',
            fontSize: '13px',
            fontWeight: '600',
            zIndex: 10,
            pointerEvents: 'none',
            boxShadow: '0 0 15px rgba(0,234,255,0.3)'
          }}
        >
          <div>{hoveredIp}</div>
          <div style={{ fontSize: '11px', marginTop: '4px', color: '#22e6f5' }}>
            {hoveredMarker?.isDemo
              ? 'DEMO / SIMULATED IP'
              : geoLocations[hoveredIp]
                ? `${geoLocations[hoveredIp].city || ''} ${geoLocations[hoveredIp].country || ''} · Approximate Location`
                : 'Location unavailable'}
          </div>
        </div>
      )}
    </div>
  );
}

function attackDataForTooltip(blockedIps, ip) {
  const items = Array.isArray(blockedIps) ? blockedIps : [];
  const found = items.find(item =>
    (item.ip || item.IP || item.source_ip) === ip
  );

  return {
    isDemo: !found
  };
}

/*function attackDataForTooltip(blockedIps, ip) {
  if (ip === '8.8.8.8') {
    return { isDemo: false };
  }

  const items = Array.isArray(blockedIps) ? blockedIps : [];
  const found = items.find(item =>
    (item.ip || item.IP || item.source_ip) === ip
  );

  return { isDemo: !found };
}*/