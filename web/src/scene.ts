import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';

export type PacketVerdict = 'ALLOW' | 'DENY';

interface ActivePacket {
  mesh: THREE.Mesh;
  start: THREE.Vector3;
  progress: number;
  speed: number;
  verdict: PacketVerdict;
  deflectDir: THREE.Vector3;
}

export interface NetworkSceneController {
  emitPacket(verdict: PacketVerdict, label: string): void;
  setShieldAlert(alertLevel: 'hardened' | 'drift' | 'block'): void;
  dispose(): void;
}

export function initDefenseSphereScene(
  container: HTMLElement,
  tooltipEl: HTMLElement,
  hudEl: HTMLElement,
  onMotionChange?: (reduced: boolean) => void
): NetworkSceneController {
  const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  let reducedMotion = motionQuery.matches;

  const handleMotionChange = (e: MediaQueryListEvent): void => {
    reducedMotion = e.matches;
    onMotionChange?.(reducedMotion);
  };
  motionQuery.addEventListener('change', handleMotionChange);
  onMotionChange?.(reducedMotion);

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  } catch {
    container.innerHTML =
      '<div style="padding:24px;color:#94a3b8;font-family:monospace;">WebGL unavailable in this environment. Network policy workbench remains fully functional.</div>';
    return {
      emitPacket: () => undefined,
      setShieldAlert: () => undefined,
      dispose: () => motionQuery.removeEventListener('change', handleMotionChange)
    };
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(container.clientWidth || 640, container.clientHeight || 420);
  container.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(
    45,
    (container.clientWidth || 640) / (container.clientHeight || 420),
    0.1,
    100
  );
  camera.position.set(0, 3.6, 7.2);

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  controls.dampingFactor = 0.06;
  controls.minDistance = 4;
  controls.maxDistance = 13;
  controls.enablePan = false;

  scene.add(new THREE.AmbientLight(0x94a3b8, 0.8));
  const coreLight = new THREE.PointLight(0x2dd4bf, 24, 25);
  coreLight.position.set(3, 4, 4);
  scene.add(coreLight);

  const rootGroup = new THREE.Group();
  scene.add(rootGroup);

  // Protected Service Mesh Core
  const coreMesh = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.92, 2),
    new THREE.MeshStandardMaterial({
      color: 0x0f766e,
      emissive: 0x2dd4bf,
      emissiveIntensity: 0.45,
      roughness: 0.25,
      metalness: 0.7
    })
  );
  rootGroup.add(coreMesh);

  // eBPF XDP Outer Defense Barrier Sphere
  const barrierMat = new THREE.MeshBasicMaterial({
    color: 0x2dd4bf,
    wireframe: true,
    transparent: true,
    opacity: 0.34
  });
  const barrierSphere = new THREE.Mesh(new THREE.IcosahedronGeometry(2.35, 2), barrierMat);
  rootGroup.add(barrierSphere);

  // Inspectable defense barrier rings
  const ringDefs = [
    { name: 'eBPF / XDP Hook Layer', radius: 2.65, tiltX: Math.PI / 2.6, tiltY: 0.2, color: 0x2dd4bf },
    { name: 'Zero-Trust CIDR & Tag Gate', radius: 3.0, tiltX: -Math.PI / 3.2, tiltY: 0.5, color: 0x38bdf8 },
    { name: 'CIS Kernel Hardening Shield', radius: 3.35, tiltX: 0.35, tiltY: Math.PI / 3, color: 0x34d399 }
  ];

  const inspectTargets: THREE.Mesh[] = [];
  const ringLabels = new Map<THREE.Object3D, string>();
  const ringMeshes: THREE.Mesh[] = [];

  for (const def of ringDefs) {
    const mat = new THREE.MeshBasicMaterial({
      color: def.color,
      transparent: true,
      opacity: 0.5
    });
    const mesh = new THREE.Mesh(new THREE.TorusGeometry(def.radius, 0.032, 12, 96), mat);
    mesh.rotation.x = def.tiltX;
    mesh.rotation.y = def.tiltY;
    rootGroup.add(mesh);
    ringMeshes.push(mesh);
    inspectTargets.push(mesh);
    ringLabels.set(mesh, def.name);
  }

  // Impact shockwave ring on packet block
  const shockMat = new THREE.MeshBasicMaterial({
    color: 0xf43f5e,
    transparent: true,
    opacity: 0,
    side: THREE.DoubleSide
  });
  const shockRing = new THREE.Mesh(new THREE.RingGeometry(0.18, 0.34, 32), shockMat);
  rootGroup.add(shockRing);

  let shockAge = 1;
  const activePackets: ActivePacket[] = [];
  const packetGeo = new THREE.SphereGeometry(0.11, 12, 12);

  function spawnPacket(verdict: PacketVerdict): void {
    const theta = Math.random() * Math.PI * 2;
    const phi = Math.acos(2 * Math.random() - 1);
    const radius = 4.9;
    const start = new THREE.Vector3(
      radius * Math.sin(phi) * Math.cos(theta),
      radius * Math.cos(phi) * 0.7,
      radius * Math.sin(phi) * Math.sin(theta)
    );
    const mat = new THREE.MeshBasicMaterial({
      color: verdict === 'ALLOW' ? 0x34d399 : 0xf43f5e
    });
    const mesh = new THREE.Mesh(packetGeo, mat);
    mesh.position.copy(start);
    rootGroup.add(mesh);

    const deflectDir = start.clone().normalize().add(
      new THREE.Vector3((Math.random() - 0.5) * 0.8, (Math.random() - 0.5) * 0.8, (Math.random() - 0.5) * 0.8)
    ).normalize();

    activePackets.push({
      mesh,
      start,
      progress: 0,
      speed: verdict === 'ALLOW' ? 1.15 : 1.4,
      verdict,
      deflectDir
    });
  }

  // Hover raycasting
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2(-99, -99);
  let hoveredRing: THREE.Mesh | null = null;

  const onPointerMove = (ev: PointerEvent): void => {
    const rect = renderer.domElement.getBoundingClientRect();
    pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(inspectTargets, false);
    if (hits.length > 0) {
      hoveredRing = hits[0].object as THREE.Mesh;
      const label = ringLabels.get(hoveredRing) || 'Defense Barrier';
      tooltipEl.hidden = false;
      tooltipEl.textContent = label;
      tooltipEl.style.left = `${Math.min(ev.clientX - rect.left + 12, rect.width - 200)}px`;
      tooltipEl.style.top = `${Math.max(ev.clientY - rect.top - 28, 8)}px`;
    } else {
      hoveredRing = null;
      tooltipEl.hidden = true;
    }
  };

  const onPointerLeave = (): void => {
    hoveredRing = null;
    tooltipEl.hidden = true;
  };

  renderer.domElement.addEventListener('pointermove', onPointerMove);
  renderer.domElement.addEventListener('pointerleave', onPointerLeave);

  const resizeObserver = new ResizeObserver(() => {
    const w = container.clientWidth || 640;
    const h = container.clientHeight || 420;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  });
  resizeObserver.observe(container);

  let rafId = 0;
  let lastTime = performance.now();
  let ambientTimer = 0;

  const animate = (now: number): void => {
    rafId = requestAnimationFrame(animate);
    const dt = Math.min((now - lastTime) / 1000, 0.05);
    lastTime = now;

    if (!reducedMotion) {
      barrierSphere.rotation.y += dt * 0.16;
      coreMesh.rotation.y -= dt * 0.35;
      ringMeshes[0].rotation.z += dt * 0.25;
      ringMeshes[1].rotation.z -= dt * 0.2;
      ringMeshes[2].rotation.z += dt * 0.15;

      ambientTimer += dt;
      if (ambientTimer > 0.85 && activePackets.length < 14) {
        ambientTimer = 0;
        spawnPacket(Math.random() > 0.35 ? 'ALLOW' : 'DENY');
      }
    }

    for (const ring of ringMeshes) {
      const mat = ring.material as THREE.MeshBasicMaterial;
      mat.opacity = ring === hoveredRing ? 0.95 : 0.48;
    }

    // Update packet trajectories
    for (let i = activePackets.length - 1; i >= 0; i--) {
      const pkt = activePackets[i];
      pkt.progress += dt * (reducedMotion ? 3.5 : pkt.speed);

      if (pkt.verdict === 'ALLOW') {
        if (pkt.progress >= 1) {
          rootGroup.remove(pkt.mesh);
          pkt.mesh.geometry.dispose();
          (pkt.mesh.material as THREE.Material).dispose();
          activePackets.splice(i, 1);
          continue;
        }
        pkt.mesh.position.lerpVectors(pkt.start, new THREE.Vector3(0, 0, 0), pkt.progress);
      } else {
        // Intercepted at eBPF barrier radius (~2.35 / 4.9 = 0.52)
        if (pkt.progress < 0.52) {
          const t = pkt.progress / 0.52;
          const barrierPoint = pkt.start.clone().normalize().multiplyScalar(2.35);
          pkt.mesh.position.lerpVectors(pkt.start, barrierPoint, t);
        } else if (pkt.progress < 1.05) {
          if (pkt.progress - dt * pkt.speed < 0.52) {
            const hitPos = pkt.start.clone().normalize().multiplyScalar(2.35);
            shockRing.position.copy(hitPos);
            shockRing.lookAt(hitPos.clone().multiplyScalar(2));
            shockAge = 0;
          }
          const t = (pkt.progress - 0.52) / 0.53;
          const barrierPoint = pkt.start.clone().normalize().multiplyScalar(2.35);
          const bounceEnd = barrierPoint.clone().add(pkt.deflectDir.clone().multiplyScalar(2.4));
          pkt.mesh.position.lerpVectors(barrierPoint, bounceEnd, t);
          (pkt.mesh.material as THREE.MeshBasicMaterial).opacity = 1 - t;
        } else {
          rootGroup.remove(pkt.mesh);
          pkt.mesh.geometry.dispose();
          (pkt.mesh.material as THREE.Material).dispose();
          activePackets.splice(i, 1);
          continue;
        }
      }
    }

    if (shockAge < 1) {
      shockAge = Math.min(1, shockAge + dt * 2.2);
      shockRing.scale.setScalar(1 + shockAge * 3.4);
      shockMat.opacity = (1 - shockAge) * 0.85;
    } else {
      shockMat.opacity = 0;
    }

    controls.update();
    renderer.render(scene, camera);
  };

  rafId = requestAnimationFrame(animate);

  return {
    emitPacket(verdict: PacketVerdict, label: string): void {
      spawnPacket(verdict);
      if (verdict === 'DENY') {
        barrierMat.color.setHex(0xf43f5e);
        hudEl.textContent = `BLOCKED: ${label}`;
      } else {
        barrierMat.color.setHex(0x2dd4bf);
        hudEl.textContent = `ALLOWED: ${label}`;
      }
    },
    setShieldAlert(alertLevel: 'hardened' | 'drift' | 'block'): void {
      if (alertLevel === 'hardened') {
        coreLight.color.setHex(0x2dd4bf);
        barrierMat.color.setHex(0x2dd4bf);
        hudEl.textContent = 'SHIELD: CIS HARDENED';
      } else if (alertLevel === 'drift') {
        coreLight.color.setHex(0xf59e0b);
        barrierMat.color.setHex(0xf59e0b);
        hudEl.textContent = 'ALERT: CONFIG DRIFT DETECTED';
      } else {
        coreLight.color.setHex(0xf43f5e);
        barrierMat.color.setHex(0xf43f5e);
        hudEl.textContent = 'ALERT: POLICY BLOCK';
      }
    },
    dispose(): void {
      cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      motionQuery.removeEventListener('change', handleMotionChange);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      packetGeo.dispose();
      controls.dispose();
      renderer.dispose();
    }
  };
}
