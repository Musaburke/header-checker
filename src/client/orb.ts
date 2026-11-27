// The hero: a clay orb on a moon plain, wrapped in one ribbon per graded header. Each ribbon runs as far
// round as that header scored, so a missing header is a gap you can see. Loaded with import() after the
// page has painted; it pauses offscreen or in a hidden tab, and draws one still frame for reduced motion.

import {
  AmbientLight,
  Color,
  DirectionalLight,
  Fog,
  Group,
  Mesh,
  MeshBasicMaterial,
  MeshStandardMaterial,
  PerspectiveCamera,
  PlaneGeometry,
  SphereGeometry,
  Scene,
  TorusGeometry,
  WebGLRenderer,
  type BufferGeometry,
} from "three";

export interface Band {
  /** 0 to 1: how much of this header's points it kept. */
  score: number;
}

export interface Orb {
  setBands(bands: Band[]): void;
  /** Spin the bands round, then settle. Called when a scan starts. */
  stir(): void;
}

const BG = 0x0a0b0d;
const CLAY = 0xe6e7e9;
const GHOST = 0x8a9097;

// Cheap smooth noise: a few crossed sines. Enough for clay lumps and a rolling plain, no lookup tables.
function lumps(x: number, y: number, z: number): number {
  return Math.sin(x * 3.1 + y * 1.7) * Math.sin(y * 2.3 - z * 2.9) * Math.sin(z * 2.7 + x * 1.3);
}

function displace(geo: BufferGeometry, amount: (x: number, y: number, z: number) => number, axis: "radial" | "y"): void {
  const p = geo.attributes.position;
  for (let i = 0; i < p.count; i++) {
    const x = p.getX(i), y = p.getY(i), z = p.getZ(i);
    const d = amount(x, y, z);
    if (axis === "y") p.setY(i, y + d);
    else {
      const len = Math.hypot(x, y, z) || 1;
      const s = 1 + d / len;
      p.setXYZ(i, x * s, y * s, z * s);
    }
  }
  geo.computeVertexNormals();
}

// A fixed scatter of craters so the plain looks the same on every visit.
const CRATERS = [
  [-6, -4, 1.6], [4.5, -6, 2.2], [-2.5, -9, 1.2], [8, -11, 2.8], [-9, -12, 2.4], [1.5, -3, 0.8], [-4.5, -1.5, 0.9], [6.5, -2.5, 1.1],
] as const;

function ground(): Mesh {
  const geo = new PlaneGeometry(44, 26, 150, 90);
  geo.rotateX(-Math.PI / 2);
  displace(
    geo,
    (x, _y, z) => {
      let d = lumps(x * 0.18, 0, z * 0.18) * 0.55 + lumps(x * 0.9, 1, z * 0.9) * 0.08;
      for (const [cx, cz, r] of CRATERS) {
        const t = Math.hypot(x - cx, z - cz) / r;
        if (t < 1) d -= (1 - t * t) * 0.35 * r * 0.4;
        else if (t < 1.35) d += (1.35 - t) * 0.22 * r * 0.4;
      }
      return d;
    },
    "y",
  );
  const mesh = new Mesh(geo, new MeshStandardMaterial({ color: 0x8b8f95, roughness: 1, metalness: 0 }));
  mesh.position.set(0, -1.75, -6);
  return mesh;
}

// Ribbon tilts, chosen by hand so the bands cross the orb at varied angles without bunching.
const TILTS = [
  [0.25, 0.1], [1.2, 0.4], [-0.6, 0.9], [0.9, -0.7], [-1.1, -0.2], [0.4, 1.3],
  [-0.3, -1.1], [1.45, -0.1], [-0.85, 0.5], [0.7, 0.75], [-1.35, 1], [0.05, -0.45],
];

export function mountOrb(canvas: HTMLCanvasElement, still: () => boolean): Orb {
  const renderer = new WebGLRenderer({ canvas, antialias: true, alpha: false, powerPreference: "low-power" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
  renderer.setClearColor(BG);

  const scene = new Scene();
  scene.background = new Color(BG);
  scene.fog = new Fog(BG, 9, 24);

  const camera = new PerspectiveCamera(32, 1, 0.1, 60);

  const key = new DirectionalLight(0xffffff, 2.6);
  key.position.set(-4, 5, 4);
  const rim = new DirectionalLight(0x9feaf2, 0.9);
  rim.position.set(5, 1.5, -4);
  scene.add(key, rim, new AmbientLight(0xb8c4d0, 0.22));

  scene.add(ground());

  const orb = new Group();
  orb.position.set(0, 0.55, 0);
  scene.add(orb);

  // Indexed, so the lumps get smooth shared normals rather than facets.
  const clayGeo = new SphereGeometry(1.05, 160, 120);
  displace(clayGeo, (x, y, z) => lumps(x * 2.2, y * 2.2, z * 2.2) * 0.035 + lumps(x * 7, y * 7, z * 7) * 0.008, "radial");
  orb.add(new Mesh(clayGeo, new MeshStandardMaterial({ color: CLAY, roughness: 0.82, metalness: 0 })));

  const clay = new MeshStandardMaterial({ color: CLAY, roughness: 0.6, metalness: 0 });
  const ghost = new MeshBasicMaterial({ color: GHOST, transparent: true, opacity: 0.16, depthWrite: false });

  interface Ring {
    pivot: Group;
    speed: number;
  }
  let rings: Ring[] = [];

  function ribbon(radius: number, arc: number, flat: number, mat: MeshStandardMaterial | MeshBasicMaterial, tube: number): Mesh {
    const geo = new TorusGeometry(radius, tube, 10, Math.max(8, Math.round(140 * (arc / (Math.PI * 2)))), arc);
    geo.scale(1, 1, flat);
    return new Mesh(geo, mat);
  }

  function clearRings(): void {
    for (const r of rings) {
      r.pivot.traverse((o) => {
        if (o instanceof Mesh) o.geometry.dispose();
      });
      orb.remove(r.pivot);
    }
    rings = [];
  }

  function setBands(bands: Band[]): void {
    clearRings();
    bands.forEach((b, i) => {
      const [tx, ty] = TILTS[i % TILTS.length];
      const pivot = new Group();
      pivot.rotation.set(tx, ty, i * 0.9);
      const radius = 1.24 + (i % 4) * 0.09;
      const score = Math.max(0, Math.min(1, b.score));
      // The faint full ring shows where the band would be; the solid part is what the header kept.
      pivot.add(ribbon(radius, Math.PI * 2, 0.2, ghost, 0.008));
      if (score > 0.02) pivot.add(ribbon(radius, Math.PI * 2 * score, 0.22, clay, 0.045));
      orb.add(pivot);
      rings.push({ pivot, speed: (i % 2 ? -1 : 1) * (0.05 + (i % 5) * 0.018) });
    });
    draw();
  }

  function fit(): void {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // Narrow screens pull the camera back so the whole orb and its bands stay in frame.
    // The orb sits in the upper part of the hero; the type takes the lower part over the plain.
    const z = camera.aspect < 1 ? 10 + (1 - camera.aspect) * 9 : 14;
    camera.position.set(0, 1, z);
    camera.lookAt(0, camera.aspect < 1 ? -1.9 : -1.4, 0);
    camera.updateProjectionMatrix();
    draw();
  }

  function draw(): void {
    renderer.render(scene, camera);
  }

  let visible = true;
  let raf = 0;
  let last = 0;
  let boost = 0;

  function frame(t: number): void {
    raf = 0;
    const dt = Math.min(0.05, last ? (t - last) / 1000 : 0);
    last = t;
    boost = Math.max(0, boost - dt * 0.9);
    const k = 1 + boost * 10;
    orb.rotation.y += dt * 0.08 * k;
    for (const r of rings) r.pivot.rotation.z += dt * r.speed * k;
    draw();
    loop();
  }

  function loop(): void {
    if (raf || !visible || document.hidden || still()) {
      last = 0;
      return;
    }
    raf = requestAnimationFrame(frame);
  }

  new ResizeObserver(fit).observe(canvas);
  new IntersectionObserver((e) => {
    visible = e[0]?.isIntersecting ?? true;
    loop();
  }).observe(canvas);
  document.addEventListener("visibilitychange", loop);
  matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change", () => (still() ? draw() : loop()));

  fit();
  loop();

  return {
    setBands,
    stir() {
      if (still()) return;
      boost = 1;
      loop();
    },
  };
}
