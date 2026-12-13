// v3 effects: 3D threat core (Three.js, lazy), reveals, tilt, count-ups, radar.
// Everything is optional: if WebGL or the CDN is unavailable the page falls back to a CSS radar.
const root = document.documentElement;
const reduceMQ = window.matchMedia('(prefers-reduced-motion: reduce)');
const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
const fxOn = () => root.dataset.fx !== 'off';
const $ = (s, c = document) => c.querySelector(s);
const $$ = (s, c = document) => [...c.querySelectorAll(s)];
const THREE_URL = 'https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.module.js';

// Shared state fed by DOM observers, read by the 3D loop
const S = { scanning: false, tone: 'idle', risk: 0, shakeUntil: 0 };

function countUp(el, ms = 1100) {
    if (!el || !fxOn() || reduceMQ.matches || el.dataset.counted) return;
    el.dataset.counted = '1';
    const txt = el.textContent.trim();
    if (/\bin\b/.test(txt)) return;
    const m = txt.match(/^(\D*)([\d.]+)(.*)$/);
    if (!m) return;
    const [, pre, numStr, suf] = m;
    const target = parseFloat(numStr);
    const dec = (numStr.split('.')[1] || '').length;
    const t0 = performance.now();
    (function step(now) {
        const p = Math.min(1, (now - t0) / ms);
        const e = 1 - Math.pow(1 - p, 3);
        el.textContent = pre + (target * e).toFixed(dec) + suf;
        if (p < 1) requestAnimationFrame(step);
    })(t0);
}

function setupReveal() {
    const els = $$('.module-head, .cell, .console, .foot .wrap > div');
    els.forEach((el) => {
        const idx = el.parentElement ? [...el.parentElement.children].indexOf(el) : 0;
        el.classList.add('fx-reveal');
        el.style.setProperty('--d', Math.min(idx, 6) * 70 + 'ms');
    });
    if (!('IntersectionObserver' in window)) { els.forEach((e) => e.classList.add('in', 'done')); return; }
    const io = new IntersectionObserver((entries) => entries.forEach((en) => {
        if (!en.isIntersecting) return;
        const el = en.target;
        io.unobserve(el);
        el.classList.add('in');
        const settle = (ev) => { if (ev.propertyName === 'transform') { el.classList.add('done'); el.removeEventListener('transitionend', settle); } };
        el.addEventListener('transitionend', settle);
        setTimeout(() => el.classList.add('done'), 1500);
        if (el.classList.contains('readout')) countUp($('b', el));
    }), { threshold: 0.12 });
    els.forEach((e) => io.observe(e));
}

function setupTilt() {
    if (!finePointer) return;
    $$('.cell').forEach((el) => {
        el.addEventListener('pointermove', (e) => {
            if (!fxOn() || !el.classList.contains('done')) return;
            const r = el.getBoundingClientRect();
            const px = (e.clientX - r.left) / r.width;
            const py = (e.clientY - r.top) / r.height;
            el.style.setProperty('--rx', ((0.5 - py) * 7).toFixed(2) + 'deg');
            el.style.setProperty('--ry', ((px - 0.5) * 9).toFixed(2) + 'deg');
            el.style.setProperty('--mx', (px * 100).toFixed(1) + '%');
            el.style.setProperty('--my', (py * 100).toFixed(1) + '%');
        }, { passive: true });
        el.addEventListener('pointerleave', () => { el.style.setProperty('--rx', '0deg'); el.style.setProperty('--ry', '0deg'); });
    });
}

function decorateLoading() {
    const box = $('#loading');
    if (!box || $('.radar', box)) return;
    const r = document.createElement('div');
    r.className = 'radar';
    r.setAttribute('aria-hidden', 'true');
    box.prepend(r);
}

function watchState() {
    const loading = $('#loading');
    if (loading) new MutationObserver(() => { S.scanning = !loading.classList.contains('hidden'); })
        .observe(loading, { attributes: true, attributeFilter: ['class'] });

    const result = $('#result');
    if (!result) return;
    new MutationObserver(() => {
        const m = result.className.match(/tone-(\w+)/);
        S.tone = m ? m[1] : 'idle';
        const num = $('.r-score .num', result);
        S.risk = num ? parseInt(num.textContent, 10) || 0 : 30;
        if (S.tone === 'danger') S.shakeUntil = performance.now() + 700;
        $$('.segbar span.on', result).forEach((s, i) => s.style.setProperty('--i', i));
        $$('.log li', result).forEach((li, i) => li.style.setProperty('--i', i));
        if (num) countUp(num, 900);
    }).observe(result, { childList: true });
}

async function init3d(host) {
    if (reduceMQ.matches || window.innerWidth < 600) return false;
    let THREE;
    try { THREE = await import(THREE_URL); } catch (_) { return false; }
    const canvas = document.createElement('canvas');
    canvas.setAttribute('aria-hidden', 'true');
    let renderer;
    try { renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true, powerPreference: 'low-power' }); } catch (_) { return false; }
    host.appendChild(canvas);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, 1, 0.1, 50);
    camera.position.z = 7;

    const COLORS = { idle: 0xFCEE0A, scan: 0x35D6FF, ok: 0x2BFF88, warn: 0xFF9F1A, danger: 0xFF3355 };
    const cur = new THREE.Color(COLORS.idle);
    const tgt = new THREE.Color(COLORS.idle);

    const pivot = new THREE.Group();
    const spin = new THREE.Group();
    pivot.add(spin);
    scene.add(pivot);

    const core = new THREE.Mesh(new THREE.IcosahedronGeometry(1.5, 1), new THREE.MeshBasicMaterial({ color: COLORS.idle, wireframe: true, transparent: true, opacity: 0.85 }));
    const inner = new THREE.Mesh(new THREE.OctahedronGeometry(0.8, 0), new THREE.MeshBasicMaterial({ color: COLORS.scan, wireframe: true, transparent: true, opacity: 0.55 }));
    const ring1 = new THREE.Mesh(new THREE.TorusGeometry(2.3, 0.012, 8, 160), new THREE.MeshBasicMaterial({ color: COLORS.idle, transparent: true, opacity: 0.8 }));
    ring1.rotation.x = Math.PI / 2.2;
    const ring2 = new THREE.Mesh(new THREE.TorusGeometry(2.7, 0.008, 8, 160), new THREE.MeshBasicMaterial({ color: COLORS.scan, transparent: true, opacity: 0.4 }));
    ring2.rotation.y = Math.PI / 3;

    const N = 520;
    const pos = new Float32Array(N * 3);
    for (let i = 0; i < N; i++) {
        const r = 2.6 + Math.random() * 1.0;
        const th = Math.random() * Math.PI * 2;
        const ph = Math.acos(2 * Math.random() - 1);
        pos[i * 3] = r * Math.sin(ph) * Math.cos(th);
        pos[i * 3 + 1] = r * Math.sin(ph) * Math.sin(th);
        pos[i * 3 + 2] = r * Math.cos(ph);
    }
    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    const points = new THREE.Points(pGeo, new THREE.PointsMaterial({ color: COLORS.idle, size: 0.035, transparent: true, opacity: 0.75 }));
    spin.add(core, inner, ring1, ring2, points);

    const attr = core.geometry.attributes.position;
    const orig = Float32Array.from(attr.array);

    function resize() {
        const w = host.clientWidth || 400;
        const h = host.clientHeight || w;
        renderer.setSize(w, h, false);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
    }
    new ResizeObserver(resize).observe(host);
    resize();

    let mx = 0, my = 0;
    window.addEventListener('pointermove', (e) => { mx = (e.clientX / window.innerWidth - 0.5) * 2; my = (e.clientY / window.innerHeight - 0.5) * 2; }, { passive: true });

    let t = 0, amp = 0.03, last = performance.now(), running = false, visible = true;
    function frame(now) {
        if (!running) return;
        requestAnimationFrame(frame);
        const dt = Math.min(0.05, (now - last) / 1000);
        last = now;
        t += dt;

        const mode = S.scanning ? 'scan' : S.tone;
        tgt.set(COLORS[mode] ?? COLORS.idle);
        cur.lerp(tgt, 0.06);
        core.material.color.copy(cur);
        ring1.material.color.copy(cur);
        points.material.color.copy(cur);

        const ampTarget = S.scanning ? 0.1 : (S.tone === 'idle' ? 0.03 : 0.04 + (S.risk / 100) * 0.3);
        amp += (ampTarget - amp) * 0.05;
        for (let i = 0; i < attr.count; i++) {
            const x = orig[i * 3], y = orig[i * 3 + 1], z = orig[i * 3 + 2];
            const f = 1 + (amp * Math.sin(t * 3 + x * 5 + y * 7 + z * 9)) / 1.5;
            attr.array[i * 3] = x * f; attr.array[i * 3 + 1] = y * f; attr.array[i * 3 + 2] = z * f;
        }
        attr.needsUpdate = true;

        const boost = S.scanning ? 1.2 : 0;
        spin.rotation.y += dt * (0.25 + boost);
        core.rotation.x += dt * 0.12;
        inner.rotation.y -= dt * (0.5 + boost);
        inner.rotation.x += dt * 0.3;
        ring1.rotation.z += dt * 0.5;
        ring2.rotation.x += dt * 0.35;
        points.rotation.y -= dt * (0.08 + boost * 0.5);
        ring1.scale.setScalar(1 + (S.scanning ? 0.12 * Math.sin(t * 9) : 0));

        pivot.rotation.y += (mx * 0.35 - pivot.rotation.y) * 0.04;
        pivot.rotation.x += (my * 0.25 - pivot.rotation.x) * 0.04;
        if (now < S.shakeUntil) pivot.position.set((Math.random() - 0.5) * 0.08, (Math.random() - 0.5) * 0.08, 0);
        else pivot.position.lerp(new THREE.Vector3(), 0.2);

        renderer.render(scene, camera);
    }
    const start = () => { if (running || !visible || document.hidden || !fxOn()) return; running = true; last = performance.now(); requestAnimationFrame(frame); };
    const stop = () => { running = false; };

    if ('IntersectionObserver' in window) new IntersectionObserver((es) => { visible = es[0].isIntersecting; visible ? start() : stop(); }).observe(host);
    document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
    new MutationObserver(() => (fxOn() ? start() : stop())).observe(root, { attributes: true, attributeFilter: ['data-fx'] });
    start();
    return true;
}

function main() {
    setupReveal();
    setupTilt();
    decorateLoading();
    watchState();

    const wrap = $('.hero .wrap');
    if (!wrap) return;
    const host = document.createElement('div');
    host.className = 'hero3d';
    host.setAttribute('aria-hidden', 'true');
    wrap.prepend(host);
    init3d(host).then((ok) => {
        if (!ok) host.innerHTML = '<div class="radar big"></div>';
    }).catch(() => { host.innerHTML = '<div class="radar big"></div>'; });
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', main);
else main();
