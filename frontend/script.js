// PhishGuard v3 console: scan flow, history, status, effects toggle
window.API_URL = ['localhost', '127.0.0.1'].includes(window.location.hostname)
    ? 'http://localhost:8000'
    : 'https://phishing-link-scanner-1.onrender.com';

const root = document.documentElement;
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Effects toggle (scanlines, sweep, glitch). Off by default if the OS asks for reduced motion.
const fxBtn = document.querySelector('.fx-toggle');
function setFx(on) {
    root.dataset.fx = on ? 'on' : 'off';
    localStorage.setItem('fx', on ? 'on' : 'off');
    if (fxBtn) { fxBtn.textContent = `FX ${on ? 'ON' : 'OFF'}`; fxBtn.setAttribute('aria-pressed', String(on)); }
}
const savedFx = localStorage.getItem('fx');
setFx(savedFx ? savedFx === 'on' : !window.matchMedia('(prefers-reduced-motion: reduce)').matches);
if (fxBtn) fxBtn.addEventListener('click', () => setFx(root.dataset.fx === 'off'));

// Engine status from the real health endpoint
async function checkEngine() {
    const sys = document.querySelector('.sys');
    const label = document.getElementById('engineState');
    if (!sys || !label) return;
    const set = (state, text) => { sys.dataset.state = state; label.textContent = text; };
    set('waking', 'CONNECTING');
    const timer = setTimeout(() => set('waking', 'WAKING UP'), 3000);
    try {
        const ctrl = new AbortController();
        const abort = setTimeout(() => ctrl.abort(), 70000);
        const res = await fetch(`${window.API_URL}/api/health`, { signal: ctrl.signal });
        clearTimeout(abort);
        set(res.ok ? 'online' : 'offline', res.ok ? 'ONLINE' : 'ERROR');
    } catch (_) {
        set('offline', 'OFFLINE');
    } finally { clearTimeout(timer); }
}

function tickClock() {
    const el = document.getElementById('clock');
    if (el) el.textContent = new Date().toISOString().slice(11, 19) + ' UTC';
}

// History
let scanHistory = [];
try { scanHistory = JSON.parse(localStorage.getItem('scanHistory') || '[]'); } catch (_) { scanHistory = []; }
const saveHistory = () => localStorage.setItem('scanHistory', JSON.stringify(scanHistory));

function addToHistory(url, risky) {
    scanHistory = scanHistory.filter((h) => h.url !== url);
    scanHistory.unshift({ url, risky, timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) });
    scanHistory = scanHistory.slice(0, 5);
    saveHistory();
    displayHistory();
}
function displayHistory() {
    const list = document.getElementById('history-list');
    if (!list) return;
    if (!scanHistory.length) { list.innerHTML = '<p class="history-empty">// no scans yet</p>'; return; }
    list.innerHTML = scanHistory.map((h, i) => `<button type="button" class="history-item" data-index="${i}" title="Scan again">
        <span class="h-tag ${h.risky ? 'danger' : 'safe'}">${h.risky ? 'RISKY' : 'CLEAR'}</span>
        <span class="h-url">${esc(h.url)}</span><span class="h-time">${esc(h.timestamp)}</span></button>`).join('');
}

const formatUrl = (v) => (/^https?:\/\//i.test(v) ? v : 'https://' + v);
function isValidUrl(v) { try { new URL(v); return true; } catch (_) { return false; } }

// Loading trace. Progress lines are an estimate on a timer; the server answers once.
const TRACE = ['validating input', 'resolving host', 'parsing url structure', 'querying threat feeds', 'scoring indicators'];
let traceTimer = null;
function showLoading(show) {
    const box = document.getElementById('loading');
    const btn = document.getElementById('scanBtn');
    box.classList.toggle('hidden', !show);
    btn.disabled = show;
    clearInterval(traceTimer);
    if (!show) return;
    const list = document.getElementById('trace');
    let n = 0;
    list.innerHTML = `<li>${TRACE[0]}</li>`;
    traceTimer = setInterval(() => {
        n = Math.min(n + 1, TRACE.length - 1);
        list.innerHTML = TRACE.slice(0, n + 1).map((t) => `<li>${t}</li>`).join('');
    }, 1500);
}
function hideResult() { document.getElementById('result-box').classList.add('hidden'); }
function renderResult(html, tone, glitch) {
    const box = document.getElementById('result-box');
    const el = document.getElementById('result');
    el.innerHTML = html;
    el.className = `result tone-${tone}${glitch ? ' glitch' : ''}`;
    box.classList.remove('hidden');
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function showError(message) {
    renderResult(`<p class="err-word">Scan failed</p><p class="verdict-text">${esc(message)}</p>`, 'warn', false);
}

function severity(raw) {
    const s = String(raw);
    if (s.startsWith('\u{1F534}')) return ['crit', 'CRIT'];
    if (s.startsWith('\u{1F7E1}') || s.startsWith('\u{1F7E0}')) return ['warn', 'WARN'];
    if (s.startsWith('\u2705')) return ['okk', 'OK'];
    return ['info', 'INFO'];
}
const cleanReason = (t) => String(t).replace(/^[^A-Za-z0-9]+/, '').replace(/^CRITICAL:\s*/i, '');

function displayResult(data, url) {
    const risky = data.is_phishing === true ||
        (typeof data.threat_level === 'string' && data.threat_level.toLowerCase().includes('phishing'));
    const details = data.details || {};
    const score = typeof details.confidence === 'number' ? Math.round(details.confidence * 100) : null;
    const status = data.status && data.status !== 'Unknown' ? data.status : (risky ? 'Dangerous' : 'Safe');
    const tone = risky ? 'danger' : (/border|suspic/i.test(status) ? 'warn' : 'ok');

    const text = risky
        ? 'Phishing signals found. Do not enter a password or personal details on this link.'
        : (tone === 'warn'
            ? 'Some signals look off, but not enough to call it phishing. Be careful what you type into it.'
            : 'No phishing signals found. Still check who sent the link before you log in.');

    const filled = score === null ? 0 : Math.max(score > 0 ? 1 : 0, Math.round(score / 5));
    const seg = Array.from({ length: 20 }, (_, i) => `<span class="${i < filled ? 'on' : ''}"></span>`).join('');
    const rows = (Array.isArray(details.risk_factors) ? details.risk_factors : [])
        .map((r) => { const [cls, tag] = severity(r); return `<li class="${cls}"><b>${tag}</b><span>${esc(cleanReason(r))}</span></li>`; }).join('');

    renderResult(`
        <div class="r-head">
            <div class="r-level"><span class="lbl">Threat level</span><span class="word">${esc(status)}</span></div>
            ${score === null ? '' : `<div class="r-score"><span class="lbl">Risk score</span><span class="num">${score}</span><span class="of">/100</span></div>`}
        </div>
        ${score === null ? '' : `<div class="segbar" role="img" aria-label="Risk score ${score} out of 100">${seg}</div>`}
        <p class="verdict-text">${text}</p>
        <p class="target">${esc(url)}</p>
        ${rows ? `<div class="findings"><h4>// FINDINGS</h4><ul class="log">${rows}</ul></div>` : ''}`, tone, risky);
}

async function scanUrl(raw) {
    const input = document.getElementById('urlInput');
    const value = (typeof raw === 'string' ? raw : input.value).trim();
    if (!value) { showError('Enter a URL to scan.'); return; }
    const url = formatUrl(value);
    if (!isValidUrl(url)) { showError('That does not look like a valid URL. Try example.com or https://example.com.'); return; }
    input.value = value;

    showLoading(true);
    hideResult();
    try {
        const res = await fetch(`${window.API_URL}/api/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        showLoading(false);
        displayResult(data, url);
        addToHistory(url, data.is_phishing === true);
    } catch (err) {
        showLoading(false);
        console.error('Scan error:', err);
        showError('The scanner server may be waking up, which can take about 30 seconds on the first request. Try again shortly.');
    }
}

document.addEventListener('DOMContentLoaded', () => {
    displayHistory();
    tickClock(); setInterval(tickClock, 1000);
    const input = document.getElementById('urlInput');
    document.getElementById('scanBtn').addEventListener('click', () => scanUrl());
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') scanUrl(); });
    document.querySelectorAll('.chip[data-url]').forEach((c) => c.addEventListener('click', () => { input.value = c.dataset.url; input.focus(); }));
    document.getElementById('history-list').addEventListener('click', (e) => {
        const b = e.target.closest('.history-item');
        if (b) scanUrl(scanHistory[Number(b.dataset.index)].url);
    });
    document.getElementById('clearHistory').addEventListener('click', () => { scanHistory = []; saveHistory(); displayHistory(); });
    const year = document.getElementById('year');
    if (year) year.textContent = new Date().getFullYear();

    document.querySelectorAll('a[href^="#"]').forEach((a) => a.addEventListener('click', (e) => {
        const id = a.getAttribute('href');
        const t = id.length > 1 ? document.querySelector(id) : null;
        if (t) { e.preventDefault(); t.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
    }));
    const links = [...document.querySelectorAll('.nav a')];
    if ('IntersectionObserver' in window) {
        const spy = new IntersectionObserver((entries) => entries.forEach((en) => {
            if (en.isIntersecting) links.forEach((l) => l.classList.toggle('active', l.getAttribute('href') === `#${en.target.id}`));
        }), { rootMargin: '-40% 0px -55% 0px' });
        links.forEach((l) => { const s = document.querySelector(l.getAttribute('href')); if (s) spy.observe(s); });
    }
    checkEngine();
});

function scrollToTop(e) { e.preventDefault(); window.scrollTo({ top: 0, behavior: 'smooth' }); }
