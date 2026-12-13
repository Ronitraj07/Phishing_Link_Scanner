// PhishGuard v2: scan flow, history, theme
window.API_URL = ['localhost', '127.0.0.1'].includes(window.location.hostname)
    ? 'http://localhost:8000'
    : 'https://phishing-link-scanner-1.onrender.com';

const root = document.documentElement;
const themeBtn = document.querySelector('.theme-toggle');

function escapeHtml(v) {
    return String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Theme: saved choice, otherwise the OS setting
function currentTheme() {
    return root.dataset.theme || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
}
function syncThemeButton() {
    if (!themeBtn) return;
    const dark = currentTheme() === 'dark';
    themeBtn.textContent = dark ? 'Light' : 'Dark';
    themeBtn.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
}
if (themeBtn) {
    themeBtn.addEventListener('click', () => {
        const next = currentTheme() === 'dark' ? 'light' : 'dark';
        root.dataset.theme = next;
        localStorage.setItem('theme', next);
        syncThemeButton();
    });
}
syncThemeButton();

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
    if (!scanHistory.length) {
        list.innerHTML = '<p class="history-empty">No scans yet. Your last five checks appear here.</p>';
        return;
    }
    list.innerHTML = scanHistory.map((h, i) => `<button type="button" class="history-item" data-index="${i}" title="Scan again">
        <span class="h-tag ${h.risky ? 'danger' : 'safe'}">${h.risky ? 'RISKY' : 'SAFE'}</span>
        <span class="h-url">${escapeHtml(h.url)}</span>
        <span class="h-time">${escapeHtml(h.timestamp)}</span></button>`).join('');
}

const formatUrl = (v) => (/^https?:\/\//i.test(v) ? v : 'https://' + v);
function isValidUrl(v) { try { new URL(v); return true; } catch (_) { return false; } }

function showLoading(show) {
    document.getElementById('loading').classList.toggle('hidden', !show);
    const btn = document.getElementById('scanBtn');
    if (btn) btn.disabled = show;
}
function hideResult() { document.getElementById('result-box').classList.add('hidden'); }
function renderResult(html, tone) {
    const box = document.getElementById('result-box');
    const el = document.getElementById('result');
    el.innerHTML = html;
    el.className = `result tone-${tone}`;
    box.classList.remove('hidden');
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function showError(message) {
    renderResult(`<p class="err-title">The scan didn't finish</p><p class="verdict-text">${escapeHtml(message)}</p>`, 'warn');
}

function cleanReason(text) {
    return String(text).replace(/^[^A-Za-z0-9]+/, '').replace(/^CRITICAL:\s*/i, '');
}

function displayResult(data, url) {
    const risky = data.is_phishing === true ||
        (typeof data.threat_level === 'string' && data.threat_level.toLowerCase().includes('phishing'));
    const details = data.details || {};
    const score = typeof details.confidence === 'number' ? Math.round(details.confidence * 100) : null;
    const status = data.status && data.status !== 'Unknown' ? data.status : (risky ? 'Dangerous' : 'Safe');
    const tone = risky ? 'danger' : (/border|suspic/i.test(status) ? 'warn' : 'ok');

    const text = risky
        ? 'This link shows signs of phishing. Do not enter a password or any personal details on it.'
        : (tone === 'warn'
            ? 'Some signals look off, but not enough to call it phishing. Be careful with anything you type into it.'
            : 'No phishing signals found. Still check who sent the link before you log in.');

    const reasons = (Array.isArray(details.risk_factors) ? details.risk_factors : [])
        .map((r) => `<li class="${/^\s*\u{1F534}/u.test(r) ? 'strong' : ''}">${escapeHtml(cleanReason(r))}</li>`).join('');

    renderResult(`
        <div class="verdict-row">
            <div class="verdict-word">${escapeHtml(status)}</div>
            ${score === null ? '' : `<div class="score"><span class="score-num">${score}</span>/100 risk score</div>`}
        </div>
        ${score === null ? '' : `<div class="meter" role="img" aria-label="Risk score ${score} out of 100"><span style="width:${score}%"></span></div>`}
        <p class="verdict-text">${text}</p>
        <dl class="meta"><dt>URL</dt><dd>${escapeHtml(url)}</dd></dl>
        ${reasons ? `<h4>What we found</h4><ul class="reasons">${reasons}</ul>` : ''}`, tone);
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

    const links = [...document.querySelectorAll('.site-nav a')];
    if ('IntersectionObserver' in window) {
        const spy = new IntersectionObserver((entries) => entries.forEach((en) => {
            if (en.isIntersecting) links.forEach((l) => l.classList.toggle('active', l.getAttribute('href') === `#${en.target.id}`));
        }), { rootMargin: '-40% 0px -55% 0px' });
        links.forEach((l) => { const s = document.querySelector(l.getAttribute('href')); if (s) spy.observe(s); });
    }
});

// Wake the free-tier backend early
window.addEventListener('load', () => { fetch(`${window.API_URL}/api/health`).catch(() => {}); });

function scrollToTop(e) { e.preventDefault(); window.scrollTo({ top: 0, behavior: 'smooth' }); }
