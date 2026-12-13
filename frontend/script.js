// PhishGuard frontend: scan flow, history, theme, reveal animations
window.API_URL = ['localhost', '127.0.0.1'].includes(window.location.hostname)
    ? 'http://localhost:8000'
    : 'https://phishing-link-scanner-1.onrender.com';

const body = document.body;
const themeBtn = document.querySelector('.theme-toggle');

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Theme
function updateThemeIcon() {
    if (!themeBtn) return;
    const light = body.classList.contains('light-mode');
    themeBtn.querySelector('i').className = light ? 'fas fa-sun' : 'fas fa-moon';
    themeBtn.setAttribute('aria-pressed', String(light));
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = light ? '#f4f6fb' : '#070b14';
}
if (localStorage.getItem('theme') === 'light') body.classList.add('light-mode');
updateThemeIcon();
if (themeBtn) {
    themeBtn.addEventListener('click', () => {
        body.classList.toggle('light-mode');
        localStorage.setItem('theme', body.classList.contains('light-mode') ? 'light' : 'dark');
        updateThemeIcon();
    });
}

// History
let scanHistory = [];
try { scanHistory = JSON.parse(localStorage.getItem('scanHistory') || '[]'); } catch (_) { scanHistory = []; }

function saveHistory() {
    localStorage.setItem('scanHistory', JSON.stringify(scanHistory));
}

function addToHistory(url, result) {
    scanHistory = scanHistory.filter((h) => h.url !== url);
    scanHistory.unshift({ url, result, timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) });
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
    list.innerHTML = scanHistory.map((item, i) => {
        const safe = item.result === 'Safe';
        return `<button type="button" class="history-item" data-index="${i}" title="Scan again">
            <span class="badge ${safe ? 'safe' : 'danger'}">${safe ? 'Safe' : 'Risky'}</span>
            <span class="h-url">${escapeHtml(item.url)}</span>
            <span class="h-time">${escapeHtml(item.timestamp)}</span>
        </button>`;
    }).join('');
}

// URL helpers
function formatUrl(value) {
    return /^https?:\/\//i.test(value) ? value : 'https://' + value;
}
function isValidUrl(value) {
    try { new URL(value); return true; } catch (_) { return false; }
}

// UI state
function showLoading(show) {
    document.getElementById('loading').classList.toggle('hidden', !show);
    const btn = document.getElementById('scanBtn');
    if (btn) btn.disabled = show;
}
function hideResult() {
    document.getElementById('result-box').classList.add('hidden');
}
function renderResult(html, className) {
    const box = document.getElementById('result-box');
    const content = document.getElementById('result');
    content.innerHTML = html;
    content.className = `result-content ${className}`;
    box.classList.remove('hidden');
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function showError(message) {
    renderResult(`
        <div class="result-head">
            <div class="gauge" style="--p:100"><div class="gauge-inner"><i class="fas fa-triangle-exclamation gauge-icon"></i></div></div>
            <div class="verdict">
                <span class="verdict-tag">Scan failed</span>
                <h3>We couldn't finish that scan</h3>
                <p>${escapeHtml(message)}</p>
            </div>
        </div>`, 'result-error');
}

function displayResult(data, url) {
    const isPhishing = data.is_phishing === true ||
        (typeof data.threat_level === 'string' && data.threat_level.toLowerCase().includes('phishing'));
    const details = data.details || {};
    const hasConfidence = typeof details.confidence === 'number';
    const pct = hasConfidence ? Math.round(details.confidence * 100) : null;

    const gauge = hasConfidence
        ? `<div class="gauge" style="--p:${pct}"><div class="gauge-inner"><div><strong>${pct}%</strong><br><small>confidence</small></div></div></div>`
        : `<div class="gauge" style="--p:100"><div class="gauge-inner"><i class="fas ${isPhishing ? 'fa-skull-crossbones' : 'fa-shield-halved'} gauge-icon"></i></div></div>`;

    const factors = Array.isArray(details.risk_factors) && details.risk_factors.length
        ? `<div class="result-details"><h4>Risk factors</h4><div class="factor-list">${details.risk_factors.map((f) => `<span class="factor">${escapeHtml(f)}</span>`).join('')}</div></div>`
        : '';
    const status = data.status ? `<p class="meta-line">Status: ${escapeHtml(data.status)}</p>` : '';

    renderResult(`
        <div class="result-head">
            ${gauge}
            <div class="verdict">
                <span class="verdict-tag"><i class="fas ${isPhishing ? 'fa-triangle-exclamation' : 'fa-circle-check'}"></i> ${isPhishing ? 'Threat detected' : 'No threat detected'}</span>
                <h3>${isPhishing ? 'This looks like phishing' : 'This link looks safe'}</h3>
                <p>${isPhishing ? 'Do not enter passwords or personal details on this site.' : 'No phishing signals found. Stay alert and check the sender before you log in.'}</p>
            </div>
        </div>
        <div class="result-url"><b>URL</b>${escapeHtml(url)}</div>
        ${factors}${status}`, isPhishing ? 'result-dangerous' : 'result-safe');
}

// Scan
async function scanUrl(rawValue) {
    const input = document.getElementById('urlInput');
    const value = (typeof rawValue === 'string' ? rawValue : input.value).trim();
    if (!value) { showError('Enter a URL to scan.'); return; }

    const url = formatUrl(value);
    if (!isValidUrl(url)) { showError('That does not look like a valid URL. Try example.com or https://example.com.'); return; }
    input.value = value;

    showLoading(true);
    hideResult();
    try {
        const response = await fetch(`${window.API_URL}/api/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = await response.json();
        showLoading(false);
        displayResult(data, url);
        const risky = data.is_phishing === true ||
            (typeof data.threat_level === 'string' && data.threat_level.toLowerCase().includes('phishing'));
        addToHistory(url, risky ? 'Dangerous' : 'Safe');
    } catch (error) {
        showLoading(false);
        console.error('Scan error:', error);
        showError('The scanner backend may be waking up, which can take about 30 seconds on the first request. Try again shortly.');
    }
}

document.addEventListener('DOMContentLoaded', () => {
    displayHistory();
    const scanBtn = document.getElementById('scanBtn');
    const input = document.getElementById('urlInput');
    if (scanBtn) scanBtn.addEventListener('click', () => scanUrl());
    if (input) input.addEventListener('keydown', (e) => { if (e.key === 'Enter') scanUrl(); });

    document.querySelectorAll('.chip[data-url]').forEach((chip) => {
        chip.addEventListener('click', () => { input.value = chip.dataset.url; input.focus(); });
    });

    const list = document.getElementById('history-list');
    if (list) list.addEventListener('click', (e) => {
        const btn = e.target.closest('.history-item');
        if (btn) scanUrl(scanHistory[Number(btn.dataset.index)].url);
    });
    const clear = document.getElementById('clearHistory');
    if (clear) clear.addEventListener('click', () => { scanHistory = []; saveHistory(); displayHistory(); });

    const year = document.getElementById('year');
    if (year) year.textContent = new Date().getFullYear();

    // Smooth anchor scrolling
    document.querySelectorAll('a[href^="#"]').forEach((a) => {
        a.addEventListener('click', (e) => {
            const id = a.getAttribute('href');
            const target = id.length > 1 ? document.querySelector(id) : null;
            if (target) { e.preventDefault(); target.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
        });
    });

    // Reveal on scroll
    const items = document.querySelectorAll('.reveal');
    if ('IntersectionObserver' in window) {
        const io = new IntersectionObserver((entries) => {
            entries.forEach((en) => { if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); } });
        }, { threshold: 0.12 });
        items.forEach((el, i) => { el.style.transitionDelay = `${(i % 4) * 70}ms`; io.observe(el); });
    } else {
        items.forEach((el) => el.classList.add('in'));
    }

    // Active nav link
    const links = [...document.querySelectorAll('.nav-link')];
    if ('IntersectionObserver' in window) {
        const spy = new IntersectionObserver((entries) => {
            entries.forEach((en) => {
                if (en.isIntersecting) links.forEach((l) => l.classList.toggle('active', l.getAttribute('href') === `#${en.target.id}`));
            });
        }, { rootMargin: '-40% 0px -55% 0px' });
        links.forEach((l) => { const s = document.querySelector(l.getAttribute('href')); if (s) spy.observe(s); });
    }
});

// Wake the free-tier backend early
window.addEventListener('load', () => {
    fetch(`${window.API_URL}/api/health`).catch(() => {});
});

function scrollToTop(event) {
    event.preventDefault();
    window.scrollTo({ top: 0, behavior: 'smooth' });
}
