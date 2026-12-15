const state = {
  user: null,
  sessionToken: null,
  piConfig: { sandbox: true, network: 'Staging (Testnet)', hasApiKey: false },
  demoPaymentsAllowed: false,
  lastReport: null
};

const $ = (id) => document.getElementById(id);

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (state.sessionToken) {
    headers.Authorization = `Bearer ${state.sessionToken}`;
  }
  return headers;
}

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 3600);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function highlightJson(obj) {
  const raw = escapeHtml(JSON.stringify(obj, null, 2));
  return raw.replace(
    /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g,
    (match) => {
      let cls = 'jn';
      if (/^"/.test(match)) {
        if (/:$/.test(match)) cls = 'jk';
        else if (/CRITICAL_PHISHING|HIGH_RISK|BLOCKED_SSRF/.test(match)) cls = 'jbad';
        else cls = 'js';
      } else if (/true|false|null/.test(match)) {
        cls = 'jb';
      }
      return `<span class="${cls}">${match}</span>`;
    }
  );
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t) => {
    const isActive = t.dataset.tab === name;
    t.classList.toggle('active', isActive);
    t.setAttribute('aria-selected', String(isActive));
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('active', p.id === `panel-${name}`);
  });
  if (name === 'proof') loadProofCenter();
  if (name === 'community') loadCommunityReports();
  if (name === 'watchlist') loadWatchlist();
}

function updateAuthUi() {
  const pill = $('networkPill');
  const authBtn = $('btnPiAuth');
  const proText = $('proStatusText');
  const unlockBtn = $('btnUnlockPro');

  if (state.user) {
    const isDemo = state.user.mode === 'demo_simulated';
    pill.textContent = isDemo
      ? `DEMO · @${state.user.username}${state.user.isPro ? ' · PRO' : ''}`
      : `${state.piConfig.network} · @${state.user.username}${state.user.isPro ? ' · PRO' : ''}`;
    pill.className = `pill ${isDemo ? 'pill-demo' : 'pill-live'}`;
    authBtn.textContent = `@${state.user.username}`;
    proText.textContent = state.user.isPro
      ? 'Pro Pass ACTIVE: batch-inspect up to 15 URLs + unlimited Watchlist.'
      : 'Free tier: up to 3 URLs per batch. Unlock Pro Pass (1.0 Pi) for 15 URLs.';
    if (unlockBtn) {
      if (state.user.isPro) {
        unlockBtn.textContent = '✓ Pro Pass Active';
        unlockBtn.disabled = true;
        unlockBtn.className = 'btn btn-cyan';
      } else {
        unlockBtn.textContent = 'Unlock Pro Pass (1.0 π)';
        unlockBtn.disabled = false;
        unlockBtn.className = 'btn btn-gold';
      }
    }
  } else {
    pill.textContent = state.piConfig.network;
    pill.className = 'pill pill-muted';
    authBtn.textContent = 'Connect Pi Account';
    if (unlockBtn) {
      unlockBtn.textContent = 'Unlock Pro Pass (1.0 π)';
      unlockBtn.disabled = false;
      unlockBtn.className = 'btn btn-gold';
    }
  }
}

async function initHealthAndPiSdk() {
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    state.piConfig = data.pi;
    state.demoPaymentsAllowed = Boolean(data.demoPaymentsAllowed);
    updateAuthUi();
    if (window.Pi && typeof window.Pi.init === 'function') {
      window.Pi.init({ version: '2.0', sandbox: Boolean(data.pi.sandbox) });
    }
  } catch {
    $('networkPill').textContent = 'Offline';
  }

  if (location.pathname === '/proof') switchTab('proof');
  else if (location.pathname === '/privacy') switchTab('privacy');
  if (location.hash.toUpperCase() === '#DEMO') {
    await activateDemoSession(true);
  }
}

async function activateDemoSession(autoScan = false) {
  const res = await fetch('/api/pi/auth', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode: 'demo' })
  });
  const data = await res.json();
  if (!res.ok) {
    showToast(data.error || 'Demo session unavailable.');
    return;
  }
  state.user = data;
  state.sessionToken = data.sessionToken;
  updateAuthUi();
  showToast('Demo session active (@pioneer_demo — outside Pi Browser).');
  if (autoScan) {
    $('urlInput').value = 'https://wallet-pinet.xyz/unlock-passphrase';
    $('liveProbeToggle').checked = false;
    await runSingleScan();
  }
}

async function connectPiAccount() {
  if (!window.Pi || typeof window.Pi.authenticate !== 'function') {
    showToast('Pi Browser SDK not detected — activating transparent Demo Mode.');
    await activateDemoSession(false);
    return;
  }

  try {
    const auth = await window.Pi.authenticate(['username', 'payments'], async (incomplete) => {
      if (incomplete?.identifier && incomplete?.transaction?.txid && state.sessionToken) {
        await fetch('/api/pi/payments/complete', {
          method: 'POST',
          headers: authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            paymentId: incomplete.identifier,
            txid: incomplete.transaction.txid
          })
        });
      }
    });

    const verify = await fetch('/api/pi/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessToken: auth.accessToken })
    });
    if (!verify.ok) throw new Error('Server Pi verification failed');
    const data = await verify.json();
    state.user = data;
    state.sessionToken = data.sessionToken;
    updateAuthUi();
    showToast(`Signed in via Pi Network as @${state.user.username}`);
  } catch {
    showToast('Open inside Pi Sandbox / Pi Browser for live Pi Auth — falling back to Demo Mode.');
    await activateDemoSession(false);
  }
}

function renderScanReport(report) {
  state.lastReport = report;
  $('scanResultWrap').classList.remove('hidden');

  const banner = $('verdictBanner');
  banner.className = 'verdict-banner';
  const vClass = {
    OFFICIAL_PI: 'v-official',
    LOW_RISK: 'v-low',
    CAUTION: 'v-caution',
    HIGH_RISK: 'v-high',
    CRITICAL_PHISHING: 'v-critical',
    BLOCKED_SSRF: 'v-ssrf'
  }[report.verdict] || 'v-caution';
  banner.classList.add(vClass);

  $('verdictBadge').textContent = report.verdict.replace(/_/g, ' ');
  $('verdictHost').textContent = report.hostname || report.normalizedUrl;
  $('verdictRec').textContent = report.recommendation;
  $('verdictScore').textContent = String(report.riskScore);
  $('receiptBadge').textContent = `SHA-256 · ${report.receiptSha256.slice(0, 12)}…`;
  $('disclaimerText').textContent = report.disclaimer;

  const list = $('findingsList');
  list.innerHTML = report.findings
    .map(
      (f) => `
      <div class="finding-item sev-${f.severity}">
        <div class="finding-top">
          <span>${escapeHtml(f.title)}</span>
          <span>${f.scoreDelta > 0 ? `+${f.scoreDelta}` : '0'}</span>
        </div>
        <div class="finding-detail">${escapeHtml(f.detail)}</div>
      </div>`
    )
    .join('');

  $('jsonOutput').innerHTML = highlightJson({
    scanId: report.scanId,
    verdict: report.verdict,
    riskScore: report.riskScore,
    officialMatch: report.officialMatch,
    tlsHttps: report.tlsHttps,
    resolvedIps: report.resolvedIps,
    redirects: report.redirects,
    liveProbeStatus: report.liveProbeStatus,
    receiptSha256: report.receiptSha256
  });
}

async function runSingleScan() {
  const url = $('urlInput').value.trim();
  if (!url) return;
  const btn = $('btnScan');
  btn.disabled = true;
  btn.textContent = 'Inspecting…';
  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ url, liveProbe: $('liveProbeToggle').checked })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Scan failed');
    renderScanReport(data);
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Inspect URL';
  }
}

async function unlockProPass() {
  if (!state.user || !state.sessionToken) await activateDemoSession(false);
  if (!state.user || !state.sessionToken) return;

  const isLivePi = state.user.mode === 'pi_live' && window.Pi && typeof window.Pi.createPayment === 'function';
  if (isLivePi) {
    window.Pi.createPayment(
      {
        amount: 1.0,
        memo: 'LinkSentry Pro Pass (Bulk Scan + Unlimited Watchlist)',
        metadata: { sku: 'bulk_pro_pass' }
      },
      {
        onReadyForServerApproval: async (paymentId) => {
          await fetch('/api/pi/payments/approve', {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ paymentId, demo: false })
          });
        },
        onReadyForServerCompletion: async (paymentId, txid) => {
          const res = await fetch('/api/pi/payments/complete', {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ paymentId, txid, demo: false })
          });
          if (res.ok) {
            state.user.isPro = true;
            updateAuthUi();
            showToast('Pro Pass unlocked via Pi Payment!');
          }
        },
        onCancel: () => showToast('Pi payment cancelled.'),
        onError: (e) => showToast(`Pi payment error: ${e?.message || 'unknown'}`)
      }
    );
    return;
  }

  if (!state.demoPaymentsAllowed) {
    showToast('Simulated demo payments are disabled in production. Open LinkSentry inside Pi Browser / Pi Sandbox to pay 1.0 Pi.');
    return;
  }

  const demoPayId = `demo_pay_${Date.now()}`;
  const demoTx = `demo_tx_${Math.random().toString(16).slice(2, 10)}`;
  const appRes = await fetch('/api/pi/payments/approve', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ paymentId: demoPayId, demo: true })
  });
  if (!appRes.ok) {
    const err = await appRes.json().catch(() => ({}));
    showToast(err.error || 'Demo approval rejected.');
    return;
  }
  const done = await fetch('/api/pi/payments/complete', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ paymentId: demoPayId, txid: demoTx, demo: true })
  });
  if (done.ok) {
    state.user.isPro = true;
    updateAuthUi();
    showToast('Pro Pass unlocked (Demo Simulated Payment — local dev only).');
  }
}

async function runBulkScan() {
  const urls = $('bulkInput')
    .value.split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
  const res = await fetch('/api/scan/bulk', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ urls, liveProbe: false })
  });
  const data = await res.json();
  if (res.status === 402 || !res.ok) {
    showToast(data.error || 'Bulk scan failed');
    return;
  }
  $('bulkResults').innerHTML = data.results
    .map(
      (r) => `
      <div class="bulk-row">
        <span>${escapeHtml(r.hostname || r.inputUrl)}</span>
        <span><strong>${escapeHtml(r.verdict)}</strong> (${r.riskScore}/100) · <code>${r.receiptSha256.slice(0, 10)}</code></span>
      </div>`
    )
    .join('');
}

async function loadWatchlist() {
  if (!state.user || !state.sessionToken) {
    $('watchlistContainer').innerHTML = '<p class="muted">Sign in with Pi (or click ⚡ #DEMO) to manage your personal Watchlist.</p>';
    return;
  }
  const res = await fetch('/api/watchlist', { headers: authHeaders() });
  if (!res.ok) {
    $('watchlistContainer').innerHTML = '<p class="muted">Session expired — reconnect your Pi account.</p>';
    return;
  }
  const { items } = await res.json();
  if (!items.length) {
    $('watchlistContainer').innerHTML = '<p class="muted">No domains saved yet. Add an official or third-party Pi app above.</p>';
    return;
  }
  $('watchlistContainer').innerHTML = items
    .map(
      (item) => `
      <div class="list-card sev-${item.driftDetected ? 'critical' : 'info'}">
        <div class="finding-top">
          <span>${escapeHtml(item.label)} (${escapeHtml(item.hostname)})</span>
          <span>${escapeHtml(item.lastVerdict)} · ${item.lastScore}/100 ${item.driftDetected ? '🚨 DRIFT' : ''}</span>
        </div>
        <div class="finding-detail">Checked: ${escapeHtml(item.lastCheckedAt)} · Receipt: ${item.lastReceiptSha256.slice(0, 14)}…</div>
      </div>`
    )
    .join('');
}

async function loadCommunityReports() {
  const res = await fetch('/api/reports');
  const { reports } = await res.json();
  $('reportsList').innerHTML = reports
    .map(
      (r) => `
      <div class="list-card sev-${r.riskScore >= 65 ? 'critical' : 'high'}">
        <div class="finding-top">
          <span>${escapeHtml(r.hostname)}</span>
          <span>${escapeHtml(r.scanVerdict)} (${r.riskScore}/100)</span>
        </div>
        <div class="finding-detail">
          <strong>${escapeHtml(r.channel)}</strong> by @${escapeHtml(r.submittedBy)}${r.demoSession ? ' (demo)' : ''}: ${escapeHtml(r.evidenceNote)}
        </div>
      </div>`
    )
    .join('');
}

async function loadProofCenter() {
  const res = await fetch('/api/proof');
  const data = await res.json();
  $('proofControls').innerHTML = data.securityControls
    .map((c) => `<div class="proof-card">✓ ${escapeHtml(c)}</div>`)
    .join('');
  $('proofJson').innerHTML = highlightJson({
    version: data.version,
    piNetwork: data.pi,
    demoPaymentsAllowed: data.demoPaymentsAllowed,
    persistenceHealthy: data.persistenceHealthy,
    officialPiDomains: data.officialRegistry.map((d) => ({
      host: d.host,
      passphraseAllowed: d.passphraseAllowed
    })),
    paymentStats: data.paymentStats,
    recentScansCount: data.recentScansCount,
    recentReceipts: data.recentReceipts
  });
}

// Event bindings
document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

document.querySelectorAll('[data-preset]').forEach((chip) => {
  chip.addEventListener('click', () => {
    $('urlInput').value = chip.dataset.preset;
    $('liveProbeToggle').checked = false;
    runSingleScan();
  });
});

$('scanForm').addEventListener('submit', (e) => {
  e.preventDefault();
  runSingleScan();
});

$('btnDemoMode').addEventListener('click', () => activateDemoSession(true));
$('btnThemeToggle')?.addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme') || 'light';
  const next = cur === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  $('btnThemeToggle').textContent = next === 'light' ? 'Dark' : 'Light';
  try { localStorage.setItem('ls_theme', next); } catch {}
});
try {
  const savedTheme = localStorage.getItem('ls_theme');
  if (savedTheme === 'dark') {
    document.documentElement.setAttribute('data-theme', 'dark');
    if ($('btnThemeToggle')) $('btnThemeToggle').textContent = 'Light';
  }
} catch {}
$('btnPiAuth').addEventListener('click', () => connectPiAccount());
$('btnUnlockPro').addEventListener('click', () => unlockProPass());
$('btnRunBulk').addEventListener('click', () => runBulkScan());
$('btnRefreshProof').addEventListener('click', () => loadProofCenter());

$('btnAddWatchlist').addEventListener('click', async () => {
  if (!state.lastReport) return;
  if (!state.user || !state.sessionToken) await activateDemoSession(false);
  const res = await fetch('/api/watchlist', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      url: state.lastReport.normalizedUrl,
      label: state.lastReport.hostname
    })
  });
  const data = await res.json();
  if (!res.ok) showToast(data.error);
  else showToast(`Saved ${state.lastReport.hostname} to Watchlist.`);
});

$('btnPrefillReport').addEventListener('click', () => {
  if (state.lastReport) $('repUrl').value = state.lastReport.normalizedUrl;
  switchTab('community');
});

$('watchlistForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.user || !state.sessionToken) await activateDemoSession(false);
  const res = await fetch('/api/watchlist', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      url: $('wlUrl').value.trim(),
      label: $('wlLabel').value.trim()
    })
  });
  const data = await res.json();
  if (!res.ok) showToast(data.error);
  else {
    $('wlUrl').value = '';
    $('wlLabel').value = '';
    showToast('Added domain to Watchlist.');
    loadWatchlist();
  }
});

$('reportForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.user || !state.sessionToken) await activateDemoSession(false);
  const res = await fetch('/api/reports', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      url: $('repUrl').value.trim(),
      channel: $('repChannel').value,
      evidenceNote: $('repNote').value.trim()
    })
  });
  const data = await res.json();
  if (!res.ok) {
    $('repStatus').textContent = data.error;
    return;
  }
  $('repStatus').textContent = `Evidence logged with SHA-256 receipt ${data.entry.receiptSha256.slice(0, 14)}…`;
  $('repUrl').value = '';
  $('repNote').value = '';
  loadCommunityReports();
});

initHealthAndPiSdk();
