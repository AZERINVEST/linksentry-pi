export interface PiUserProfile {
  uid: string;
  username: string;
  mode: 'pi_live' | 'demo_simulated';
}

const PI_API_BASE = 'https://api.minepi.com/v2';

export function getPiConfig() {
  const sandbox = (process.env.PI_SANDBOX ?? 'true').toLowerCase() !== 'false';
  const hasApiKey = Boolean(process.env.PI_API_KEY && process.env.PI_API_KEY.trim().length > 0);
  return {
    sandbox,
    network: sandbox ? 'Staging (Testnet)' : 'Production (Mainnet)',
    hasApiKey
  };
}

/**
 * Verifies a Pi user accessToken with Pi Platform API (/v2/me).
 */
export async function verifyPiAccessToken(accessToken: string): Promise<PiUserProfile> {
  const res = await fetch(`${PI_API_BASE}/me`, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });
  if (!res.ok) {
    const txt = await res.text().catch(() => '');
    throw new Error(`Pi /v2/me verification failed (${res.status}): ${txt.slice(0, 120)}`);
  }
  const data = (await res.json()) as { uid?: string; username?: string };
  if (!data.uid || !data.username) {
    throw new Error('Pi /v2/me response missing uid or username.');
  }
  return {
    uid: data.uid,
    username: data.username,
    mode: 'pi_live'
  };
}

export async function approvePiPayment(paymentId: string): Promise<{ ok: boolean; raw: unknown }> {
  const apiKey = process.env.PI_API_KEY?.trim();
  if (!apiKey) {
    throw new Error('PI_API_KEY is not configured on server.');
  }
  const res = await fetch(`${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}/approve`, {
    method: 'POST',
    headers: {
      Authorization: `Key ${apiKey}`,
      'Content-Type': 'application/json'
    }
  });
  const raw = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Pi payment approve failed (${res.status})`);
  }
  return { ok: true, raw };
}

export async function completePiPayment(
  paymentId: string,
  txid: string
): Promise<{ ok: boolean; raw: unknown }> {
  const apiKey = process.env.PI_API_KEY?.trim();
  if (!apiKey) {
    throw new Error('PI_API_KEY is not configured on server.');
  }
  const res = await fetch(`${PI_API_BASE}/payments/${encodeURIComponent(paymentId)}/complete`, {
    method: 'POST',
    headers: {
      Authorization: `Key ${apiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ txid })
  });
  const raw = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Pi payment complete failed (${res.status})`);
  }
  return { ok: true, raw };
}
