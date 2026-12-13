export interface OfficialPiDomain {
  host: string;
  allowSubdomains: boolean;
  label: string;
  category: 'wallet' | 'core' | 'developer' | 'explorer' | 'ecosystem';
  passphraseAllowed: boolean;
  notes: string;
}

/**
 * Curated from official Pi Network Safety Center guidance.
 * ONLY wallet.pinet.com is authorized to request a Pioneer's 24-word Wallet Passphrase.
 */
export const OFFICIAL_PI_DOMAINS: OfficialPiDomain[] = [
  {
    host: 'wallet.pinet.com',
    allowSubdomains: false,
    label: 'Official Pi Wallet',
    category: 'wallet',
    passphraseAllowed: true,
    notes: 'The ONLY official web address where entering your Pi Wallet Passphrase is permitted inside Pi Browser.'
  },
  {
    host: 'minepi.com',
    allowSubdomains: true,
    label: 'Pi Network Official Site',
    category: 'core',
    passphraseAllowed: false,
    notes: 'Official Pi Network web portal (minepi.com, developers.minepi.com, blockexplorer.minepi.com).'
  },
  {
    host: 'pinet.com',
    allowSubdomains: true,
    label: 'PiNet Official Gateway',
    category: 'ecosystem',
    passphraseAllowed: false,
    notes: 'Official PiNet web gateway for Pi ecosystem apps. Never enter your wallet passphrase on third-party PiNet subdomains.'
  },
  {
    host: 'pi.app',
    allowSubdomains: true,
    label: 'Pi Official Short Domain',
    category: 'core',
    passphraseAllowed: false,
    notes: 'Official Pi Network short domain.'
  },
  {
    host: 'socialchain.app',
    allowSubdomains: true,
    label: 'SocialChain / Pi Infrastructure',
    category: 'developer',
    passphraseAllowed: false,
    notes: 'Official Pi SDK and backend infrastructure domain.'
  }
];

export const BRAND_TARGETS = [
  'minepi.com',
  'pinet.com',
  'wallet.pinet.com',
  'developers.minepi.com',
  'socialchain.app'
];

export const SUSPICIOUS_BRAND_TOKENS = [
  'minepi',
  'pinet',
  'piwallet',
  'pi-wallet',
  'wallet-pi',
  'pinetwork',
  'pi-network',
  'picore',
  'pioneer',
  'pibrowser',
  'pikyc',
  'pi-kyc',
  'pi-claim',
  'piclaim',
  'piairdrop',
  'pi-airdrop',
  'pimainnet',
  'pi-mainnet'
];

export const HIGH_RISK_TLDS = new Set([
  'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw',
  'icu', 'buzz', 'work', 'support', 'claim', 'vip', 'shop', 'live', 'online', 'site'
]);

export const PHISHING_PATH_KEYWORDS = [
  'passphrase', 'seed', 'mnemonic', '24-word', '24word', 'unlock',
  'claim', 'airdrop', 'validate-wallet', 'verify-wallet', 'kyc-bonus',
  'migrate-pi', 'sync-wallet', 'connect-wallet', 'reward', 'giveaway'
];

export const CREDENTIAL_FORM_PATTERNS: Array<{ id: string; label: string; regex: RegExp; weight: number }> = [
  {
    id: 'passphrase_prompt',
    label: 'Requests Pi Wallet Passphrase / 24-word seed phrase',
    regex: /(enter\s+your\s+(pi\s+)?(wallet\s+)?passphrase|24[-\s]?word\s+(passphrase|seed|recovery)|secret\s+recovery\s+phrase|unlock\s+with\s+passphrase)/i,
    weight: 45
  },
  {
    id: 'seed_textarea',
    label: 'Contains textarea/input soliciting passphrase or mnemonic',
    regex: /<(textarea|input)[^>]*(passphrase|mnemonic|seed|recovery|24.?word|private.?key)[^>]*>/i,
    weight: 40
  },
  {
    id: 'fake_pi_wallet_title',
    label: 'Impersonates Pi Wallet branding in page title or heading',
    regex: /<(title|h1|h2)[^>]*>[^<]*(pi\s+wallet|unlock\s+pi|claim\s+\d+\s*pi|pi\s+network\s+airdrop)[^<]*<\/(title|h1|h2)>/i,
    weight: 28
  }
];

export function matchOfficialPiDomain(hostname: string): {
  matched: boolean;
  exact: boolean;
  entry?: OfficialPiDomain;
  isThirdPartyPinetSubdomain: boolean;
} {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  for (const entry of OFFICIAL_PI_DOMAINS) {
    if (host === entry.host) {
      return { matched: true, exact: true, entry, isThirdPartyPinetSubdomain: false };
    }
    if (entry.allowSubdomains && host.endsWith(`.${entry.host}`)) {
      const isThirdPartyPinetSubdomain = entry.host === 'pinet.com' && host !== 'wallet.pinet.com';
      return { matched: true, exact: false, entry, isThirdPartyPinetSubdomain };
    }
  }
  return { matched: false, exact: false, isThirdPartyPinetSubdomain: false };
}
