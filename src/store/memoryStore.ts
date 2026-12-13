import crypto from 'node:crypto';
import type { ScanReport } from '../engine/urlAnalyzer.js';

export interface WatchlistItem {
  id: string;
  owner: string;
  url: string;
  hostname: string;
  label: string;
  createdAt: string;
  lastCheckedAt: string;
  baselineVerdict: ScanReport['verdict'];
  baselineScore: number;
  lastVerdict: ScanReport['verdict'];
  lastScore: number;
  driftDetected: boolean;
  lastReceiptSha256: string;
}

export interface CommunityReport {
  id: string;
  submittedBy: string;
  demoSession: boolean;
  submittedAt: string;
  url: string;
  hostname: string;
  channel: 'Telegram' | 'X / Twitter' | 'Discord' | 'WhatsApp' | 'Email' | 'Other';
  evidenceNote: string;
  scanVerdict: ScanReport['verdict'];
  riskScore: number;
  receiptSha256: string;
}

export interface PaymentRecord {
  paymentId: string;
  username: string;
  sku: 'bulk_pro_pass';
  amountPi: number;
  status: 'approved' | 'completed';
  txid?: string;
  mode: 'pi_live' | 'demo_simulated';
  updatedAt: string;
}

export class LinkSentryStore {
  private scans: ScanReport[] = [];
  private watchlist: WatchlistItem[] = [];
  private reports: CommunityReport[] = [];
  private payments: Map<string, PaymentRecord> = new Map();
  private proUsers: Set<string> = new Set();

  constructor() {
    this.seedInitialEvidence();
  }

  private seedInitialEvidence(): void {
    const now = new Date().toISOString();
    this.reports.push(
      {
        id: 'rep_seed_01',
        submittedBy: 'pioneer_audit',
        demoSession: true,
        submittedAt: now,
        url: 'https://wallet-pinet.xyz/unlock-passphrase',
        hostname: 'wallet-pinet.xyz',
        channel: 'Telegram',
        evidenceNote: 'DM claiming "Mainnet Migration Bonus — enter 24-word passphrase to unlock 314 Pi".',
        scanVerdict: 'CRITICAL_PHISHING',
        riskScore: 95,
        receiptSha256: crypto
          .createHash('sha256')
          .update('seed:wallet-pinet.xyz:CRITICAL_PHISHING')
          .digest('hex')
      },
      {
        id: 'rep_seed_02',
        submittedBy: 'pioneer_guard',
        demoSession: true,
        submittedAt: now,
        url: 'https://minepi.com.kyc-verify.top/claim',
        hostname: 'minepi.com.kyc-verify.top',
        channel: 'X / Twitter',
        evidenceNote: 'Reply-bot under official Pi Network announcement using subdomain spoofing.',
        scanVerdict: 'CRITICAL_PHISHING',
        riskScore: 96,
        receiptSha256: crypto
          .createHash('sha256')
          .update('seed:minepi.com.kyc-verify.top:CRITICAL_PHISHING')
          .digest('hex')
      }
    );
  }

  recordScan(report: ScanReport): void {
    this.scans.unshift(report);
    if (this.scans.length > 50) this.scans.pop();
  }

  getRecentScans(limit = 15): ScanReport[] {
    return this.scans.slice(0, limit);
  }

  getWatchlist(owner: string): WatchlistItem[] {
    return this.watchlist.filter((w) => w.owner === owner);
  }

  addWatchlistItem(owner: string, label: string, report: ScanReport): WatchlistItem {
    const item: WatchlistItem = {
      id: `wl_${crypto.randomBytes(5).toString('hex')}`,
      owner,
      url: report.normalizedUrl,
      hostname: report.hostname,
      label: label.trim() || report.hostname,
      createdAt: report.scannedAt,
      lastCheckedAt: report.scannedAt,
      baselineVerdict: report.verdict,
      baselineScore: report.riskScore,
      lastVerdict: report.verdict,
      lastScore: report.riskScore,
      driftDetected: false,
      lastReceiptSha256: report.receiptSha256
    };
    this.watchlist.unshift(item);
    return item;
  }

  updateWatchlistCheck(id: string, owner: string, report: ScanReport): WatchlistItem | null {
    const item = this.watchlist.find((w) => w.id === id && w.owner === owner);
    if (!item) return null;
    item.lastCheckedAt = report.scannedAt;
    item.lastVerdict = report.verdict;
    item.lastScore = report.riskScore;
    item.lastReceiptSha256 = report.receiptSha256;
    item.driftDetected =
      report.verdict !== item.baselineVerdict || Math.abs(report.riskScore - item.baselineScore) >= 15;
    return item;
  }

  removeWatchlistItem(id: string, owner: string): boolean {
    const idx = this.watchlist.findIndex((w) => w.id === id && w.owner === owner);
    if (idx === -1) return false;
    this.watchlist.splice(idx, 1);
    return true;
  }

  getReports(limit = 20): CommunityReport[] {
    return this.reports.slice(0, limit);
  }

  addReport(
    submittedBy: string,
    demoSession: boolean,
    channel: CommunityReport['channel'],
    evidenceNote: string,
    report: ScanReport
  ): CommunityReport {
    const entry: CommunityReport = {
      id: `rep_${crypto.randomBytes(5).toString('hex')}`,
      submittedBy,
      demoSession,
      submittedAt: new Date().toISOString(),
      url: report.normalizedUrl,
      hostname: report.hostname,
      channel,
      evidenceNote: evidenceNote.trim(),
      scanVerdict: report.verdict,
      riskScore: report.riskScore,
      receiptSha256: report.receiptSha256
    };
    this.reports.unshift(entry);
    if (this.reports.length > 100) this.reports.pop();
    return entry;
  }

  recordPayment(record: PaymentRecord): void {
    this.payments.set(record.paymentId, record);
    if (record.status === 'completed') {
      this.proUsers.add(record.username);
    }
  }

  isProUser(username: string): boolean {
    return this.proUsers.has(username);
  }

  getPayments(limit = 20): PaymentRecord[] {
    return Array.from(this.payments.values()).slice(-limit).reverse();
  }
}
