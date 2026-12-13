import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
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
  private persistPath: string | null;

  constructor(persistPath?: string | null) {
    this.persistPath =
      persistPath === undefined
        ? process.env.NODE_ENV === 'test'
          ? null
          : path.resolve(process.cwd(), 'data', 'linksentry-store.json')
        : persistPath;
    if (!this.loadFromDisk()) {
      this.seedInitialEvidence();
      this.saveToDisk();
    }
  }

  private loadFromDisk(): boolean {
    if (!this.persistPath || !fs.existsSync(this.persistPath)) return false;
    try {
      const raw = JSON.parse(fs.readFileSync(this.persistPath, 'utf8')) as {
        scans?: ScanReport[];
        watchlist?: WatchlistItem[];
        reports?: CommunityReport[];
        payments?: PaymentRecord[];
        proUsers?: string[];
      };
      if (Array.isArray(raw.scans)) this.scans = raw.scans;
      if (Array.isArray(raw.watchlist)) this.watchlist = raw.watchlist;
      if (Array.isArray(raw.reports)) this.reports = raw.reports;
      if (Array.isArray(raw.payments)) {
        raw.payments.forEach((p) => this.payments.set(p.paymentId, p));
      }
      if (Array.isArray(raw.proUsers)) {
        raw.proUsers.forEach((u) => this.proUsers.add(u));
      }
      return this.reports.length > 0;
    } catch {
      return false;
    }
  }

  private saveToDisk(): void {
    if (!this.persistPath) return;
    try {
      fs.mkdirSync(path.dirname(this.persistPath), { recursive: true });
      fs.writeFileSync(
        this.persistPath,
        JSON.stringify(
          {
            scans: this.scans.slice(0, 50),
            watchlist: this.watchlist.slice(0, 200),
            reports: this.reports.slice(0, 100),
            payments: Array.from(this.payments.values()).slice(-100),
            proUsers: Array.from(this.proUsers)
          },
          null,
          2
        )
      );
    } catch {
      // Non-fatal on ephemeral read-only filesystems
    }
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
    this.saveToDisk();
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
    this.saveToDisk();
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
    this.saveToDisk();
    return item;
  }

  removeWatchlistItem(id: string, owner: string): boolean {
    const idx = this.watchlist.findIndex((w) => w.id === id && w.owner === owner);
    if (idx === -1) return false;
    this.watchlist.splice(idx, 1);
    this.saveToDisk();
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
    this.saveToDisk();
    return entry;
  }

  recordPayment(record: PaymentRecord): void {
    this.payments.set(record.paymentId, record);
    if (record.status === 'completed') {
      this.proUsers.add(record.username);
    }
    this.saveToDisk();
  }

  isProUser(username: string): boolean {
    return this.proUsers.has(username);
  }

  getPayments(limit = 20): PaymentRecord[] {
    return Array.from(this.payments.values()).slice(-limit).reverse();
  }
}
