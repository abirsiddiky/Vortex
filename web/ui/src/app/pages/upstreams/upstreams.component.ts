import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DecimalPipe } from '@angular/common';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import { UpstreamStats, UpstreamTestResult, UpstreamsState } from '../../models/vortex.models';
import { StatusChipComponent } from '../../shared/status-chip.component';

interface BulkPreviewRow {
  lineNo: number;
  raw: string;
  protocol: string;
  domains: string[];
  error?: string;
}

@Component({
  selector: 'app-upstreams',
  imports: [FormsModule, DecimalPipe, StatusChipComponent],
  styles: `
    .vtx-rtt-cell {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      justify-content: flex-end;
    }

    .vtx-rtt-bar {
      width: 56px;
      height: 4px;
      border-radius: var(--radius-pill);
      background: var(--bg-hover);
      overflow: hidden;
    }

    .vtx-rtt-fill {
      height: 100%;
      background: var(--status-forwarded);
      border-radius: var(--radius-pill);
    }

    .vtx-hint-row {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 6px;
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-hint-chip {
      background: var(--bg-rail);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
      padding: 2px 6px;
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      cursor: pointer;
    }

    .vtx-hint-chip:hover {
      border-color: var(--border-strong);
      color: var(--text-primary);
    }

    .vtx-test-result {
      margin-top: var(--space-3);
      padding: 10px 12px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-hairline);
      font-size: var(--text-xs);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
    }

    .vtx-test-result--ok {
      border-color: var(--status-cached);
      background: var(--status-cached-bg);
    }

    .vtx-test-result--fail {
      border-color: var(--status-blocked);
      background: var(--status-blocked-bg);
    }

    .vtx-col-up-actions {
      width: 230px;
      white-space: nowrap;
    }

    .vtx-col-up-actions .vtx-inline-actions {
      flex-wrap: nowrap;
      justify-content: flex-end;
    }

    .vtx-inline-confirm {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-row-disabled {
      opacity: 0.58;
    }

    .vtx-textarea {
      width: 100%;
      min-height: 110px;
      padding: 10px 12px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-hairline);
      background: var(--bg-rail);
      color: var(--text-primary);
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.5;
      resize: vertical;
    }

    .vtx-preview-list {
      margin-top: var(--space-3);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      padding: 8px 10px;
      background: var(--bg-rail);
      font-size: 12px;
      display: flex;
      flex-direction: column;
      gap: 4px;
      max-height: 180px;
      overflow-y: auto;
    }

    .vtx-preview-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .vtx-preview-err {
      color: var(--status-blocked);
    }
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Upstreams</h1>
        <p class="vtx-page-subtitle">Forwarding servers, domain-specific routes, bootstrap DNS, and recursive resolution settings</p>
      </div>
      <button type="button" class="vtx-btn" [disabled]="loadingHealth()" (click)="load(true)">
        {{ loadingHealth() ? 'Checking…' : 'Check health' }}
      </button>
    </div>

    <div class="vtx-stack">
      <div class="vtx-summary-strip">
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Resolution mode</span>
          <span class="vtx-summary-strip__value">{{ resolverCfg()?.mode === 'recursive' ? 'Recursive' : 'Forwarding' }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Healthy upstreams</span>
          <span class="vtx-summary-strip__value">{{ healthyCount() }} / {{ enabledCount() }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Fastest response</span>
          <span class="vtx-summary-strip__value">{{ fastestRtt() > 0 ? (fastestRtt() | number:'1.1-1') + ' ms' : '—' }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Forwarded queries</span>
          <span class="vtx-summary-strip__value">{{ totalForwarded() | number }}</span>
        </div>
      </div>

      <!-- Add / Edit Upstream Form -->
      <section class="vtx-panel" aria-label="Add or edit upstream server">
        <div class="vtx-panel__head">
          <div>
            <h2 class="vtx-panel__title">{{ editingId() ? 'Edit upstream server' : 'Add upstream server' }}</h2>
            <div class="vtx-panel__meta">Supports plain IP, UDP, TCP, DoT (tls://), DoH (https://), HTTP/3 (h3://), DoQ (quic://), DNS Stamps (sdns://), and AdGuard domain rules ([/example.com/]10.0.0.1)</div>
          </div>
          @if (editingId()) {
            <button type="button" class="vtx-btn vtx-btn--compact" (click)="cancelEdit()">Cancel edit</button>
          }
        </div>

        <form (ngSubmit)="saveUpstream()">
          <div class="vtx-grid vtx-grid--3 vtx-mb-3">
            <div class="vtx-field">
              <label class="vtx-label" for="up-name">Name</label>
              <input id="up-name" class="vtx-input" placeholder="Quad9 DoT" name="uname" [(ngModel)]="formName" />
            </div>
            <div class="vtx-field" style="grid-column: span 2;">
              <label class="vtx-label" for="up-addr">Address</label>
              <input
                id="up-addr"
                class="vtx-input vtx-data"
                placeholder="tls://dns.quad9.net or [/internal.lan/]192.168.1.1"
                name="uaddr"
                [ngModel]="formAddress()"
                (ngModelChange)="onAddressChange($event)"
                required
              />
            </div>
          </div>

          <div class="vtx-hint-row vtx-mb-3">
            <span>Examples:</span>
            <button type="button" class="vtx-hint-chip" (click)="applyExample('Quad9 DoT', 'tls://dns.quad9.net')">tls://dns.quad9.net</button>
            <button type="button" class="vtx-hint-chip" (click)="applyExample('Google DoH', 'https://dns.google/dns-query')">https://dns.google/dns-query</button>
            <button type="button" class="vtx-hint-chip" (click)="applyExample('AdGuard DoQ', 'quic://dns.adguard-dns.com')">quic://dns.adguard-dns.com</button>
            <button type="button" class="vtx-hint-chip" (click)="applyExample('Cloudflare H3', 'h3://cloudflare-dns.com/dns-query')">h3://cloudflare-dns.com/dns-query</button>
            <button type="button" class="vtx-hint-chip" (click)="applyExample('Internal LAN', '[/internal.lan/]192.168.1.1')">[/internal.lan/]192.168.1.1</button>
            <button type="button" class="vtx-hint-chip" (click)="applyExample('Default Override', '[/example.com/]#')">[/example.com/]#</button>
          </div>

          @if (addressValidationError()) {
            <div class="vtx-test-result vtx-test-result--fail vtx-mb-3">
              <span>{{ addressValidationError() }}</span>
            </div>
          }

          @if (testResult(); as tr) {
            <div class="vtx-test-result vtx-mb-3" [class.vtx-test-result--ok]="tr.ok" [class.vtx-test-result--fail]="!tr.ok">
              <div>
                @if (tr.ok) {
                  <strong>Test passed</strong> ({{ tr.protocol.toUpperCase() }}, {{ tr.latency_ms | number:'1.1-1' }} ms@if (tr.resolved_ip) {, resolved {{ tr.resolved_ip }}})
                } @else {
                  <strong>Test failed</strong> ({{ tr.protocol ? tr.protocol.toUpperCase() : 'invalid' }}): {{ tr.error || 'upstream unreachable' }}
                }
              </div>
              @if (!tr.ok) {
                <span class="vtx-secondary">Saving is still allowed, but queries may fail.</span>
              }
            </div>
          }

          <div class="vtx-inline-actions">
            <button
              type="button"
              class="vtx-btn"
              [disabled]="testingUpstream() || !formAddress().trim() || !!addressValidationError()"
              (click)="runTest()"
            >
              {{ testingUpstream() ? 'Testing…' : 'Test upstream' }}
            </button>
            <button
              type="submit"
              class="vtx-btn vtx-btn--primary"
              [disabled]="savingUpstream() || !formAddress().trim() || !!addressValidationError()"
            >
              @if (savingUpstream()) {
                Saving…
              } @else if (testResult() && !testResult()!.ok) {
                Save anyway
              } @else {
                {{ editingId() ? 'Update upstream' : 'Save upstream' }}
              }
            </button>
          </div>
        </form>
      </section>

      <!-- Configured Servers Health Table -->
      <section class="vtx-section" aria-label="Configured upstream servers">
        <div class="vtx-section__head">
          <h2 class="vtx-section__title">Configured servers</h2>
        </div>

        <div class="vtx-table-wrap">
          <table class="vtx-table vtx-table--stack">
            <thead>
              <tr>
                <th>Name</th>
                <th>Address</th>
                <th>Protocol</th>
                <th>Health</th>
                <th class="vtx-table__num">Response time</th>
                <th class="vtx-table__num">Queries</th>
                <th class="vtx-table__num">Won</th>
                <th class="vtx-table__num">Errors</th>
                <th class="vtx-table__num vtx-col-up-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              @for (u of upstreams(); track u.id || u.address) {
                <tr [class.vtx-row-disabled]="u.enabled === false">
                  <td data-label="Name">
                    <div>{{ u.name }}</div>
                    @if (u.domains && u.domains.length > 0) {
                      <div class="vtx-secondary" style="font-size:11px;">Domains: {{ u.domains.join(', ') }}</div>
                    }
                  </td>
                  <td data-label="Address" class="vtx-data">{{ u.address }}</td>
                  <td data-label="Protocol"><span class="vtx-tag">{{ (u.protocol || 'udp').toUpperCase() }}</span></td>
                  <td data-label="Health">
                    @if (u.enabled === false) {
                      <vtx-status-chip status="allowed" label="Disabled" />
                    } @else {
                      <vtx-status-chip [status]="u.healthy ? 'cached' : 'blocked'" [label]="u.healthy ? 'Healthy' : 'Degraded'" />
                    }
                  </td>
                  <td data-label="Response time" class="vtx-table__num vtx-data">
                    <span class="vtx-rtt-cell">
                      <span class="vtx-rtt-bar" aria-hidden="true">
                        <span class="vtx-rtt-fill" [style.width.%]="rttPercent(u.avg_rtt_ms)"></span>
                      </span>
                      <span>{{ u.avg_rtt_ms | number:'1.1-1' }} ms</span>
                    </span>
                  </td>
                  <td data-label="Queries" class="vtx-table__num">{{ u.queries | number }}</td>
                  <td data-label="Won" class="vtx-table__num">
                    {{ (u.won ?? 0) | number }}
                    @if ((u.cancelled ?? 0) > 0) {
                      <div class="vtx-secondary" style="font-size:11px;">{{ u.cancelled | number }} lost race</div>
                    }
                  </td>
                  <td data-label="Errors" class="vtx-table__num">{{ u.errors | number }}</td>
                  <td data-label="Actions" class="vtx-table__num vtx-col-up-actions">
                    @if (confirmDeleteId() === u.id) {
                      <div class="vtx-inline-confirm">
                        <span>Delete?</span>
                        <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" [disabled]="busyId() === u.id" (click)="confirmDelete(u)">
                          {{ busyId() === u.id ? 'Deleting…' : 'Yes' }}
                        </button>
                        <button type="button" class="vtx-btn vtx-btn--compact" [disabled]="busyId() === u.id" (click)="confirmDeleteId.set(null)">Cancel</button>
                      </div>
                    } @else {
                      <div class="vtx-inline-actions">
                        <button type="button" class="vtx-btn vtx-btn--compact" [disabled]="!u.id || busyId() === u.id" (click)="toggleEnabled(u)">
                          {{ u.enabled === false ? 'Enable' : 'Disable' }}
                        </button>
                        <button type="button" class="vtx-btn vtx-btn--compact" [disabled]="!u.id || busyId() === u.id" (click)="startEdit(u)">
                          Edit
                        </button>
                        <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" [disabled]="!u.id || busyId() === u.id" (click)="confirmDeleteId.set(u.id || null)">
                          Delete
                        </button>
                      </div>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <!-- Collapsible Advanced: Bootstrap DNS, Fallback Upstreams, AdGuard Bulk Edit -->
      <section class="vtx-panel" aria-label="Advanced upstream settings">
        <div class="vtx-panel__head">
          <div>
            <h2 class="vtx-panel__title">Advanced: bootstrap DNS, fallbacks, and bulk edit</h2>
            <div class="vtx-panel__meta">Plain-IP bootstrap resolvers, emergency fallback servers, and one-per-line AdGuard bulk editing</div>
          </div>
          <button type="button" class="vtx-btn vtx-btn--compact" (click)="showAdvanced.set(!showAdvanced())">
            {{ showAdvanced() ? 'Hide advanced' : 'Show advanced' }}
          </button>
        </div>

        @if (showAdvanced()) {
          <div class="vtx-stack">
            <div class="vtx-grid vtx-grid--2">
              <div class="vtx-field">
                <label class="vtx-label" for="boot-dns">Bootstrap DNS servers (plain IP, one per line)</label>
                <textarea id="boot-dns" class="vtx-textarea" [(ngModel)]="bootstrapText" placeholder="1.1.1.1&#10;9.9.9.9"></textarea>
                <div class="vtx-secondary" style="font-size:12px;margin-top:4px;">Used to resolve DoH/DoT/DoQ hostnames without circular dependence on Vortex.</div>
                <div style="margin-top:8px;">
                  <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--primary" [disabled]="savingBootstrap()" (click)="saveBootstrap()">
                    {{ savingBootstrap() ? 'Saving…' : 'Save bootstrap DNS' }}
                  </button>
                </div>
              </div>

              <div class="vtx-field">
                <label class="vtx-label" for="fb-ups">Fallback upstreams (used only when all main upstreams fail)</label>
                <textarea id="fb-ups" class="vtx-textarea" [(ngModel)]="fallbackText" placeholder="1.1.1.1&#10;9.9.9.9"></textarea>
                <div class="vtx-secondary" style="font-size:12px;margin-top:4px;">Leave empty to disable fallback servers.</div>
                <div style="margin-top:8px;">
                  <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--primary" [disabled]="savingFallback()" (click)="saveFallback()">
                    {{ savingFallback() ? 'Saving…' : 'Save fallback upstreams' }}
                  </button>
                </div>
              </div>
            </div>

            <div class="vtx-field">
              <label class="vtx-label" for="bulk-ups">Bulk edit primary upstreams (AdGuard syntax, one per line; # comments allowed)</label>
              <textarea
                id="bulk-ups"
                class="vtx-textarea"
                [ngModel]="bulkText()"
                (ngModelChange)="bulkText.set($event)"
                placeholder="https://1.1.1.1/dns-query&#10;tls://dns.quad9.net&#10;[/internal.lan/]192.168.1.1"
              ></textarea>

              @if (bulkPreview().length > 0) {
                <div class="vtx-preview-list" aria-label="Bulk edit parse preview">
                  @for (row of bulkPreview(); track row.lineNo) {
                    <div class="vtx-preview-row">
                      <span class="vtx-data">{{ row.raw }}</span>
                      @if (row.error) {
                        <span class="vtx-preview-err">Line {{ row.lineNo }}: {{ row.error }}</span>
                      } @else {
                        <span class="vtx-secondary">
                          {{ row.protocol.toUpperCase() }}@if (row.domains.length) { · domains: {{ row.domains.join(', ') }} }
                        </span>
                      }
                    </div>
                  }
                </div>
              }

              <div style="margin-top:8px;">
                <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--primary" [disabled]="savingBulk() || bulkHasErrors()" (click)="saveBulk()">
                  {{ savingBulk() ? 'Applying…' : 'Apply bulk list' }}
                </button>
              </div>
            </div>
          </div>
        }
      </section>

      <!-- Resolver Behavior Card (unchanged look & contract) -->
      @if (resolverCfg()) {
        <form class="vtx-panel" (ngSubmit)="saveResolverBehavior()">
          <div class="vtx-panel__head">
            <h2 class="vtx-panel__title">Resolver behavior</h2>
          </div>

          <div class="vtx-grid vtx-grid--3 vtx-mb-4">
            <div class="vtx-field">
              <label class="vtx-label" for="res-mode">Resolution mode</label>
              <select id="res-mode" class="vtx-select" name="mode" [(ngModel)]="resolverCfg()!.mode">
                <option value="forward">Forward to upstreams</option>
                <option value="recursive">Recursive from root hints</option>
              </select>
            </div>
            <div class="vtx-field">
              <label class="vtx-label" for="res-strat">Upstream selection</label>
              <select id="res-strat" class="vtx-select" name="strategy" [(ngModel)]="resolverCfg()!.strategy">
                <option value="fastest">Fastest average response</option>
                <option value="parallel">Query all in parallel</option>
                <option value="failover">Ordered failover</option>
                <option value="round_robin">Round robin</option>
              </select>
            </div>
            <div class="vtx-field">
              <label class="vtx-label" for="res-edns">EDNS0 UDP payload size (bytes)</label>
              <input id="res-edns" class="vtx-input vtx-num" type="number" name="edns0" [(ngModel)]="resolverCfg()!.edns0_udp_size" />
            </div>
          </div>

          <div class="vtx-row vtx-mb-4">
            <label class="vtx-check"><input type="checkbox" name="dnssec" [(ngModel)]="resolverCfg()!.dnssec_validate" /> Validate DNSSEC</label>
            <label class="vtx-check"><input type="checkbox" name="u0x20" [(ngModel)]="resolverCfg()!.use_0x20" /> Use 0x20 case randomization</label>
            <label
              class="vtx-check"
              [style.opacity]="resolverCfg()!.mode === 'recursive' ? 1 : 0.5"
              [title]="resolverCfg()!.mode === 'recursive' ? 'Send minimal labels to authoritative servers' : 'Only applies in recursive mode; ignored when forwarding'"
            >
              <input
                type="checkbox"
                name="qmin"
                [(ngModel)]="resolverCfg()!.qname_minimization"
                [disabled]="resolverCfg()!.mode !== 'recursive'"
              />
              Minimize QNAME
              @if (resolverCfg()!.mode !== 'recursive') {
                <span class="vtx-secondary" style="font-size:var(--text-xs);">(recursive mode only)</span>
              }
            </label>
            <label class="vtx-check"><input type="checkbox" name="ecs" [(ngModel)]="resolverCfg()!.ecs_enabled" /> Send EDNS Client Subnet</label>
          </div>

          <button class="vtx-btn vtx-btn--primary" type="submit" [disabled]="savingBehavior()">
            {{ savingBehavior() ? 'Applying…' : 'Apply resolver settings' }}
          </button>
        </form>
      }
    </div>
  `,
})
export class UpstreamsComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly upstreams = signal<UpstreamStats[]>([]);
  readonly fallbacks = signal<UpstreamStats[]>([]);
  readonly resolverCfg = signal<any | null>(null);

  readonly loadingHealth = signal(false);
  readonly testingUpstream = signal(false);
  readonly savingUpstream = signal(false);
  readonly savingBehavior = signal(false);
  readonly savingBootstrap = signal(false);
  readonly savingFallback = signal(false);
  readonly savingBulk = signal(false);

  readonly editingId = signal<string | null>(null);
  readonly confirmDeleteId = signal<string | null>(null);
  readonly busyId = signal<string | null>(null);
  readonly showAdvanced = signal(false);
  readonly testResult = signal<UpstreamTestResult | null>(null);

  formName = '';
  readonly formAddress = signal('');
  bootstrapText = '';
  fallbackText = '';
  readonly bulkText = signal('');

  readonly enabledCount = computed(() => this.upstreams().filter((u) => u.enabled !== false).length);
  readonly healthyCount = computed(() => this.upstreams().filter((u) => u.enabled !== false && u.healthy).length);
  readonly totalForwarded = computed(() => this.upstreams().reduce((sum, u) => sum + u.queries, 0));
  readonly fastestRtt = computed(() => {
    const valid = this.upstreams().filter((u) => u.enabled !== false && u.healthy && u.avg_rtt_ms > 0);
    if (!valid.length) return 0;
    return Math.min(...valid.map((u) => u.avg_rtt_ms));
  });
  readonly maxRtt = computed(() => Math.max(1, ...this.upstreams().map((u) => u.avg_rtt_ms)));

  readonly addressValidationError = computed(() => {
    const raw = this.formAddress().trim();
    if (!raw) return '';
    return this.validateAddressClient(raw).error || '';
  });

  readonly bulkPreview = computed<BulkPreviewRow[]>(() => {
    const lines = this.bulkText().split('\n');
    const out: BulkPreviewRow[] = [];
    lines.forEach((raw, idx) => {
      const s = raw.trim();
      if (!s || s.startsWith('#')) return;
      const parsed = this.validateAddressClient(s);
      out.push({
        lineNo: idx + 1,
        raw: s,
        protocol: parsed.protocol,
        domains: parsed.domains,
        error: parsed.error,
      });
    });
    return out;
  });

  readonly bulkHasErrors = computed(() => this.bulkPreview().some((r) => !!r.error));

  ngOnInit(): void {
    this.load(false);
  }

  private applyState(st: UpstreamsState): void {
    this.upstreams.set(st.upstreams || []);
    this.fallbacks.set(st.fallbacks || []);
    this.bootstrapText = (st.bootstrap_dns || []).join('\n');
    this.fallbackText = (st.fallbacks || []).map((f) => f.address).join('\n');
    this.bulkText.set((st.upstreams || []).map((u) => u.address).join('\n'));
  }

  load(notify = false): void {
    this.loadingHealth.set(true);
    this.api.listUpstreamsState().subscribe({
      next: (st) => {
        this.loadingHealth.set(false);
        this.applyState(st);
        if (notify) this.toast.show('Upstream health refreshed');
      },
      error: (err) => {
        this.loadingHealth.set(false);
        this.toast.error(err?.error?.error || 'Could not load upstreams.');
      },
    });
    this.api.getConfig().subscribe((cfg) => this.resolverCfg.set(cfg['resolver']));
  }

  rttPercent(rtt: number): number {
    if (rtt <= 0) return 0;
    return Math.max(6, Math.min(100, (rtt / this.maxRtt()) * 100));
  }

  onAddressChange(val: string): void {
    this.formAddress.set(val);
    this.testResult.set(null);
  }

  applyExample(name: string, addr: string): void {
    if (!this.formName.trim()) this.formName = name;
    this.formAddress.set(addr);
    this.testResult.set(null);
  }

  runTest(): void {
    const addr = this.formAddress().trim();
    if (!addr) return;
    this.testingUpstream.set(true);
    this.testResult.set(null);
    this.api.testUpstream(addr).subscribe({
      next: (res) => {
        this.testingUpstream.set(false);
        this.testResult.set(res);
      },
      error: (err) => {
        this.testingUpstream.set(false);
        this.testResult.set({
          ok: false,
          address: addr,
          protocol: '',
          latency_ms: 0,
          error: err?.error?.error || 'Upstream test request failed.',
        });
      },
    });
  }

  saveUpstream(): void {
    const addr = this.formAddress().trim();
    if (!addr || this.addressValidationError()) return;
    const name = this.formName.trim() || addr;
    const editID = this.editingId();
    this.savingUpstream.set(true);

    if (editID) {
      this.api.patchUpstream(editID, { name, address: addr }).subscribe({
        next: (st) => {
          this.savingUpstream.set(false);
          this.applyState(st);
          this.cancelEdit();
          this.toast.show(`Updated ${name}`);
        },
        error: (err) => {
          this.savingUpstream.set(false);
          this.toast.error(err?.error?.error || 'Could not update upstream.');
        },
      });
    } else {
      this.api.createUpstream({ name, address: addr, enabled: true }).subscribe({
        next: (res) => {
          this.savingUpstream.set(false);
          this.applyState(res.state);
          this.formName = '';
          this.formAddress.set('');
          this.testResult.set(null);
          this.toast.show(`Added ${name}`);
        },
        error: (err) => {
          this.savingUpstream.set(false);
          this.toast.error(err?.error?.error || 'Could not add upstream.');
        },
      });
    }
  }

  startEdit(u: UpstreamStats): void {
    if (!u.id) return;
    this.editingId.set(u.id);
    this.formName = u.name;
    this.formAddress.set(u.address);
    this.testResult.set(null);
  }

  cancelEdit(): void {
    this.editingId.set(null);
    this.formName = '';
    this.formAddress.set('');
    this.testResult.set(null);
  }

  toggleEnabled(u: UpstreamStats): void {
    if (!u.id) return;
    const nextEnabled = u.enabled === false;
    this.busyId.set(u.id);
    this.api.patchUpstream(u.id, { enabled: nextEnabled }).subscribe({
      next: (st) => {
        this.busyId.set(null);
        this.applyState(st);
        this.toast.show(`${u.name} ${nextEnabled ? 'enabled' : 'disabled'}`);
      },
      error: (err) => {
        this.busyId.set(null);
        this.toast.error(err?.error?.error || `Could not ${nextEnabled ? 'enable' : 'disable'} ${u.name}.`);
      },
    });
  }

  confirmDelete(u: UpstreamStats): void {
    if (!u.id) return;
    this.busyId.set(u.id);
    this.api.deleteUpstream(u.id).subscribe({
      next: (st) => {
        this.busyId.set(null);
        this.confirmDeleteId.set(null);
        this.applyState(st);
        this.toast.show(`Deleted ${u.name}`);
      },
      error: (err) => {
        this.busyId.set(null);
        this.confirmDeleteId.set(null);
        this.toast.error(err?.error?.error || `Could not delete ${u.name}.`);
      },
    });
  }

  saveBootstrap(): void {
    const servers = this.bootstrapText
      .split('\n')
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith('#'));
    this.savingBootstrap.set(true);
    this.api.setBootstrapDNS(servers).subscribe({
      next: (st) => {
        this.savingBootstrap.set(false);
        this.applyState(st);
        this.toast.show('Bootstrap DNS servers saved');
      },
      error: (err) => {
        this.savingBootstrap.set(false);
        this.toast.error(err?.error?.error || 'Could not update bootstrap DNS.');
      },
    });
  }

  saveFallback(): void {
    const lines = this.fallbackText
      .split('\n')
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith('#'));
    this.savingFallback.set(true);
    this.api.setFallbackUpstreams(lines).subscribe({
      next: (st) => {
        this.savingFallback.set(false);
        this.applyState(st);
        this.toast.show('Fallback upstreams saved');
      },
      error: (err) => {
        this.savingFallback.set(false);
        this.toast.error(err?.error?.error || 'Could not update fallback upstreams.');
      },
    });
  }

  saveBulk(): void {
    const lines = this.bulkText().split('\n');
    this.savingBulk.set(true);
    this.api.bulkSetUpstreams(lines).subscribe({
      next: (st) => {
        this.savingBulk.set(false);
        this.applyState(st);
        this.toast.show('Upstream list applied');
      },
      error: (err) => {
        this.savingBulk.set(false);
        this.toast.error(err?.error?.error || 'Could not apply bulk upstreams.');
      },
    });
  }

  saveResolverBehavior(): void {
    this.savingBehavior.set(true);
    this.api.updateConfig({ resolver: this.resolverCfg() }).subscribe({
      next: () => {
        this.savingBehavior.set(false);
        this.toast.show('Resolver settings applied');
        this.load(false);
      },
      error: (err) => {
        this.savingBehavior.set(false);
        this.toast.error(err?.error?.error || 'Could not update resolver settings.');
      },
    });
  }

  private validateAddressClient(raw: string): { protocol: string; domains: string[]; error?: string } {
    let s = raw.trim();
    const domains: string[] = [];
    if (s.startsWith('[/')) {
      const end = s.indexOf('/]', 2);
      if (end < 0) {
        return { protocol: '', domains, error: "Malformed domain rule (missing '/]')." };
      }
      const domPart = s.slice(2, end);
      if (domPart) {
        for (const d of domPart.split('/')) {
          if (d.trim()) domains.push(d.trim().toLowerCase());
        }
      }
      s = s.slice(end + 2).trim();
      if (!s) {
        return { protocol: '', domains, error: 'Missing upstream address after domain rule.' };
      }
      if (s === '#') {
        return { protocol: 'default', domains };
      }
    }

    const lower = s.toLowerCase();
    if (lower.startsWith('sdns://')) {
      if (s.length < 16) return { protocol: 'sdns', domains, error: 'DNS stamp looks too short.' };
      return { protocol: 'sdns', domains };
    }
    if (lower.startsWith('https://')) return { protocol: 'doh', domains };
    if (lower.startsWith('h3://')) return { protocol: 'h3', domains };
    if (lower.startsWith('tls://')) return { protocol: 'dot', domains };
    if (lower.startsWith('quic://')) return { protocol: 'doq', domains };
    if (lower.startsWith('tcp://')) return { protocol: 'tcp', domains };
    if (lower.startsWith('udp://')) return { protocol: 'udp', domains };
    if (s.includes('://')) {
      return { protocol: '', domains, error: 'Unsupported scheme (use udp://, tcp://, tls://, https://, h3://, quic://, or sdns://).' };
    }
    // Plain IPv4/IPv6 with optional port
    if (/^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$/.test(s) || /^\[?[0-9a-fA-F:]+\]?(:\d{1,5})?$/.test(s)) {
      return { protocol: 'udp', domains };
    }
    return { protocol: '', domains, error: 'Enter an IP address (e.g. 1.1.1.1) or URL (tls://, https://, quic://, h3://, sdns://).' };
  }
}
