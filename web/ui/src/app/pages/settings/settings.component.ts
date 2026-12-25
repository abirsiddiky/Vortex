import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DatePipe } from '@angular/common';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import { APIToken } from '../../models/vortex.models';
import { EmptyStateComponent } from '../../shared/empty-state.component';

@Component({
  selector: 'app-settings',
  imports: [FormsModule, DatePipe, EmptyStateComponent],
  styles: `
    .vtx-token-banner {
      margin-bottom: var(--space-4);
    }

    .vtx-token-code {
      word-break: break-all;
      flex: 1;
    }
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Settings</h1>
        <p class="vtx-page-subtitle">Security limits, default block behavior, and API access tokens</p>
      </div>
      <a class="vtx-btn" href="/api/v1/openapi.json" target="_blank" rel="noopener">OpenAPI specification</a>
    </div>

    <div class="vtx-stack">
      @if (cfg(); as c) {
        <div class="vtx-grid vtx-grid--2">
          <form class="vtx-panel" (ngSubmit)="saveSecurity()">
            <div class="vtx-panel__head">
              <h2 class="vtx-panel__title">Security and rate limiting</h2>
            </div>
            <div class="vtx-grid vtx-grid--2 vtx-mb-4">
              <div class="vtx-field">
                <label class="vtx-label" for="s-qps">Per-IP limit (queries per second)</label>
                <input id="s-qps" class="vtx-input vtx-num" type="number" name="rlqps" [(ngModel)]="c.security.rate_limit_qps" />
              </div>
              <div class="vtx-field">
                <label class="vtx-label" for="s-burst">Burst size</label>
                <input id="s-burst" class="vtx-input vtx-num" type="number" name="rlburst" [(ngModel)]="c.security.rate_limit_burst" />
              </div>
            </div>
            <div class="vtx-row vtx-mb-4">
              <label class="vtx-check"><input type="checkbox" name="rrl" [(ngModel)]="c.security.rrl_enabled" /> Response rate limiting (RRL)</label>
              <label class="vtx-check"><input type="checkbox" name="rebind" [(ngModel)]="c.security.dns_rebinding_protection" /> Block DNS rebinding</label>
              <label class="vtx-check"><input type="checkbox" name="anyudp" [(ngModel)]="c.security.refuse_any_udp" /> Refuse ANY over UDP</label>
            </div>
            <button class="vtx-btn vtx-btn--primary" type="submit">Apply security settings</button>
          </form>

          <form class="vtx-panel" (ngSubmit)="saveFilter()">
            <div class="vtx-panel__head">
              <h2 class="vtx-panel__title">Default filtering</h2>
            </div>
            <div class="vtx-field vtx-mb-4">
              <label class="vtx-label" for="f-mode">Response for blocked queries</label>
              <select id="f-mode" class="vtx-select" name="bmode" [(ngModel)]="c.filter.block_mode">
                <option value="zero_ip">Return 0.0.0.0 / ::</option>
                <option value="nxdomain">Return NXDOMAIN</option>
                <option value="refused">Return REFUSED</option>
                <option value="custom_ip">Return custom IP</option>
              </select>
            </div>
            <div class="vtx-row vtx-mb-4">
              <label class="vtx-check"><input type="checkbox" name="fen" [(ngModel)]="c.filter.enabled" /> Filtering enabled</label>
              <label class="vtx-check"><input type="checkbox" name="fcname" [(ngModel)]="c.filter.cname_cloaking" /> Check CNAME and HTTPS hints</label>
              <label class="vtx-check"><input type="checkbox" name="fsafe" [(ngModel)]="c.filter.safe_search" /> Enforce Safe Search globally</label>
            </div>
            <button class="vtx-btn vtx-btn--primary" type="submit">Apply filter settings</button>
          </form>
        </div>

        <form class="vtx-panel" (ngSubmit)="saveNetwork()">
          <div class="vtx-panel__head">
            <div>
              <h2 class="vtx-panel__title">Outbound network and IPv6</h2>
              <div class="vtx-panel__meta">Controls IPv6 behavior for blocklist downloads, encrypted upstreams, and recursive resolution</div>
            </div>
          </div>
          <div class="vtx-grid vtx-grid--2 vtx-mb-4">
            <div class="vtx-field">
              <label class="vtx-label" for="net-ipv6">IPv6 mode</label>
              <select id="net-ipv6" class="vtx-select" name="netipv6" [(ngModel)]="c.network.ipv6">
                <option value="auto">Auto (Happy Eyeballs with instant IPv4 fallback)</option>
                <option value="prefer-ipv4">Prefer IPv4 (try IPv4 first)</option>
                <option value="disable">Disable IPv6 (IPv4 only)</option>
              </select>
            </div>
            <div class="vtx-field">
              <label class="vtx-label" for="dns-aaaa">Client AAAA (IPv6) policy</label>
              <select id="dns-aaaa" class="vtx-select" name="dnsaaaa" [(ngModel)]="c.dns.aaaa_policy">
                <option value="pass">Pass through normally</option>
                <option value="filter-when-ipv6-down">Filter AAAA when IPv6 is down</option>
                <option value="always-filter">Always filter AAAA (return empty NOERROR)</option>
              </select>
            </div>
          </div>
          <button class="vtx-btn vtx-btn--primary" type="submit">Apply network settings</button>
        </form>
      }

      <section class="vtx-panel" aria-label="API tokens">
        <div class="vtx-panel__head">
          <h2 class="vtx-panel__title">API tokens</h2>
        </div>

        <form class="vtx-grid vtx-grid--3 vtx-mb-4" (ngSubmit)="createToken()">
          <input class="vtx-input" placeholder="Token name" name="tname" [(ngModel)]="tokenName" aria-label="Token name" required />
          <select class="vtx-select" name="trole" [(ngModel)]="tokenRole" aria-label="Token role">
            <option value="admin">Admin</option>
            <option value="readonly">Read-only</option>
          </select>
          <button class="vtx-btn vtx-btn--primary" type="submit">Generate token</button>
        </form>

        @if (createdToken()) {
          <div class="vtx-token-banner">
            <div class="vtx-label vtx-mb-3">Copy this token now. It is shown only once.</div>
            <div class="vtx-code-box">
              <code class="vtx-data vtx-token-code">{{ createdToken() }}</code>
              <button type="button" class="vtx-btn vtx-btn--compact" (click)="copyToken()">Copy</button>
            </div>
          </div>
        }

        @if (tokens().length > 0) {
          <div class="vtx-table-wrap">
            <table class="vtx-table vtx-table--stack">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Role</th>
                  <th>Created</th>
                  <th class="vtx-table__num">Action</th>
                </tr>
              </thead>
              <tbody>
                @for (t of tokens(); track t.id) {
                  <tr>
                    <td data-label="Name">{{ t.name }}</td>
                    <td data-label="Prefix" class="vtx-data">{{ t.prefix }}…</td>
                    <td data-label="Role">{{ t.role === 'admin' ? 'Admin' : 'Read-only' }}</td>
                    <td data-label="Created" class="vtx-data vtx-secondary">{{ t.created_at | date:'short' }}</td>
                    <td data-label="Action" class="vtx-table__num">
                      <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" (click)="revoke(t)">Revoke</button>
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        } @else {
          <vtx-empty-state [compact]="true" title="No API tokens created" guidance="Generate a bearer token above for scripts or automation." />
        }
      </section>
    </div>
  `,
})
export class SettingsComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly cfg = signal<any | null>(null);
  readonly tokens = signal<APIToken[]>([]);
  readonly createdToken = signal('');

  tokenName = '';
  tokenRole = 'admin';

  ngOnInit(): void {
    this.api.getConfig().subscribe((c) => {
      if (c && !c['network']) {
        c['network'] = { ipv6: 'auto' };
      }
      if (c && !c['dns']) {
        c['dns'] = { aaaa_policy: 'pass' };
      } else if (c && !c['dns'].aaaa_policy) {
        c['dns'].aaaa_policy = 'pass';
      }
      this.cfg.set(c);
    });
    this.loadTokens();
  }

  loadTokens(): void {
    this.api.listTokens().subscribe((ts) => this.tokens.set(ts || []));
  }

  saveSecurity(): void {
    this.api.updateConfig({ security: this.cfg().security }).subscribe({
      next: () => this.toast.show('Security settings applied'),
      error: (err) => this.toast.error(err?.error?.error || 'Could not update security settings.'),
    });
  }

  saveFilter(): void {
    this.api.updateConfig({ filter: this.cfg().filter }).subscribe({
      next: () => this.toast.show('Default filtering settings applied'),
      error: (err) => this.toast.error(err?.error?.error || 'Could not update filter settings.'),
    });
  }

  saveNetwork(): void {
    this.api.updateConfig({
      network: this.cfg().network,
      dns: { aaaa_policy: this.cfg().dns?.aaaa_policy || 'pass' },
    }).subscribe({
      next: () => this.toast.show('Network and AAAA settings applied'),
      error: (err) => this.toast.error(err?.error?.error || 'Could not update network settings.'),
    });
  }

  createToken(): void {
    this.api.createToken(this.tokenName, this.tokenRole, 365).subscribe({
      next: (res) => {
        this.createdToken.set(res.token);
        this.tokenName = '';
        this.toast.show('API token generated');
        this.loadTokens();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not generate API token.'),
    });
  }

  copyToken(): void {
    navigator.clipboard?.writeText(this.createdToken()).then(
      () => this.toast.show('Copied API token'),
      () => this.toast.error('Clipboard access is unavailable.'),
    );
  }

  revoke(t: APIToken): void {
    this.api.deleteToken(t.id).subscribe(() => {
      this.toast.show(`Revoked token ${t.name}`);
      this.loadTokens();
    });
  }
}
