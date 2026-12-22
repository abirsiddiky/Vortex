import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DecimalPipe } from '@angular/common';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import { UpstreamStats } from '../../models/vortex.models';
import { StatusChipComponent } from '../../shared/status-chip.component';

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
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Upstreams</h1>
        <p class="vtx-page-subtitle">Forwarding servers, encrypted transports, and iterative recursive resolution settings</p>
      </div>
      <button type="button" class="vtx-btn" (click)="load(true)">Check health</button>
    </div>

    <div class="vtx-stack">
      <div class="vtx-summary-strip">
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Resolution mode</span>
          <span class="vtx-summary-strip__value">{{ resolverCfg()?.mode === 'recursive' ? 'Recursive' : 'Forwarding' }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Healthy upstreams</span>
          <span class="vtx-summary-strip__value">{{ healthyCount() }} / {{ upstreams().length }}</span>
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
              </tr>
            </thead>
            <tbody>
              @for (u of upstreams(); track u.address) {
                <tr>
                  <td data-label="Name">{{ u.name }}</td>
                  <td data-label="Address" class="vtx-data">{{ u.address }}</td>
                  <td data-label="Protocol"><span class="vtx-tag">{{ u.protocol.toUpperCase() }}</span></td>
                  <td data-label="Health"><vtx-status-chip [status]="u.healthy ? 'cached' : 'blocked'" [label]="u.healthy ? 'Healthy' : 'Degraded'" /></td>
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
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      @if (resolverCfg()) {
        <form class="vtx-panel" (ngSubmit)="save()">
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
            <label class="vtx-check"><input type="checkbox" name="qmin" [(ngModel)]="resolverCfg()!.qname_minimization" /> Minimize QNAME</label>
            <label class="vtx-check"><input type="checkbox" name="ecs" [(ngModel)]="resolverCfg()!.ecs_enabled" /> Send EDNS Client Subnet</label>
          </div>

          <button class="vtx-btn vtx-btn--primary" type="submit">Apply resolver settings</button>
        </form>
      }
    </div>
  `,
})
export class UpstreamsComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly upstreams = signal<UpstreamStats[]>([]);
  readonly resolverCfg = signal<any | null>(null);

  readonly healthyCount = computed(() => this.upstreams().filter((u) => u.healthy).length);
  readonly totalForwarded = computed(() => this.upstreams().reduce((sum, u) => sum + u.queries, 0));
  readonly fastestRtt = computed(() => {
    const valid = this.upstreams().filter((u) => u.healthy && u.avg_rtt_ms > 0);
    if (!valid.length) return 0;
    return Math.min(...valid.map((u) => u.avg_rtt_ms));
  });
  readonly maxRtt = computed(() => Math.max(1, ...this.upstreams().map((u) => u.avg_rtt_ms)));

  ngOnInit(): void {
    this.load(false);
  }

  load(notify = false): void {
    this.api.getUpstreams().subscribe((u) => {
      this.upstreams.set(u || []);
      if (notify) this.toast.show('Upstream health refreshed');
    });
    this.api.getConfig().subscribe((cfg) => this.resolverCfg.set(cfg['resolver']));
  }

  rttPercent(rtt: number): number {
    if (rtt <= 0) return 0;
    return Math.max(6, Math.min(100, (rtt / this.maxRtt()) * 100));
  }

  save(): void {
    this.api.updateConfig({ resolver: this.resolverCfg() }).subscribe({
      next: () => {
        this.toast.show('Resolver settings applied');
        this.api.getUpstreams().subscribe((u) => this.upstreams.set(u || []));
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not update resolver settings.'),
    });
  }
}
