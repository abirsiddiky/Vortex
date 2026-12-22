import { Component, OnDestroy, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DatePipe, DecimalPipe } from '@angular/common';
import { Subscription } from 'rxjs';
import { ApiService } from '../../services/api.service';
import { RealtimeService } from '../../services/realtime.service';
import { ToastService } from '../../services/toast.service';
import { QueryEvent } from '../../models/vortex.models';
import { StatusChipComponent } from '../../shared/status-chip.component';
import { EmptyStateComponent } from '../../shared/empty-state.component';

@Component({
  selector: 'app-query-log',
  imports: [FormsModule, DatePipe, DecimalPipe, StatusChipComponent, EmptyStateComponent],
  styles: `
    .vtx-ql-row {
      cursor: pointer;
    }

    .vtx-ql-detail {
      background: var(--bg-rail);
    }

    .vtx-ql-detail td {
      padding: var(--space-3) var(--space-4) !important;
    }

    .vtx-ql-meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: var(--space-3);
      font-size: var(--text-xs);
    }

    .vtx-ql-meta-item {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .vtx-ql-loadmore {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      padding-top: var(--space-4);
      flex-wrap: wrap;
    }

    .vtx-ql-client-id {
      display: block;
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-ql-filter-actions {
      display: flex;
      align-items: flex-end;
      gap: var(--space-2);
    }
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Query log</h1>
        <p class="vtx-page-subtitle">Live and persisted DNS requests with rule provenance and direct allow or block actions</p>
      </div>
      <div class="vtx-actions">
        <button type="button" class="vtx-btn" [attr.aria-pressed]="paused()" (click)="paused.set(!paused())">
          {{ paused() ? 'Resume stream' : 'Pause stream' }}
        </button>
        <button type="button" class="vtx-btn" (click)="refresh()">Reload</button>
      </div>
    </div>

    <div class="vtx-stack">
      <form class="vtx-panel" (ngSubmit)="refresh()">
        <div class="vtx-grid vtx-grid--4">
          <div class="vtx-field">
            <label class="vtx-label" for="ql-search">Domain or client</label>
            <input
              id="ql-search"
              class="vtx-input"
              name="search"
              placeholder="Search"
              [ngModel]="search()"
              (ngModelChange)="search.set($event)"
            />
          </div>
          <div class="vtx-field">
            <label class="vtx-label" for="ql-status">Status</label>
            <select
              id="ql-status"
              class="vtx-select"
              name="status"
              [ngModel]="statusFilter()"
              (ngModelChange)="statusFilter.set($event); refresh()"
            >
              <option value="">All statuses</option>
              <option value="cached">Cached</option>
              <option value="forwarded">Forwarded</option>
              <option value="authoritative">Authoritative</option>
              <option value="blocked">Blocked</option>
              <option value="error">Error</option>
            </select>
          </div>
          <div class="vtx-field">
            <label class="vtx-label" for="ql-type">Record type</label>
            <select
              id="ql-type"
              class="vtx-select"
              name="type"
              [ngModel]="typeFilter()"
              (ngModelChange)="typeFilter.set($event); refresh()"
            >
              <option value="">All types</option>
              <option value="A">A</option>
              <option value="AAAA">AAAA</option>
              <option value="HTTPS">HTTPS</option>
              <option value="CNAME">CNAME</option>
              <option value="MX">MX</option>
              <option value="TXT">TXT</option>
              <option value="SRV">SRV</option>
              <option value="PTR">PTR</option>
            </select>
          </div>
          <div class="vtx-ql-filter-actions">
            <button type="submit" class="vtx-btn vtx-btn--primary">Search</button>
            @if (hasFilters()) {
              <button type="button" class="vtx-btn vtx-btn--ghost" (click)="clearFilters()">Clear</button>
            }
          </div>
        </div>
      </form>

      <section class="vtx-section" aria-label="DNS query results">
        @if (filtered().length > 0) {
          <div class="vtx-table-wrap">
            <table class="vtx-table vtx-table--stack">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Domain</th>
                  <th>Type</th>
                  <th>Client</th>
                  <th>Transport</th>
                  <th>Status</th>
                  <th class="vtx-table__num">Latency</th>
                  <th>Source</th>
                  <th class="vtx-table__num">Action</th>
                </tr>
              </thead>
              <tbody>
                @for (ev of filtered(); track ev.id) {
                  <tr
                    class="vtx-ql-row"
                    [class.vtx-table__row--selected]="expandedId() === ev.id"
                    (click)="toggleExpand(ev.id)"
                  >
                    <td data-label="Time" class="vtx-data vtx-secondary">{{ ev.timestamp | date:'HH:mm:ss.SSS' }}</td>
                    <td data-label="Domain" class="vtx-data">{{ ev.domain }}</td>
                    <td data-label="Type"><span class="vtx-tag">{{ ev.type }}</span></td>
                    <td data-label="Client" class="vtx-data">
                      {{ ev.client }}
                      @if (ev.client_id) {
                        <span class="vtx-ql-client-id">{{ ev.client_id }}</span>
                      }
                    </td>
                    <td data-label="Transport"><span class="vtx-tag">{{ (ev.protocol || 'udp').toUpperCase() }}</span></td>
                    <td data-label="Status"><vtx-status-chip [status]="ev.status" /></td>
                    <td data-label="Latency" class="vtx-table__num vtx-data">{{ ev.latency_ms | number:'1.2-2' }} ms</td>
                    <td data-label="Source" class="vtx-secondary">{{ sourceLabel(ev) }}</td>
                    <td data-label="Action" class="vtx-table__num">
                      @if (ev.status === 'blocked') {
                        <button
                          type="button"
                          class="vtx-btn vtx-btn--compact"
                          (click)="$event.stopPropagation(); quickRule('allow', ev.domain)"
                        >
                          Allow
                        </button>
                      } @else {
                        <button
                          type="button"
                          class="vtx-btn vtx-btn--compact vtx-btn--danger"
                          (click)="$event.stopPropagation(); quickRule('block', ev.domain)"
                        >
                          Block
                        </button>
                      }
                    </td>
                  </tr>
                  @if (expandedId() === ev.id) {
                    <tr class="vtx-ql-detail">
                      <td colspan="9">
                        <div class="vtx-ql-meta-grid">
                          <div class="vtx-ql-meta-item">
                            <span class="vtx-muted">Timestamp</span>
                            <span class="vtx-data">{{ ev.timestamp | date:'yyyy-MM-dd HH:mm:ss.SSS' }}</span>
                          </div>
                          <div class="vtx-ql-meta-item">
                            <span class="vtx-muted">Response code</span>
                            <span class="vtx-data">{{ ev.rcode }}</span>
                          </div>
                          <div class="vtx-ql-meta-item">
                            <span class="vtx-muted">Upstream / reason</span>
                            <span class="vtx-data">{{ ev.upstream || ev.reason || 'Local' }}</span>
                          </div>
                          <div class="vtx-ql-meta-item">
                            <span class="vtx-muted">Rule provenance</span>
                            <span class="vtx-data">
                              @if (ev.rule_source) {
                                {{ ev.rule_source }}{{ ev.rule_id ? ' #' + ev.rule_id : '' }}
                              } @else {
                                —
                              }
                            </span>
                          </div>
                          <div class="vtx-ql-meta-item">
                            <span class="vtx-muted">Quick copy</span>
                            <div>
                              <button type="button" class="vtx-btn vtx-btn--compact" (click)="copyDomain(ev.domain)">
                                Copy domain
                              </button>
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>

          <div class="vtx-ql-loadmore">
            <span class="vtx-secondary vtx-num">Showing {{ filtered().length | number }} queries</span>
            @if (nextBeforeId()) {
              <button type="button" class="vtx-btn" [disabled]="loadingMore()" (click)="loadOlder()">
                {{ loadingMore() ? 'Loading…' : 'Load older queries' }}
              </button>
            }
          </div>
        } @else {
          <vtx-empty-state
            title="No queries match the current filters"
            guidance="Set this server's IP as the DNS server on a device or router, or clear the filters above."
          />
        }
      </section>
    </div>
  `,
})
export class QueryLogComponent implements OnInit, OnDestroy {
  private readonly api = inject(ApiService);
  private readonly realtime = inject(RealtimeService);
  private readonly toast = inject(ToastService);
  private sub?: Subscription;

  readonly entries = signal<QueryEvent[]>([]);
  readonly paused = signal(false);
  readonly search = signal('');
  readonly statusFilter = signal('');
  readonly typeFilter = signal('');
  readonly expandedId = signal<number | null>(null);
  readonly nextBeforeId = signal<number | null>(null);
  readonly loadingMore = signal(false);

  readonly hasFilters = computed(
    () => !!(this.search().trim() || this.statusFilter() || this.typeFilter()),
  );

  readonly filtered = computed(() => {
    const q = this.search().toLowerCase().trim();
    const st = this.statusFilter();
    const tp = this.typeFilter();
    return this.entries().filter((ev) => {
      if (st && ev.status !== st) return false;
      if (tp && ev.type !== tp) return false;
      if (
        q &&
        !ev.domain.toLowerCase().includes(q) &&
        !ev.client.includes(q) &&
        !(ev.client_id || '').toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  });

  ngOnInit(): void {
    this.refresh();
    this.sub = this.realtime.queryStream$.subscribe((ev) => {
      if (this.paused()) return;
      this.entries.update((list) => {
        if (list.length > 0 && list[0].id === ev.id) return list;
        const next = [ev, ...list];
        return next.length > 400 ? next.slice(0, 400) : next;
      });
    });
  }

  ngOnDestroy(): void {
    this.sub?.unsubscribe();
  }

  refresh(): void {
    this.api
      .getQueryLog({
        search: this.search(),
        status: this.statusFilter(),
        type: this.typeFilter(),
        limit: 100,
      })
      .subscribe({
        next: (resp) => {
          this.entries.set(resp.body || []);
          const hdr = resp.headers.get('X-Next-Before-ID');
          this.nextBeforeId.set(hdr ? Number(hdr) : null);
        },
        error: () => this.toast.error('Could not load query log.'),
      });
  }

  loadOlder(): void {
    const cursor = this.nextBeforeId();
    if (!cursor) return;
    this.loadingMore.set(true);
    this.api
      .getQueryLog({
        search: this.search(),
        status: this.statusFilter(),
        type: this.typeFilter(),
        before_id: cursor,
        limit: 100,
      })
      .subscribe({
        next: (resp) => {
          const older = resp.body || [];
          this.entries.update((cur) => [...cur, ...older]);
          const hdr = resp.headers.get('X-Next-Before-ID');
          this.nextBeforeId.set(hdr ? Number(hdr) : null);
          this.loadingMore.set(false);
        },
        error: () => {
          this.loadingMore.set(false);
          this.toast.error('Could not load older query log entries.');
        },
      });
  }

  clearFilters(): void {
    this.search.set('');
    this.statusFilter.set('');
    this.typeFilter.set('');
    this.refresh();
  }

  toggleExpand(id: number): void {
    this.expandedId.set(this.expandedId() === id ? null : id);
  }

  sourceLabel(ev: QueryEvent): string {
    if (ev.reason) return ev.reason;
    if (ev.upstream) return ev.upstream;
    return 'Local';
  }

  quickRule(action: 'block' | 'allow', domain: string): void {
    const clean = domain.replace(/\.$/, '');
    this.api
      .createFilterRule({ action, pattern: clean, match_type: 'exact', enabled: true, comment: 'Added from query log' })
      .subscribe({
        next: () => this.toast.show(action === 'block' ? `Blocked ${clean}` : `Allowed ${clean}`),
        error: () => this.toast.error(`Could not add ${action} rule for ${clean}.`),
      });
  }

  copyDomain(domain: string): void {
    const clean = domain.replace(/\.$/, '');
    navigator.clipboard?.writeText(clean).then(
      () => this.toast.show(`Copied ${clean}`),
      () => this.toast.error('Clipboard access is unavailable in this browser context.'),
    );
  }
}
