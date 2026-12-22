import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DecimalPipe } from '@angular/common';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import {
  Blocklist,
  CatalogBlocklist,
  DNSRewrite,
  FilterRule,
  ServiceDefinition,
} from '../../models/vortex.models';
import { StatusChipComponent } from '../../shared/status-chip.component';
import { EmptyStateComponent } from '../../shared/empty-state.component';

type FilterTab = 'lists' | 'services' | 'rules' | 'rewrites';

@Component({
  selector: 'app-filtering',
  imports: [FormsModule, DecimalPipe, StatusChipComponent, EmptyStateComponent],
  styles: `
    .vtx-toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      margin-bottom: var(--space-4);
      min-width: 0;
    }

    .vtx-search-box {
      max-width: 240px;
      width: 100%;
    }

    .vtx-catalog-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(min(290px, 100%), 1fr));
      gap: var(--space-3);
    }

    .vtx-catalog-item {
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: var(--space-3);
      padding: var(--space-3) var(--space-4);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      background: var(--bg-rail);
      transition: border-color var(--dur-fast) var(--ease-out);
    }

    .vtx-catalog-item:hover {
      border-color: var(--border-strong);
    }

    .vtx-catalog-item__head {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: var(--space-2);
    }

    .vtx-catalog-item__title {
      font-size: var(--text-sm);
      font-weight: 500;
      color: var(--text-primary);
    }

    .vtx-catalog-item__desc {
      margin: 4px 0 0;
      font-size: var(--text-xs);
      color: var(--text-secondary);
      line-height: 1.45;
    }

    .vtx-catalog-item__foot {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-2);
      padding-top: var(--space-2);
      border-top: 1px solid var(--border-hairline);
    }

    .vtx-services-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(min(220px, 100%), 1fr));
      gap: var(--space-2);
    }

    @media (max-width: 720px) {
      .vtx-search-box {
        max-width: none;
      }
    }

    .vtx-service-card {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      width: 100%;
      padding: 12px 14px;
      text-align: left;
      font-family: inherit;
      border: 1px solid var(--border-hairline);
      border-left: 2px solid transparent;
      border-radius: var(--radius-md);
      background: var(--bg-rail);
      color: var(--text-primary);
      cursor: pointer;
      transition: background-color var(--dur-fast) var(--ease-out),
        border-color var(--dur-fast) var(--ease-out);
    }

    .vtx-service-card:hover {
      background: var(--bg-hover);
      border-color: var(--border-strong);
    }

    .vtx-service-card--blocked {
      border-left-color: var(--status-blocked);
      background: var(--status-blocked-bg);
    }

    .vtx-service-card--pending {
      opacity: 0.72;
      cursor: progress;
    }

    .vtx-service-card__name {
      font-size: var(--text-sm);
      font-weight: 500;
      color: var(--text-primary);
    }

    .vtx-service-card__meta {
      font-size: var(--text-xs);
      color: var(--text-secondary);
      margin-top: 2px;
    }

    .vtx-list-error {
      font-size: var(--text-xs);
      color: var(--status-blocked);
      margin-top: 4px;
      line-height: 1.4;
      word-break: break-word;
    }

    .vtx-list-error__toggle {
      background: none;
      border: 0;
      padding: 0;
      margin-left: 6px;
      color: var(--text-secondary);
      text-decoration: underline;
      font-size: var(--text-xs);
      cursor: pointer;
    }

    .vtx-list-error__raw {
      margin-top: 4px;
      padding: 6px 8px;
      border-radius: var(--radius-sm);
      background: var(--bg-rail);
      border: 1px solid var(--border-hairline);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      word-break: break-all;
      max-width: 520px;
    }

    .vtx-col-actions {
      width: 250px;
      white-space: nowrap;
    }

    .vtx-col-actions .vtx-inline-actions {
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

    .vtx-list-col {
      max-width: 440px;
      word-break: break-word;
    }
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Filtering</h1>
        <p class="vtx-page-subtitle vtx-num">
          {{ status().rule_count | number }} rules active using {{ (status().memory_bytes / 1048576) | number:'1.2-2' }} MB of memory
        </p>
      </div>
      <div class="vtx-actions">
        <div class="vtx-segmented" role="tablist" aria-label="Filtering sections">
          <button type="button" class="vtx-segmented__item" role="tab" [attr.aria-pressed]="activeTab() === 'lists'" (click)="activeTab.set('lists')">
            Blocklists ({{ lists().length }})
          </button>
          <button type="button" class="vtx-segmented__item" role="tab" [attr.aria-pressed]="activeTab() === 'services'" (click)="activeTab.set('services')">
            Services ({{ blockedServices().size }})
          </button>
          <button type="button" class="vtx-segmented__item" role="tab" [attr.aria-pressed]="activeTab() === 'rules'" (click)="activeTab.set('rules')">
            Rules ({{ rules().length }})
          </button>
          <button type="button" class="vtx-segmented__item" role="tab" [attr.aria-pressed]="activeTab() === 'rewrites'" (click)="activeTab.set('rewrites')">
            Rewrites ({{ rewrites().length }})
          </button>
        </div>
      </div>
    </div>

    @if (activeTab() === 'lists') {
      <div class="vtx-stack">
        <section class="vtx-panel" aria-label="Curated blocklist catalog">
          <div class="vtx-panel__head">
            <div>
              <h2 class="vtx-panel__title">Choose from catalog</h2>
              <div class="vtx-panel__meta">Subscribe to vetted ad, privacy, malware, and allowlist feeds with one click</div>
            </div>
            <button type="button" class="vtx-btn vtx-btn--compact" (click)="showCatalog.set(!showCatalog())">
              {{ showCatalog() ? 'Hide catalog' : 'Browse catalog' }}
            </button>
          </div>

          @if (showCatalog()) {
            <div class="vtx-toolbar">
              <div class="vtx-segmented" role="group" aria-label="Catalog category">
                @for (cat of catalogCategories; track cat.id) {
                  <button
                    type="button"
                    class="vtx-segmented__item"
                    [attr.aria-pressed]="catalogCategory() === cat.id"
                    (click)="catalogCategory.set(cat.id)"
                  >
                    {{ cat.label }}
                  </button>
                }
              </div>
              <input
                class="vtx-input vtx-search-box"
                placeholder="Search"
                aria-label="Filter blocklist catalog"
                [ngModel]="catalogSearch()"
                (ngModelChange)="catalogSearch.set($event)"
              />
            </div>

            <div class="vtx-catalog-grid">
              @for (item of filteredCatalog(); track item.id) {
                <div class="vtx-catalog-item">
                  <div>
                    <div class="vtx-catalog-item__head">
                      <span class="vtx-catalog-item__title">{{ item.name }}</span>
                      @if (item.recommended) {
                        <span class="vtx-tag">Recommended</span>
                      } @else {
                        <span class="vtx-tag">{{ item.category }}</span>
                      }
                    </div>
                    <p class="vtx-catalog-item__desc">{{ item.description }}</p>
                  </div>
                  <div class="vtx-catalog-item__foot">
                    <span class="vtx-secondary" style="font-size:12px;">
                      {{ item.list_type === 'allow' ? 'Allowlist' : 'Blocklist' }}, {{ item.format }}
                    </span>
                    @if (item.installed) {
                      <button type="button" class="vtx-btn vtx-btn--compact" disabled>Subscribed</button>
                    } @else {
                      <button
                        type="button"
                        class="vtx-btn vtx-btn--primary vtx-btn--compact"
                        [disabled]="subscribingId() === item.id"
                        (click)="subscribeFromCatalog(item)"
                      >
                        {{ subscribingId() === item.id ? 'Adding…' : 'Add list' }}
                      </button>
                    }
                  </div>
                </div>
              }
            </div>
          }
        </section>

        <section class="vtx-panel" aria-label="Blocklist subscriptions">
          <div class="vtx-panel__head">
            <h2 class="vtx-panel__title">Active subscriptions</h2>
            <button type="button" class="vtx-btn vtx-btn--compact" [disabled]="refreshingAll()" (click)="refreshAll()">
              {{ refreshingAll() ? 'Updating all…' : 'Update all lists' }}
            </button>
          </div>

          <form class="vtx-grid vtx-grid--4 vtx-mb-4" (ngSubmit)="addList()">
            <input class="vtx-input" placeholder="List name" name="lname" [(ngModel)]="newList.name" aria-label="Blocklist name" required />
            <input class="vtx-input vtx-data" placeholder="https://example.com/list.txt" name="lurl" [(ngModel)]="newList.url" aria-label="Blocklist URL" required />
            <select class="vtx-select" name="ltype" [(ngModel)]="newList.list_type" aria-label="List type">
              <option value="block">Blocklist</option>
              <option value="allow">Allowlist</option>
            </select>
            <button class="vtx-btn vtx-btn--primary" type="submit">Add custom URL</button>
          </form>

          @if (lists().length > 0) {
            <div class="vtx-table-wrap">
              <table class="vtx-table vtx-table--stack">
                <thead>
                  <tr>
                    <th>List</th>
                    <th>Type</th>
                    <th class="vtx-table__num">Rules</th>
                    <th>State</th>
                    <th class="vtx-table__num vtx-col-actions">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  @for (l of lists(); track l.id) {
                    <tr>
                      <td data-label="List" class="vtx-list-col">
                        <div>{{ l.name }}</div>
                        <div class="vtx-secondary" style="font-size:12px;">
                          {{ l.format }}@if (l.last_success_at || l.last_updated) { — Last updated {{ timeAgo(l.last_success_at || l.last_updated) }} }
                        </div>
                        @if (l.last_error_friendly || l.last_error) {
                          <div class="vtx-list-error">
                            <span>{{ l.last_error_friendly || l.last_error }}</span>
                            @if (l.next_retry_at) {
                              <span> {{ retryHint(l.next_retry_at) }}</span>
                            }
                            @if (l.last_error) {
                              <button type="button" class="vtx-list-error__toggle" (click)="toggleErrorDetails(l.id)">
                                {{ isErrorExpanded(l.id) ? 'Hide details' : 'Details' }}
                              </button>
                            }
                            @if (isErrorExpanded(l.id) && l.last_error) {
                              <div class="vtx-list-error__raw">{{ l.last_error }}</div>
                            }
                          </div>
                        }
                      </td>
                      <td data-label="Type">
                        <vtx-status-chip [status]="l.list_type === 'allow' ? 'allowed' : 'blocked'" [label]="l.list_type === 'allow' ? 'Allowlist' : 'Blocklist'" />
                      </td>
                      <td data-label="Rules" class="vtx-table__num">{{ l.rule_count | number }}</td>
                      <td data-label="State">
                        <vtx-status-chip [status]="listStateStatus(l)" [label]="listStateLabel(l)" />
                      </td>
                      <td data-label="Actions" class="vtx-table__num vtx-col-actions">
                        @if (pendingDeleteList()?.id === l.id) {
                          <div class="vtx-inline-confirm">
                            <span>Delete this list?</span>
                            <button
                              type="button"
                              class="vtx-btn vtx-btn--compact vtx-btn--danger"
                              [disabled]="isListBusy(l.id)"
                              (click)="confirmDeleteList()"
                            >
                              {{ listPendingOp(l.id) === 'delete' ? 'Deleting…' : 'Yes' }}
                            </button>
                            <button
                              type="button"
                              class="vtx-btn vtx-btn--compact"
                              [disabled]="isListBusy(l.id)"
                              (click)="pendingDeleteList.set(null)"
                            >
                              Cancel
                            </button>
                          </div>
                        } @else {
                          <div class="vtx-inline-actions">
                            <button
                              type="button"
                              class="vtx-btn vtx-btn--compact"
                              [disabled]="isListBusy(l.id)"
                              (click)="toggleList(l)"
                            >
                              @if (listPendingOp(l.id) === 'toggle') {
                                {{ l.enabled ? 'Enabling…' : 'Disabling…' }}
                              } @else {
                                {{ l.enabled ? 'Disable' : 'Enable' }}
                              }
                            </button>
                            <button
                              type="button"
                              class="vtx-btn vtx-btn--compact"
                              [disabled]="isListBusy(l.id)"
                              (click)="refreshList(l)"
                            >
                              {{ listPendingOp(l.id) === 'refresh' ? 'Updating…' : (l.state === 'failed' ? 'Retry now' : 'Update') }}
                            </button>
                            <button
                              type="button"
                              class="vtx-btn vtx-btn--compact vtx-btn--danger"
                              [disabled]="isListBusy(l.id)"
                              (click)="pendingDeleteList.set(l)"
                            >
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
          } @else {
            <vtx-empty-state [compact]="true" title="No blocklist subscriptions" guidance="Pick a recommended list from the catalog above or paste any hosts, domains, or Adblock URL." />
          }
        </section>
      </div>
    }

    @if (activeTab() === 'services') {
      <section class="vtx-panel" aria-label="Blocked services">
        <div class="vtx-panel__head">
          <div>
            <h2 class="vtx-panel__title">Blocked services</h2>
            <div class="vtx-panel__meta">
              {{ blockedServices().size }} of {{ serviceCatalog().length }} services blocked globally. Custom allow rules override blocked services.
            </div>
          </div>
          @if (blockedServices().size > 0) {
            <button type="button" class="vtx-btn vtx-btn--compact" [disabled]="savingServices()" (click)="clearAllServices()">Unblock all</button>
          }
        </div>

        <div class="vtx-toolbar">
          <div class="vtx-segmented" role="group" aria-label="Service category">
            @for (cat of serviceCategories; track cat.id) {
              <button
                type="button"
                class="vtx-segmented__item"
                [attr.aria-pressed]="serviceCategory() === cat.id"
                (click)="serviceCategory.set(cat.id)"
              >
                {{ cat.label }}
              </button>
            }
          </div>
          <input
            class="vtx-input vtx-search-box"
            placeholder="Search"
            aria-label="Search services"
            [ngModel]="serviceSearch()"
            (ngModelChange)="serviceSearch.set($event)"
          />
        </div>

        <div class="vtx-services-grid">
          @for (svc of filteredServices(); track svc.id) {
            <button
              type="button"
              role="switch"
              class="vtx-service-card"
              [class.vtx-service-card--blocked]="isServiceBlocked(svc.id)"
              [class.vtx-service-card--pending]="isServicePending(svc.id)"
              [attr.aria-checked]="isServiceBlocked(svc.id)"
              [disabled]="isServicePending(svc.id) || savingServices()"
              (click)="toggleService(svc)"
            >
              <div>
                <div class="vtx-service-card__name">{{ svc.name }}</div>
                <div class="vtx-service-card__meta">
                  @if (isServicePending(svc.id)) {
                    Saving…
                  } @else {
                    {{ svc.category }}, {{ svc.domain_count }} domains
                  }
                </div>
              </div>
              <span class="vtx-switch" [class.vtx-switch--on]="isServiceBlocked(svc.id)" aria-hidden="true">
                <span class="vtx-switch__thumb"></span>
              </span>
            </button>
          }
        </div>
      </section>
    }

    @if (activeTab() === 'rules') {
      <section class="vtx-panel" aria-label="Custom filter rules">
        <div class="vtx-panel__head">
          <div>
            <h2 class="vtx-panel__title">Custom rules</h2>
            <div class="vtx-panel__meta">Supports exact, wildcard, regex, and Adblock modifiers ($important, $dnstype, $client, $dnsrewrite)</div>
          </div>
        </div>

        <form class="vtx-grid vtx-grid--4 vtx-mb-4" (ngSubmit)="addRule()">
          <select class="vtx-select" name="raction" [(ngModel)]="newRule.action" aria-label="Rule action">
            <option value="block">Block</option>
            <option value="allow">Allow</option>
          </select>
          <select class="vtx-select" name="rmatch" [(ngModel)]="newRule.match_type" aria-label="Match type">
            <option value="wildcard">Wildcard</option>
            <option value="exact">Exact</option>
            <option value="adblock">Adblock</option>
            <option value="regex">Regex</option>
          </select>
          <input class="vtx-input vtx-data" placeholder="ads.example.com or ||site.com^$dnstype=HTTPS" name="rpat" [(ngModel)]="newRule.pattern" aria-label="Domain or pattern" required />
          <button class="vtx-btn vtx-btn--primary" type="submit">Add rule</button>
        </form>

        @if (rules().length > 0) {
          <div class="vtx-table-wrap">
            <table class="vtx-table vtx-table--stack">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Match</th>
                  <th>Pattern</th>
                  <th class="vtx-table__num">Remove</th>
                </tr>
              </thead>
              <tbody>
                @for (r of rules(); track r.id) {
                  <tr>
                    <td data-label="Action"><vtx-status-chip [status]="r.action === 'allow' ? 'allowed' : 'blocked'" /></td>
                    <td data-label="Match"><span class="vtx-tag">{{ r.match_type }}</span></td>
                    <td data-label="Pattern" class="vtx-data">{{ r.pattern }}</td>
                    <td data-label="Remove" class="vtx-table__num">
                      <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" (click)="deleteRule(r.id)">Delete</button>
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        } @else {
          <vtx-empty-state [compact]="true" title="No custom rules yet" guidance="Add an allowlist or blocklist rule above. Allow rules take priority over blocklists and blocked services." />
        }
      </section>
    }

    @if (activeTab() === 'rewrites') {
      <section class="vtx-panel" aria-label="DNS rewrites">
        <div class="vtx-panel__head">
          <div>
            <h2 class="vtx-panel__title">DNS rewrites</h2>
            <div class="vtx-panel__meta">Map exact or wildcard domains (*.home.lan) directly to an IPv4, IPv6, or CNAME target</div>
          </div>
        </div>

        <form class="vtx-grid vtx-grid--3 vtx-mb-4" (ngSubmit)="addRewrite()">
          <input class="vtx-input vtx-data" placeholder="nas.home.lan or *.lab.local" name="rwdom" [(ngModel)]="newRewrite.domain" aria-label="Domain to rewrite" required />
          <input class="vtx-input vtx-data" placeholder="192.168.1.50 or target.example.com" name="rwans" [(ngModel)]="newRewrite.answer" aria-label="Target IP or hostname" required />
          <button class="vtx-btn vtx-btn--primary" type="submit">Add rewrite</button>
        </form>

        @if (rewrites().length > 0) {
          <div class="vtx-table-wrap">
            <table class="vtx-table vtx-table--stack">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Answer</th>
                  <th class="vtx-table__num">Remove</th>
                </tr>
              </thead>
              <tbody>
                @for (rw of rewrites(); track rw.id) {
                  <tr>
                    <td data-label="Domain" class="vtx-data">{{ rw.domain }}</td>
                    <td data-label="Answer" class="vtx-data">{{ rw.answer }}</td>
                    <td data-label="Remove" class="vtx-table__num">
                      <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" (click)="deleteRewrite(rw.id)">Delete</button>
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        } @else {
          <vtx-empty-state [compact]="true" title="No DNS rewrites configured" guidance="Add a local domain rewrite above to override DNS answers for home servers or lab services." />
        }
      </section>
    }
  `,
})
export class FilteringComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly activeTab = signal<FilterTab>('lists');
  readonly showCatalog = signal(true);
  readonly catalogCategory = signal<string>('all');
  readonly catalogSearch = signal('');
  readonly subscribingId = signal<string | null>(null);
  readonly pendingDeleteList = signal<Blocklist | null>(null);
  readonly pendingListOps = signal<Record<number, 'toggle' | 'refresh' | 'delete'>>({});
  readonly refreshingAll = signal(false);
  readonly expandedErrors = signal<Set<number>>(new Set());

  readonly serviceCategory = signal<string>('all');
  readonly serviceSearch = signal('');
  readonly savingServices = signal(false);
  readonly pendingServices = signal<Set<string>>(new Set());

  readonly lists = signal<Blocklist[]>([]);
  readonly catalog = signal<CatalogBlocklist[]>([]);
  readonly serviceCatalog = signal<ServiceDefinition[]>([]);
  readonly blockedServices = signal<Set<string>>(new Set());
  readonly rules = signal<FilterRule[]>([]);
  readonly rewrites = signal<DNSRewrite[]>([]);
  readonly status = signal({ rule_count: 0, memory_bytes: 0 });

  readonly catalogCategories = [
    { id: 'all', label: 'All' },
    { id: 'general', label: 'General' },
    { id: 'privacy', label: 'Privacy' },
    { id: 'security', label: 'Security' },
    { id: 'annoyances', label: 'Annoyances' },
    { id: 'allowlist', label: 'Allowlists' },
  ];

  readonly serviceCategories = [
    { id: 'all', label: 'All' },
    { id: 'video', label: 'Video' },
    { id: 'social', label: 'Social' },
    { id: 'messaging', label: 'Messaging' },
    { id: 'gaming', label: 'Gaming' },
    { id: 'ai', label: 'AI' },
    { id: 'shopping', label: 'Shopping' },
  ];

  readonly filteredCatalog = computed(() => {
    const cat = this.catalogCategory();
    const q = this.catalogSearch().trim().toLowerCase();
    return this.catalog().filter((item) => {
      if (cat !== 'all' && item.category !== cat) return false;
      if (q && !item.name.toLowerCase().includes(q) && !item.description.toLowerCase().includes(q)) return false;
      return true;
    });
  });

  readonly filteredServices = computed(() => {
    const cat = this.serviceCategory();
    const q = this.serviceSearch().trim().toLowerCase();
    return this.serviceCatalog().filter((svc) => {
      if (cat !== 'all' && svc.category !== cat) return false;
      if (q && !svc.name.toLowerCase().includes(q) && !svc.id.includes(q)) return false;
      return true;
    });
  });

  newList: Partial<Blocklist> = { name: '', url: '', format: 'auto', list_type: 'block', enabled: true };
  newRule: Partial<FilterRule> = { action: 'block', match_type: 'wildcard', pattern: '', enabled: true };
  newRewrite: Partial<DNSRewrite> = { domain: '', answer: '', enabled: true };

  ngOnInit(): void {
    this.load();
  }

  load(): void {
    this.api.listBlocklists().subscribe((ls) => this.lists.set(ls || []));
    this.api.getBlocklistCatalog().subscribe((cat) => this.catalog.set(cat || []));
    this.api.getBlockedServices().subscribe((st) => {
      this.serviceCatalog.set(st.catalog || []);
      this.blockedServices.set(new Set(st.blocked || []));
    });
    this.api.listFilterRules().subscribe((rs) => this.rules.set(rs || []));
    this.api.listDNSRewrites().subscribe((rws) => this.rewrites.set(rws || []));
    this.api.getFilterStatus().subscribe((st) => this.status.set(st));
  }

  subscribeFromCatalog(item: CatalogBlocklist): void {
    this.subscribingId.set(item.id);
    this.api.subscribeCatalogList(item.id).subscribe({
      next: () => {
        this.subscribingId.set(null);
        this.toast.show(`Subscribed to ${item.name}`);
        this.load();
      },
      error: (err) => {
        this.subscribingId.set(null);
        this.toast.error(err?.error?.error || `Could not subscribe to ${item.name}.`);
      },
    });
  }

  addList(): void {
    this.api.createBlocklist(this.newList).subscribe({
      next: () => {
        this.newList = { name: '', url: '', format: 'auto', list_type: 'block', enabled: true };
        this.toast.show('Blocklist subscription added');
        this.load();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not add blocklist.'),
    });
  }

  private setListPending(id: number, op: 'toggle' | 'refresh' | 'delete' | null): void {
    this.pendingListOps.update((cur) => {
      const next = { ...cur };
      if (op === null) delete next[id];
      else next[id] = op;
      return next;
    });
  }

  isListBusy(id: number): boolean {
    return this.pendingListOps()[id] !== undefined;
  }

  listPendingOp(id: number): 'toggle' | 'refresh' | 'delete' | undefined {
    return this.pendingListOps()[id];
  }

  toggleList(l: Blocklist): void {
    const prevLists = this.lists();
    const nextEnabled = !l.enabled;
    const optimisticState: Blocklist['state'] = nextEnabled ? (l.rule_count > 0 ? 'ok' : 'downloading') : 'disabled';
    this.lists.set(prevLists.map((item) => (item.id === l.id ? { ...item, enabled: nextEnabled, state: optimisticState } : item)));
    this.setListPending(l.id, 'toggle');

    this.api.updateBlocklist(l.id, { ...l, enabled: nextEnabled }).subscribe({
      next: (updated) => {
        this.setListPending(l.id, null);
        this.lists.update((cur) => cur.map((item) => (item.id === l.id ? updated : item)));
        this.toast.show(`${l.name} ${nextEnabled ? 'enabled' : 'disabled'}`);
        this.api.getFilterStatus().subscribe((st) => this.status.set(st));
      },
      error: (err) => {
        this.setListPending(l.id, null);
        this.lists.set(prevLists);
        this.toast.error(err?.error?.error || `Could not ${nextEnabled ? 'enable' : 'disable'} ${l.name}.`);
      },
    });
  }

  refreshList(l: Blocklist): void {
    const prevLists = this.lists();
    this.lists.update((cur) => cur.map((item) => (item.id === l.id ? { ...item, state: 'downloading' } : item)));
    this.setListPending(l.id, 'refresh');
    this.api.refreshBlocklist(l.id).subscribe({
      next: (updated) => {
        this.setListPending(l.id, null);
        this.lists.update((cur) => cur.map((item) => (item.id === l.id ? updated : item)));
        this.toast.show(`Updated ${l.name} (${updated.rule_count.toLocaleString()} rules)`);
        this.api.getFilterStatus().subscribe((st) => this.status.set(st));
      },
      error: (err) => {
        this.setListPending(l.id, null);
        this.lists.set(prevLists);
        this.toast.error(err?.error?.error || `Could not refresh ${l.name}.`);
        this.load();
      },
    });
  }

  refreshAll(): void {
    this.refreshingAll.set(true);
    this.api.refreshAllBlocklists().subscribe({
      next: (sum) => {
        this.refreshingAll.set(false);
        const parts: string[] = [];
        if (sum.updated) parts.push(`${sum.updated} updated`);
        if (sum.unchanged) parts.push(`${sum.unchanged} unchanged`);
        if (sum.failed) parts.push(`${sum.failed} failed`);
        const msg = parts.length ? parts.join(', ') : 'All lists checked';
        if (sum.failed > 0) this.toast.error(msg);
        else this.toast.show(msg);
        this.load();
      },
      error: (err) => {
        this.refreshingAll.set(false);
        this.toast.error(err?.error?.error || 'Could not update blocklists.');
        this.load();
      },
    });
  }

  toggleErrorDetails(id: number): void {
    const next = new Set(this.expandedErrors());
    if (next.has(id)) next.delete(id);
    else next.add(id);
    this.expandedErrors.set(next);
  }

  isErrorExpanded(id: number): boolean {
    return this.expandedErrors().has(id);
  }

  listStateLabel(l: Blocklist): string {
    if (!l.enabled || l.state === 'disabled') return 'Disabled';
    switch (l.state) {
      case 'downloading':
        return 'Downloading…';
      case 'compiling':
        return 'Compiling…';
      case 'failed':
        return 'Failed';
      case 'ok':
        return 'Enabled';
      default:
        return l.rule_count > 0 ? 'Enabled' : 'Downloading…';
    }
  }

  listStateStatus(l: Blocklist): 'cached' | 'blocked' | 'forwarded' | 'allowed' {
    if (!l.enabled || l.state === 'disabled') return 'allowed';
    if (l.state === 'failed') return 'blocked';
    if (l.state === 'downloading' || l.state === 'compiling') return 'forwarded';
    return 'cached';
  }

  timeAgo(iso?: string): string {
    if (!iso) return '';
    const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    if (diffSec < 60) return 'just now';
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return `${Math.floor(diffSec / 86400)}d ago`;
  }

  retryHint(iso?: string): string {
    if (!iso) return '';
    const diffMin = Math.max(1, Math.ceil((new Date(iso).getTime() - Date.now()) / 60000));
    return `Retrying in ${diffMin}m.`;
  }

  confirmDeleteList(): void {
    const target = this.pendingDeleteList();
    if (!target) return;
    const prevLists = this.lists();
    this.setListPending(target.id, 'delete');
    this.lists.set(prevLists.filter((item) => item.id !== target.id));

    this.api.deleteBlocklist(target.id).subscribe({
      next: () => {
        this.setListPending(target.id, null);
        this.pendingDeleteList.set(null);
        this.toast.show(`Removed ${target.name}`);
        this.load();
      },
      error: (err) => {
        this.setListPending(target.id, null);
        this.pendingDeleteList.set(null);
        this.lists.set(prevLists);
        this.toast.error(err?.error?.error || `Could not delete ${target.name}.`);
      },
    });
  }

  isServiceBlocked(id: string): boolean {
    return this.blockedServices().has(id);
  }

  isServicePending(id: string): boolean {
    return this.pendingServices().has(id);
  }

  toggleService(svc: ServiceDefinition): void {
    if (this.isServicePending(svc.id)) return;
    const willBlock = !this.blockedServices().has(svc.id);

    // Optimistic per-tile update: never blocks clicking other service tiles.
    this.blockedServices.update((cur) => {
      const next = new Set(cur);
      if (willBlock) next.add(svc.id);
      else next.delete(svc.id);
      return next;
    });
    this.pendingServices.update((cur) => {
      const next = new Set(cur);
      next.add(svc.id);
      return next;
    });

    this.api.toggleBlockedService(svc.id, willBlock).subscribe({
      next: () => {
        this.pendingServices.update((cur) => {
          const next = new Set(cur);
          next.delete(svc.id);
          return next;
        });
        this.toast.show(willBlock ? `Blocked ${svc.name}` : `Unblocked ${svc.name}`);
        this.api.getFilterStatus().subscribe((fs) => this.status.set(fs));
      },
      error: (err) => {
        // Revert only this single tile on failure.
        this.blockedServices.update((cur) => {
          const next = new Set(cur);
          if (willBlock) next.delete(svc.id);
          else next.add(svc.id);
          return next;
        });
        this.pendingServices.update((cur) => {
          const next = new Set(cur);
          next.delete(svc.id);
          return next;
        });
        this.toast.error(err?.error?.error || `Could not update ${svc.name}.`);
      },
    });
  }

  clearAllServices(): void {
    this.saveServices(new Set<string>(), 'Unblocked all services');
  }

  private saveServices(next: Set<string>, msg: string): void {
    const prev = this.blockedServices();
    this.blockedServices.set(next);
    this.savingServices.set(true);
    this.api.setBlockedServices(Array.from(next)).subscribe({
      next: (st) => {
        this.blockedServices.set(new Set(st.blocked || []));
        this.savingServices.set(false);
        this.toast.show(msg);
        this.api.getFilterStatus().subscribe((fs) => this.status.set(fs));
      },
      error: () => {
        this.blockedServices.set(prev);
        this.savingServices.set(false);
        this.toast.error('Could not update blocked services.');
      },
    });
  }

  addRule(): void {
    this.api.createFilterRule(this.newRule).subscribe({
      next: () => {
        this.newRule = { action: 'block', match_type: 'wildcard', pattern: '', enabled: true };
        this.toast.show('Filter rule added');
        this.load();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not add filter rule.'),
    });
  }

  deleteRule(id: number): void {
    this.api.deleteFilterRule(id).subscribe({
      next: () => {
        this.toast.show('Filter rule removed');
        this.load();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not remove filter rule.'),
    });
  }

  addRewrite(): void {
    this.api.createDNSRewrite(this.newRewrite).subscribe({
      next: () => {
        this.newRewrite = { domain: '', answer: '', enabled: true };
        this.toast.show('DNS rewrite added');
        this.load();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not add DNS rewrite.'),
    });
  }

  deleteRewrite(id: number): void {
    this.api.deleteDNSRewrite(id).subscribe({
      next: () => {
        this.toast.show('DNS rewrite removed');
        this.load();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not remove DNS rewrite.'),
    });
  }
}
