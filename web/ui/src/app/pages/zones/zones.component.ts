import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import { DNSSECKey, DnsRecord, Zone } from '../../models/vortex.models';
import { EmptyStateComponent } from '../../shared/empty-state.component';
import { ConfirmBarComponent } from '../../shared/confirm-bar.component';

@Component({
  selector: 'app-zones',
  imports: [FormsModule, EmptyStateComponent, ConfirmBarComponent],
  styles: `
    .vtx-zones-layout {
      display: grid;
      grid-template-columns: 260px minmax(0, 1fr);
      gap: var(--space-5);
      align-items: start;
    }

    .vtx-zone-rail {
      display: flex;
      flex-direction: column;
      gap: 2px;
      border-top: 1px solid var(--border-hairline);
    }

    .vtx-zone-item {
      position: relative;
      display: flex;
      flex-direction: column;
      gap: 4px;
      width: 100%;
      padding: 12px 12px 12px 14px;
      text-align: left;
      font-family: inherit;
      background: transparent;
      border: 0;
      border-bottom: 1px solid var(--border-hairline);
      color: var(--text-primary);
      cursor: pointer;
      transition: background-color var(--dur-fast) var(--ease-out);
    }

    .vtx-zone-item:hover {
      background: var(--bg-hover);
    }

    .vtx-zone-item--active {
      background: var(--bg-surface);
    }

    .vtx-zone-item--active::before {
      content: '';
      position: absolute;
      left: 0;
      top: 0;
      bottom: 0;
      width: 2px;
      background: var(--text-primary);
    }

    .vtx-zone-item__name {
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 500;
      color: var(--text-primary);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .vtx-zone-item__meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-2);
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-zone-detail-head {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: var(--space-3);
      padding-bottom: var(--space-4);
      margin-bottom: var(--space-4);
      border-bottom: 1px solid var(--border-hairline);
    }

    .vtx-zone-detail-title {
      margin: 0;
      font-family: var(--font-mono);
      font-size: var(--text-md);
      font-weight: 600;
      color: var(--text-primary);
    }

    .vtx-zone-detail-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: var(--space-2);
      margin-top: 6px;
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-rec-form {
      display: grid;
      grid-template-columns: minmax(150px, 1.3fr) 108px 84px minmax(180px, 1.8fr) auto;
      gap: var(--space-2);
      align-items: end;
      margin-bottom: var(--space-4);
    }

    .vtx-rec-toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      margin-bottom: var(--space-2);
      flex-wrap: wrap;
    }

    .vtx-rec-search {
      max-width: 240px;
      width: 100%;
    }

    .vtx-rec-table th,
    .vtx-rec-table td {
      padding: 10px 10px;
    }

    .vtx-rec-table th:first-child,
    .vtx-rec-table td:first-child {
      padding-left: 0;
    }

    .vtx-rec-table th:last-child,
    .vtx-rec-table td:last-child {
      padding-right: 0;
    }

    .vtx-rec-val {
      word-break: break-word;
    }

    .vtx-ds-list {
      display: flex;
      flex-direction: column;
      gap: var(--space-2);
    }

    .vtx-ds-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-2);
      margin-bottom: 6px;
    }

    .vtx-ds-card {
      padding: 10px 12px;
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
      background: var(--bg-rail);
    }

    .vtx-ds-code {
      display: block;
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-primary);
      word-break: break-all;
      line-height: 1.5;
    }

    @media (max-width: 1060px) {
      .vtx-zones-layout {
        grid-template-columns: 1fr;
      }

      .vtx-rec-form {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    @media (max-width: 640px) {
      .vtx-rec-form {
        grid-template-columns: 1fr;
      }

      .vtx-rec-search {
        max-width: none;
      }
    }
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Authoritative zones</h1>
        <p class="vtx-page-subtitle vtx-num">
          @if (zones().length === 0) {
            No authoritative zones configured
          } @else if (zones().length === 1) {
            1 authoritative zone active
          } @else {
            {{ zones().length }} authoritative zones active
          }
        </p>
      </div>
      <div class="vtx-actions">
        <button type="button" class="vtx-btn" (click)="showImport.set(!showImport()); showCreateZone.set(false)">
          Import BIND file
        </button>
        <button type="button" class="vtx-btn vtx-btn--primary" (click)="showCreateZone.set(!showCreateZone()); showImport.set(false)">
          New zone
        </button>
      </div>
    </div>

    <div class="vtx-stack">
      <vtx-confirm-bar
        [open]="pendingDeleteZone() !== null"
        [message]="'Delete zone ' + (pendingDeleteZone()?.name || '') + ' and all of its records?'"
        confirmLabel="Delete zone"
        cancelLabel="Cancel"
        (confirmed)="confirmDeleteZone()"
        (cancelled)="pendingDeleteZone.set(null)"
      />

      @if (showCreateZone()) {
        <form class="vtx-panel" (ngSubmit)="createZone()">
          <div class="vtx-grid vtx-grid--4">
            <div class="vtx-field">
              <label class="vtx-label" for="z-name">Zone name</label>
              <input id="z-name" class="vtx-input vtx-data" placeholder="home.lan." name="zname" [(ngModel)]="newZone.name" required />
            </div>
            <div class="vtx-field">
              <label class="vtx-label" for="z-type">Role</label>
              <select id="z-type" class="vtx-select" name="ztype" [(ngModel)]="newZone.type">
                <option value="primary">Primary</option>
                <option value="secondary">Secondary</option>
              </select>
            </div>
            <div class="vtx-field">
              <label class="vtx-label" for="z-view">Split-horizon view</label>
              <input id="z-view" class="vtx-input" placeholder="Default" name="zview" [(ngModel)]="newZone.view" />
            </div>
            <div class="vtx-field" style="justify-content:flex-end;">
              <label class="vtx-check">
                <input type="checkbox" name="zdnssec" [(ngModel)]="newZone.dnssec_enabled" />
                Sign with DNSSEC (ECDSA P-256)
              </label>
            </div>
          </div>
          @if (newZone.type === 'secondary') {
            <div class="vtx-field vtx-mt-3">
              <label class="vtx-label" for="z-master">Primary server address</label>
              <input id="z-master" class="vtx-input vtx-data" placeholder="10.0.0.2:53" name="zmaster" [(ngModel)]="newZone.master_addr" />
            </div>
          }
          <div class="vtx-actions vtx-mt-4">
            <button class="vtx-btn vtx-btn--primary" type="submit">Create zone</button>
            <button class="vtx-btn" type="button" (click)="showCreateZone.set(false)">Cancel</button>
          </div>
        </form>
      }

      @if (showImport()) {
        <form class="vtx-panel" (ngSubmit)="importBIND()">
          <div class="vtx-grid vtx-grid--2 vtx-mb-3">
            <div class="vtx-field">
              <label class="vtx-label" for="imp-origin">Zone origin</label>
              <input id="imp-origin" class="vtx-input vtx-data" placeholder="example.com." name="impOrigin" [(ngModel)]="importOrigin" required />
            </div>
            <div class="vtx-field">
              <label class="vtx-label" for="imp-view">Split-horizon view</label>
              <input id="imp-view" class="vtx-input" placeholder="Default" name="impView" [(ngModel)]="importView" />
            </div>
          </div>
          <div class="vtx-field">
            <label class="vtx-label" for="imp-text">BIND zone file contents</label>
            <textarea id="imp-text" class="vtx-textarea vtx-data" rows="6" name="impText" [(ngModel)]="importText"></textarea>
          </div>
          <div class="vtx-actions vtx-mt-4">
            <button class="vtx-btn vtx-btn--primary" type="submit">Import zone</button>
            <button class="vtx-btn" type="button" (click)="showImport.set(false)">Cancel</button>
          </div>
        </form>
      }

      @if (zones().length > 0) {
        <div class="vtx-zones-layout">
          <section class="vtx-section" aria-label="Configured zones">
            <div class="vtx-section__head">
              <h2 class="vtx-section__title">Zones</h2>
              <span class="vtx-panel__meta">{{ zones().length }}</span>
            </div>

            <div class="vtx-zone-rail" role="listbox" aria-label="Authoritative zones">
              @for (z of zones(); track z.id) {
                <button
                  type="button"
                  role="option"
                  class="vtx-zone-item"
                  [class.vtx-zone-item--active]="selectedZone()?.id === z.id"
                  [attr.aria-selected]="selectedZone()?.id === z.id"
                  (click)="selectZone(z)"
                >
                  <span class="vtx-zone-item__name" [title]="z.name">{{ z.name }}</span>
                  <span class="vtx-zone-item__meta">
                    <span>{{ z.type === 'primary' ? 'Primary' : 'Secondary' }}{{ z.dnssec_enabled ? ', DNSSEC' : '' }}</span>
                    @if (z.view) {
                      <span class="vtx-tag">{{ z.view }}</span>
                    } @else {
                      <span class="vtx-num">{{ z.serial }}</span>
                    }
                  </span>
                </button>
              }
            </div>
          </section>

          <section class="vtx-panel" aria-label="Zone records">
            @if (selectedZone(); as sz) {
              <div class="vtx-zone-detail-head">
                <div>
                  <h2 class="vtx-zone-detail-title">{{ sz.name }}</h2>
                  <div class="vtx-zone-detail-meta">
                    <span class="vtx-tag">{{ sz.type === 'primary' ? 'Primary' : 'Secondary' }}</span>
                    <span class="vtx-tag">{{ sz.dnssec_enabled ? 'DNSSEC signed' : 'Unsigned' }}</span>
                    @if (sz.view) {
                      <span class="vtx-tag">View: {{ sz.view }}</span>
                    }
                    <span class="vtx-data">SOA {{ sz.serial }}</span>
                  </div>
                </div>
                <div class="vtx-inline-actions">
                  <button type="button" class="vtx-btn vtx-btn--compact" (click)="exportZone(sz)">Export BIND</button>
                  <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" (click)="pendingDeleteZone.set(sz)">Delete zone</button>
                </div>
              </div>

              <form class="vtx-rec-form" (ngSubmit)="addRecord()">
                <div class="vtx-field">
                  <label class="vtx-label" for="rec-name">Name</label>
                  <input id="rec-name" class="vtx-input vtx-data" placeholder="@ or sub" name="rname" [(ngModel)]="newRec.name" required />
                </div>
                <div class="vtx-field">
                  <label class="vtx-label" for="rec-type">Type</label>
                  <select id="rec-type" class="vtx-select" name="rtype" [(ngModel)]="newRec.type">
                    <option>A</option><option>AAAA</option><option>CNAME</option>
                    <option>DNAME</option><option>ANAME</option><option>ALIAS</option>
                    <option>MX</option><option>TXT</option><option>SRV</option>
                    <option>CAA</option><option>PTR</option><option>NS</option><option>DS</option>
                  </select>
                </div>
                <div class="vtx-field">
                  <label class="vtx-label" for="rec-ttl">TTL</label>
                  <input id="rec-ttl" class="vtx-input vtx-num" type="number" name="rttl" [(ngModel)]="newRec.ttl" />
                </div>
                <div class="vtx-field">
                  <label class="vtx-label" for="rec-val">Value</label>
                  <input id="rec-val" class="vtx-input vtx-data" placeholder="10.0.0.10 or target.example.com." name="rval" [(ngModel)]="newRec.value" required />
                </div>
                <button class="vtx-btn vtx-btn--primary" type="submit">Add record</button>
              </form>

              <div class="vtx-rec-toolbar">
                <span class="vtx-panel__meta">{{ filteredRecords().length }} of {{ records().length }} records</span>
                @if (records().length > 4) {
                  <input
                    class="vtx-input vtx-rec-search"
                    placeholder="Filter records"
                    aria-label="Filter zone records"
                    [ngModel]="recordSearch()"
                    (ngModelChange)="recordSearch.set($event)"
                  />
                }
              </div>

              @if (filteredRecords().length > 0) {
                <div class="vtx-table-wrap">
                  <table class="vtx-table vtx-table--stack vtx-rec-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Type</th>
                        <th class="vtx-table__num">TTL</th>
                        <th>Value</th>
                        <th class="vtx-table__num">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      @for (r of filteredRecords(); track r.id) {
                        <tr>
                          <td data-label="Name" class="vtx-data">{{ formatOwner(r.name, sz.name) }}</td>
                          <td data-label="Type"><span class="vtx-tag">{{ r.type }}</span></td>
                          <td data-label="TTL" class="vtx-table__num">{{ r.ttl }}</td>
                          <td data-label="Value" class="vtx-data vtx-rec-val">{{ r.value }}</td>
                          <td data-label="Action" class="vtx-table__num">
                            <button
                              type="button"
                              class="vtx-btn vtx-btn--compact vtx-btn--ghost-danger"
                              (click)="deleteRecord(r.id)"
                            >
                              Delete
                            </button>
                          </td>
                        </tr>
                      }
                    </tbody>
                  </table>
                </div>
              } @else {
                <vtx-empty-state [compact]="true" title="No matching records" guidance="Add an A, AAAA, CNAME, MX, or TXT record above or clear your search filter." />
              }

              @if (dnssecKeys().length > 0) {
                <hr class="vtx-divider" />
                <div class="vtx-label vtx-mb-3">DNSSEC delegation signer records</div>
                <div class="vtx-ds-list">
                  @for (k of dnssecKeys(); track k.id) {
                    <div class="vtx-ds-card">
                      <div class="vtx-ds-head">
                        <span class="vtx-tag">{{ k.flags === 257 ? 'KSK' : 'ZSK' }} tag {{ k.key_tag }}</span>
                        @if (k.ds_record) {
                          <button type="button" class="vtx-btn vtx-btn--compact" (click)="copyDS(k.ds_record)">Copy DS</button>
                        }
                      </div>
                      <code class="vtx-ds-code">{{ k.ds_record || k.public_key }}</code>
                    </div>
                  }
                </div>
              }
            } @else {
              <vtx-empty-state
                [compact]="true"
                title="Select a zone"
                guidance="Choose a zone from the list to view or edit its records and DNSSEC keys."
              />
            }
          </section>
        </div>
      } @else {
        <div class="vtx-panel">
          <vtx-empty-state
            title="No authoritative zones yet"
            guidance="Create a primary zone or import a BIND zone file to serve local or public records directly from Vortex."
          />
        </div>
      }
    </div>
  `,
})
export class ZonesComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly zones = signal<Zone[]>([]);
  readonly selectedZone = signal<Zone | null>(null);
  readonly records = signal<DnsRecord[]>([]);
  readonly dnssecKeys = signal<DNSSECKey[]>([]);
  readonly recordSearch = signal('');
  readonly showCreateZone = signal(false);
  readonly showImport = signal(false);
  readonly pendingDeleteZone = signal<Zone | null>(null);

  readonly filteredRecords = computed(() => {
    const q = this.recordSearch().trim().toLowerCase();
    if (!q) return this.records();
    return this.records().filter(
      (r) =>
        r.name.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q) ||
        r.value.toLowerCase().includes(q),
    );
  });

  newZone: Partial<Zone> = { name: '', type: 'primary', view: '', dnssec_enabled: false, master_addr: '' };
  newRec: Partial<DnsRecord> = { name: '@', type: 'A', ttl: 300, value: '', priority: 10 };
  importOrigin = '';
  importView = '';
  importText = '';

  ngOnInit(): void {
    this.loadZones();
  }

  loadZones(): void {
    this.api.listZones().subscribe((zs) => {
      const list = zs || [];
      this.zones.set(list);
      const cur = this.selectedZone();
      if (cur) {
        const refreshed = list.find((z) => z.id === cur.id) || null;
        if (refreshed) {
          this.selectedZone.set(refreshed);
          return;
        }
      }
      if (list.length > 0) {
        this.selectZone(list[0]);
      }
    });
  }

  selectZone(z: Zone): void {
    this.selectedZone.set(z);
    this.recordSearch.set('');
    this.api.listRecords(z.id).subscribe((rs) => this.records.set(rs || []));
    this.api.getZoneDNSSEC(z.id).subscribe((ks) => this.dnssecKeys.set(ks || []));
  }

  formatOwner(owner: string, zoneOrigin: string): string {
    const o = owner.toLowerCase();
    const z = zoneOrigin.toLowerCase();
    if (o === z) return '@';
    if (o.endsWith('.' + z)) {
      return owner.slice(0, owner.length - zoneOrigin.length - 1);
    }
    return owner;
  }

  createZone(): void {
    this.api.createZone(this.newZone).subscribe({
      next: (z) => {
        this.showCreateZone.set(false);
        this.newZone = { name: '', type: 'primary', view: '', dnssec_enabled: false };
        this.toast.show(`Created zone ${z.name}`);
        this.loadZones();
        this.selectZone(z);
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not create zone.'),
    });
  }

  confirmDeleteZone(): void {
    const z = this.pendingDeleteZone();
    if (!z) return;
    this.api.deleteZone(z.id).subscribe({
      next: () => {
        if (this.selectedZone()?.id === z.id) this.selectedZone.set(null);
        this.pendingDeleteZone.set(null);
        this.toast.show(`Deleted zone ${z.name}`);
        this.loadZones();
      },
      error: () => {
        this.pendingDeleteZone.set(null);
        this.toast.error(`Could not delete zone ${z.name}.`);
      },
    });
  }

  addRecord(): void {
    const z = this.selectedZone();
    if (!z) return;
    this.api.createRecord(z.id, this.newRec).subscribe({
      next: () => {
        this.newRec = { name: '@', type: 'A', ttl: 300, value: '', priority: 10 };
        this.toast.show('Record added');
        this.selectZone(z);
        this.loadZones();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not add record.'),
    });
  }

  deleteRecord(recId: number): void {
    const z = this.selectedZone();
    if (!z) return;
    this.api.deleteRecord(z.id, recId).subscribe(() => {
      this.toast.show('Record deleted');
      this.selectZone(z);
    });
  }

  exportZone(z: Zone): void {
    this.api.exportZone(z.id).subscribe((txt) => {
      const blob = new Blob([txt], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${z.name}zone`;
      a.click();
      URL.revokeObjectURL(url);
      this.toast.show(`Exported ${z.name}`);
    });
  }

  importBIND(): void {
    this.api.importZone(this.importOrigin, this.importView, this.importText).subscribe({
      next: (res) => {
        this.showImport.set(false);
        this.importOrigin = '';
        this.importText = '';
        this.toast.show(`Imported ${res.imported_records} records`);
        this.loadZones();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not import BIND zone file.'),
    });
  }

  copyDS(ds: string): void {
    navigator.clipboard?.writeText(ds).then(
      () => this.toast.show('Copied DS record'),
      () => this.toast.error('Clipboard access is unavailable.'),
    );
  }
}
