import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import { ClientPolicy, ServiceDefinition } from '../../models/vortex.models';
import { EmptyStateComponent } from '../../shared/empty-state.component';

@Component({
  selector: 'app-clients',
  imports: [FormsModule, EmptyStateComponent],
  styles: `
    .vtx-client-services {
      margin-top: var(--space-3);
      padding-top: var(--space-3);
      border-top: 1px solid var(--border-hairline);
    }

    .vtx-client-services__head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      flex-wrap: wrap;
    }

    .vtx-client-services__grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(175px, 1fr));
      gap: 4px var(--space-3);
      margin-top: var(--space-3);
    }

    .vtx-client-search {
      max-width: 220px;
      width: 100%;
    }

    @media (max-width: 720px) {
      .vtx-client-search {
        max-width: none;
      }
    }
  `,
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Clients</h1>
        <p class="vtx-page-subtitle">Per-device, subnet, and DoH/DoT/DoQ ClientID filtering overrides, Safe Search, and blocked services</p>
      </div>
    </div>

    <div class="vtx-stack">
      <form class="vtx-panel" (ngSubmit)="saveClient()">
        <div class="vtx-panel__head">
          <h2 class="vtx-panel__title">{{ editingId() ? 'Edit client policy' : 'Add client policy' }}</h2>
          @if (editingId()) {
            <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--ghost" (click)="cancelEdit()">Cancel edit</button>
          }
        </div>

        <div class="vtx-grid vtx-grid--4">
          <div class="vtx-field">
            <label class="vtx-label" for="c-name">Client name</label>
            <input id="c-name" class="vtx-input" placeholder="Living room TV" name="cname" [(ngModel)]="form.name" required />
          </div>
          <div class="vtx-field">
            <label class="vtx-label" for="c-id">IP, CIDR, or ClientID</label>
            <input id="c-id" class="vtx-input vtx-data" placeholder="192.168.1.40/32 or kids-ipad" name="cid" [(ngModel)]="form.identifier" required />
          </div>
          <div class="vtx-field">
            <label class="vtx-label" for="c-mode">Block response</label>
            <select id="c-mode" class="vtx-select" name="cmode" [(ngModel)]="form.block_mode">
              <option value="">Use server default</option>
              <option value="zero_ip">0.0.0.0 / ::</option>
              <option value="nxdomain">NXDOMAIN</option>
              <option value="refused">REFUSED</option>
            </select>
          </div>
          <div class="vtx-field">
            <label class="vtx-label" for="c-aaaa">AAAA policy</label>
            <select id="c-aaaa" class="vtx-select" name="caaaa" [(ngModel)]="form.aaaa_policy">
              <option value="">Use server default</option>
              <option value="pass">Pass AAAA</option>
              <option value="filter-when-ipv6-down">Filter when IPv6 down</option>
              <option value="always-filter">Always filter AAAA</option>
            </select>
          </div>
        </div>

        <div class="vtx-row vtx-mt-3" style="justify-content:space-between;align-items:center;">
          <div class="vtx-row">
            <label class="vtx-check"><input type="checkbox" name="cfilt" [(ngModel)]="form.filtering_enabled" /> Filtering enabled</label>
            <label class="vtx-check"><input type="checkbox" name="csafe" [(ngModel)]="form.safe_search" /> Enforce Safe Search</label>
            @for (cat of categories; track cat) {
              <label class="vtx-check">
                <input type="checkbox" [checked]="hasCat(cat)" (change)="toggleCat(cat)" /> Block {{ cat }}
              </label>
            }
          </div>
          <button class="vtx-btn vtx-btn--primary" type="submit">
            {{ editingId() ? 'Save policy' : 'Add policy' }}
          </button>
        </div>

        @if (services().length > 0) {
          <div class="vtx-client-services">
            <div class="vtx-client-services__head">
              <button type="button" class="vtx-btn vtx-btn--compact" (click)="showServices.set(!showServices())">
                {{ showServices() ? 'Hide services' : 'Block specific services' }}
                ({{ (form.blocked_services || []).length }} selected)
              </button>
              @if (showServices()) {
                <input
                  class="vtx-input vtx-client-search"
                  placeholder="Search services"
                  aria-label="Filter client services"
                  [ngModel]="svcSearch()"
                  (ngModelChange)="svcSearch.set($event)"
                  name="svcSearch"
                />
              }
            </div>

            @if (showServices()) {
              <div class="vtx-client-services__grid">
                @for (svc of filteredServices(); track svc.id) {
                  <label class="vtx-check">
                    <input type="checkbox" [checked]="hasService(svc.id)" (change)="toggleService(svc.id)" />
                    {{ svc.name }}
                  </label>
                }
              </div>
            }
          </div>
        }
      </form>

      <section class="vtx-section" aria-label="Configured client policies">
        <div class="vtx-section__head">
          <h2 class="vtx-section__title">Configured clients</h2>
        </div>

        @if (clients().length > 0) {
          <div class="vtx-table-wrap">
            <table class="vtx-table vtx-table--stack">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Identifier</th>
                  <th>Filtering</th>
                  <th>Safe Search</th>
                  <th>Categories</th>
                  <th>Blocked services</th>
                  <th class="vtx-table__num">Actions</th>
                </tr>
              </thead>
              <tbody>
                @for (c of clients(); track c.id) {
                  <tr [class.vtx-table__row--selected]="editingId() === c.id">
                    <td data-label="Name">{{ c.name }}</td>
                    <td data-label="Identifier" class="vtx-data">{{ c.identifier }}</td>
                    <td data-label="Filtering">{{ c.filtering_enabled ? 'Enabled' : 'Bypassed' }}</td>
                    <td data-label="Safe Search">{{ c.safe_search ? 'Enforced' : 'Off' }}</td>
                    <td data-label="Categories">{{ (c.parental_categories || []).join(', ') || 'None' }}</td>
                    <td data-label="Blocked services">{{ (c.blocked_services || []).join(', ') || 'Global default' }}</td>
                    <td data-label="Actions" class="vtx-table__num">
                      <div class="vtx-inline-actions">
                        <button type="button" class="vtx-btn vtx-btn--compact" (click)="startEdit(c)">Edit</button>
                        <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--danger" (click)="remove(c)">Delete</button>
                      </div>
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        } @else {
          <vtx-empty-state
            title="No client policies configured"
            guidance="Add a device IP, subnet, or DoH/DoT ClientID above to bypass filtering or block specific services per device."
          />
        }
      </section>
    </div>
  `,
})
export class ClientsComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly clients = signal<ClientPolicy[]>([]);
  readonly services = signal<ServiceDefinition[]>([]);
  readonly showServices = signal(false);
  readonly svcSearch = signal('');
  readonly editingId = signal<number | null>(null);
  readonly categories = ['adult', 'gambling', 'social', 'gaming'];

  readonly filteredServices = computed(() => {
    const q = this.svcSearch().trim().toLowerCase();
    return this.services().filter((s) => !q || s.name.toLowerCase().includes(q) || s.id.includes(q));
  });

  form: Partial<ClientPolicy> = this.blankForm();

  ngOnInit(): void {
    this.load();
    this.api.getBlockedServices().subscribe((st) => this.services.set(st.catalog || []));
  }

  load(): void {
    this.api.listClients().subscribe((cs) => this.clients.set(cs || []));
  }

  hasCat(cat: string): boolean {
    return (this.form.parental_categories || []).includes(cat);
  }

  toggleCat(cat: string): void {
    const cur = new Set(this.form.parental_categories || []);
    if (cur.has(cat)) cur.delete(cat);
    else cur.add(cat);
    this.form.parental_categories = Array.from(cur);
  }

  hasService(id: string): boolean {
    return (this.form.blocked_services || []).includes(id);
  }

  toggleService(id: string): void {
    const cur = new Set(this.form.blocked_services || []);
    if (cur.has(id)) cur.delete(id);
    else cur.add(id);
    this.form.blocked_services = Array.from(cur);
  }

  startEdit(c: ClientPolicy): void {
    this.editingId.set(c.id);
    this.form = {
      ...c,
      parental_categories: [...(c.parental_categories || [])],
      blocked_services: [...(c.blocked_services || [])],
    };
    if ((c.blocked_services || []).length > 0) {
      this.showServices.set(true);
    }
  }

  cancelEdit(): void {
    this.editingId.set(null);
    this.form = this.blankForm();
    this.showServices.set(false);
  }

  saveClient(): void {
    const id = this.editingId();
    if (id !== null) {
      this.api.updateClient(id, this.form).subscribe({
        next: () => {
          this.toast.show(`Updated policy for ${this.form.name}`);
          this.cancelEdit();
          this.load();
        },
        error: (err) => this.toast.error(err?.error?.error || 'Could not update client policy.'),
      });
      return;
    }
    this.api.createClient(this.form).subscribe({
      next: () => {
        this.toast.show(`Added policy for ${this.form.name}`);
        this.form = this.blankForm();
        this.showServices.set(false);
        this.load();
      },
      error: (err) => this.toast.error(err?.error?.error || 'Could not add client policy.'),
    });
  }

  remove(c: ClientPolicy): void {
    this.api.deleteClient(c.id).subscribe(() => {
      if (this.editingId() === c.id) this.cancelEdit();
      this.toast.show(`Removed policy for ${c.name}`);
      this.load();
    });
  }

  private blankForm(): Partial<ClientPolicy> {
    return {
      name: '',
      identifier: '',
      filtering_enabled: true,
      safe_search: false,
      parental_categories: [],
      blocked_services: [],
      block_mode: '',
      aaaa_policy: '',
    };
  }
}
