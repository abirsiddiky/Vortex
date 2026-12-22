import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { DatePipe, DecimalPipe } from '@angular/common';
import { ApiService } from '../../services/api.service';
import { ToastService } from '../../services/toast.service';
import { ClusterNode } from '../../models/vortex.models';
import { StatusChipComponent } from '../../shared/status-chip.component';
import { EmptyStateComponent } from '../../shared/empty-state.component';

@Component({
  selector: 'app-cluster',
  imports: [DatePipe, DecimalPipe, StatusChipComponent, EmptyStateComponent],
  template: `
    <div class="vtx-page-header">
      <div>
        <h1 class="vtx-page-title">Cluster</h1>
        <p class="vtx-page-subtitle">
          This node (<span class="vtx-data">{{ nodeId() }}</span>) is running as {{ enabled() ? role() : 'a standalone server' }}
        </p>
      </div>
      <div class="vtx-actions">
        @if (enabled() && role() === 'replica') {
          <button type="button" class="vtx-btn vtx-btn--primary" (click)="syncNow()">Sync from primary</button>
        }
        <button type="button" class="vtx-btn" (click)="load(true)">Refresh</button>
      </div>
    </div>

    <div class="vtx-stack">
      <div class="vtx-summary-strip">
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Cluster role</span>
          <span class="vtx-summary-strip__value">{{ enabled() ? (role() === 'primary' ? 'Primary' : 'Replica') : 'Standalone' }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Healthy nodes</span>
          <span class="vtx-summary-strip__value">{{ healthyNodes() }} / {{ nodes().length }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Combined QPS</span>
          <span class="vtx-summary-strip__value">{{ combinedQPS() | number:'1.1-1' }}</span>
        </div>
        <div class="vtx-summary-strip__cell">
          <span class="vtx-summary-strip__label">Authoritative zones</span>
          <span class="vtx-summary-strip__value">{{ maxZones() }}</span>
        </div>
      </div>

      <section class="vtx-section" aria-label="Cluster members">
        <div class="vtx-section__head">
          <h2 class="vtx-section__title">Member nodes</h2>
        </div>

        @if (nodes().length > 0) {
          <div class="vtx-table-wrap">
            <table class="vtx-table vtx-table--stack">
              <thead>
                <tr>
                  <th>Node ID</th>
                  <th>Name</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th class="vtx-table__num">QPS</th>
                  <th class="vtx-table__num">Zones</th>
                  <th class="vtx-table__num">Rules</th>
                  <th>Version</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                @for (n of nodes(); track n.id) {
                  <tr>
                    <td data-label="Node ID" class="vtx-data">{{ n.id }}</td>
                    <td data-label="Name">{{ n.name }}</td>
                    <td data-label="Role">{{ n.role === 'primary' ? 'Primary' : 'Replica' }}</td>
                    <td data-label="Status">
                      <vtx-status-chip
                        [status]="n.status === 'healthy' ? 'cached' : (n.status === 'degraded' ? 'error' : 'blocked')"
                        [label]="n.status === 'healthy' ? 'Healthy' : (n.status === 'degraded' ? 'Degraded' : 'Offline')"
                      />
                    </td>
                    <td data-label="QPS" class="vtx-table__num">{{ n.qps | number:'1.1-1' }}</td>
                    <td data-label="Zones" class="vtx-table__num">{{ n.zone_count }}</td>
                    <td data-label="Rules" class="vtx-table__num">{{ n.rule_count | number }}</td>
                    <td data-label="Version" class="vtx-data vtx-secondary">{{ n.version }}</td>
                    <td data-label="Last seen" class="vtx-data vtx-secondary">{{ n.last_seen | date:'short' }}</td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        } @else {
          <vtx-empty-state
            title="No cluster members registered"
            guidance="Enable clustering in vortex.yaml to replicate zones, blocklists, blocked services, and policies from a primary node to replicas."
          />
        }
      </section>
    </div>
  `,
})
export class ClusterComponent implements OnInit {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);

  readonly enabled = signal(false);
  readonly role = signal('primary');
  readonly nodeId = signal('');
  readonly nodes = signal<ClusterNode[]>([]);

  readonly healthyNodes = computed(() => this.nodes().filter((n) => n.status === 'healthy').length);
  readonly combinedQPS = computed(() => this.nodes().reduce((acc, n) => acc + (n.qps || 0), 0));
  readonly maxZones = computed(() => Math.max(0, ...this.nodes().map((n) => n.zone_count || 0)));

  ngOnInit(): void {
    this.load(false);
  }

  load(notify = false): void {
    this.api.getCluster().subscribe((res) => {
      this.enabled.set(res.enabled);
      this.role.set(res.role);
      this.nodeId.set(res.node_id);
      this.nodes.set(res.nodes || []);
      if (notify) this.toast.show('Cluster status refreshed');
    });
  }

  syncNow(): void {
    this.api.syncCluster().subscribe({
      next: () => {
        this.toast.show('Synced snapshot from primary');
        this.load(false);
      },
      error: () => this.toast.error('Could not sync from primary node.'),
    });
  }
}
