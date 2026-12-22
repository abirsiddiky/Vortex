import { Component, input } from '@angular/core';
import { DecimalPipe } from '@angular/common';

export interface StatBandData {
  qps: number;
  totalQueries: number;
  blockedPct: number;
  blockedCount: number;
  cacheHitPct: number;
  cacheEntries: number;
  avgLatencyMs: number;
}

@Component({
  selector: 'vtx-stat-band',
  imports: [DecimalPipe],
  template: `
    <section class="vtx-band" aria-label="Live server summary" aria-live="polite">
      <div class="vtx-band__cell vtx-band__cell--hero">
        <div class="vtx-band__label">Queries per second</div>
        <div class="vtx-band__value vtx-band__value--hero vtx-num">
          {{ data().qps | number:'1.1-1' }}
        </div>
        <div class="vtx-band__sub">5-second rolling average</div>
      </div>

      <div class="vtx-band__cell">
        <div class="vtx-band__label">Queries</div>
        <div class="vtx-band__value vtx-num">{{ data().totalQueries | number }}</div>
        <div class="vtx-band__sub">
          @if (data().totalQueries === 0) {
            Waiting for traffic
          } @else {
            Since server start
          }
        </div>
      </div>

      <div class="vtx-band__cell">
        <div class="vtx-band__label">Blocked</div>
        <div class="vtx-band__value vtx-num" [class.vtx-band__value--blocked]="data().blockedCount > 0">
          {{ data().blockedPct | number:'1.1-1' }}%
        </div>
        <div class="vtx-band__sub vtx-num">
          @if (data().blockedCount === 0) {
            No queries blocked yet
          } @else {
            {{ data().blockedCount | number }} blocked
          }
        </div>
      </div>

      <div class="vtx-band__cell">
        <div class="vtx-band__label">Answered from cache</div>
        <div class="vtx-band__value vtx-num" [class.vtx-band__value--cached]="data().cacheHitPct > 0">
          {{ data().cacheHitPct | number:'1.1-1' }}%
        </div>
        <div class="vtx-band__sub vtx-num">
          @if (data().cacheEntries === 0) {
            Cache is empty
          } @else {
            {{ data().cacheEntries | number }} cached records
          }
        </div>
      </div>

      <div class="vtx-band__cell">
        <div class="vtx-band__label">Average response time</div>
        <div class="vtx-band__value vtx-num">
          {{ data().avgLatencyMs | number:'1.2-2' }}<span class="vtx-band__unit"> ms</span>
        </div>
        <div class="vtx-band__sub">Across all query types</div>
      </div>
    </section>
  `,
  styles: `
    .vtx-band {
      display: grid;
      grid-template-columns: 1.45fr repeat(4, minmax(0, 1fr));
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      overflow: hidden;
    }

    .vtx-band__cell {
      padding: var(--space-4) var(--space-5);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      border-right: 1px solid var(--border-hairline);
      min-width: 0;
    }

    .vtx-band__cell:last-child {
      border-right: 0;
    }

    .vtx-band__label {
      font-size: var(--text-xs);
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: var(--space-2);
    }

    .vtx-band__value {
      font-size: var(--text-xl);
      font-weight: 500;
      line-height: 1.1;
      letter-spacing: -0.02em;
      color: var(--text-primary);
    }

    .vtx-band__value--hero {
      font-size: var(--text-hero);
      font-weight: 500;
      line-height: 1.02;
      letter-spacing: -0.03em;
    }

    .vtx-band__value--blocked {
      color: var(--status-blocked);
    }

    .vtx-band__value--cached {
      color: var(--status-cached);
    }

    .vtx-band__unit {
      font-size: var(--text-md);
      font-weight: 400;
      color: var(--text-secondary);
    }

    .vtx-band__sub {
      margin-top: var(--space-2);
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    @media (max-width: 1080px) {
      .vtx-band {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }

      .vtx-band__cell--hero {
        grid-column: 1 / -1;
        border-right: 0;
        border-bottom: 1px solid var(--border-hairline);
      }

      .vtx-band__cell:nth-child(2),
      .vtx-band__cell:nth-child(4) {
        border-right: 1px solid var(--border-hairline);
      }

      .vtx-band__cell:nth-child(3),
      .vtx-band__cell:nth-child(5) {
        border-right: 0;
      }

      .vtx-band__cell:nth-child(2),
      .vtx-band__cell:nth-child(3) {
        border-bottom: 1px solid var(--border-hairline);
      }
    }

    @media (max-width: 480px) {
      .vtx-band__cell {
        padding: var(--space-3) var(--space-4);
      }

      .vtx-band__value--hero {
        font-size: 36px;
      }

      .vtx-band__value {
        font-size: 22px;
      }
    }
  `,
})
export class StatBandComponent {
  readonly data = input.required<StatBandData>();
}
