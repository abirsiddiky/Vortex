import { Component, input } from '@angular/core';

export type DnsStatus = 'allowed' | 'blocked' | 'cached' | 'forwarded' | 'authoritative' | 'error';

@Component({
  selector: 'vtx-status-chip',
  template: `
    <span class="vtx-chip" [attr.data-status]="status()">
      <span class="vtx-chip__shape" aria-hidden="true">{{ shapeFor(status()) }}</span>
      <span>{{ label() || labelFor(status()) }}</span>
    </span>
  `,
  styles: `
    .vtx-chip {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 9px;
      border-radius: var(--radius-pill);
      font-size: var(--text-xs);
      font-weight: 500;
      line-height: 1.4;
      white-space: nowrap;
      background: var(--status-allowed-bg);
      color: var(--status-allowed);
    }

    .vtx-chip__shape {
      font-size: 10px;
      line-height: 1;
    }

    .vtx-chip[data-status='blocked'] {
      background: var(--status-blocked-bg);
      color: var(--status-blocked);
    }

    .vtx-chip[data-status='cached'] {
      background: var(--status-cached-bg);
      color: var(--status-cached);
    }

    .vtx-chip[data-status='forwarded'] {
      background: var(--status-forwarded-bg);
      color: var(--status-forwarded);
    }

    .vtx-chip[data-status='authoritative'] {
      background: var(--status-authoritative-bg);
      color: var(--status-authoritative);
    }

    .vtx-chip[data-status='error'] {
      background: var(--status-error-bg);
      color: var(--status-error);
    }
  `,
})
export class StatusChipComponent {
  readonly status = input.required<string>();
  readonly label = input<string>('');

  shapeFor(st: string): string {
    switch (st) {
      case 'cached':
        return '●';
      case 'forwarded':
        return '■';
      case 'authoritative':
        return '◆';
      case 'blocked':
        return '│';
      case 'error':
        return '▲';
      default:
        return '○';
    }
  }

  labelFor(st: string): string {
    switch (st) {
      case 'cached':
        return 'Cached';
      case 'forwarded':
        return 'Forwarded';
      case 'authoritative':
        return 'Authoritative';
      case 'blocked':
        return 'Blocked';
      case 'error':
        return 'Error';
      case 'allowed':
        return 'Allowed';
      default:
        return st;
    }
  }
}
