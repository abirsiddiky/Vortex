import { Component, input } from '@angular/core';

@Component({
  selector: 'vtx-empty-state',
  template: `
    <div class="vtx-empty" [class.vtx-empty--compact]="compact()">
      <p class="vtx-empty__title">{{ title() }}</p>
      @if (guidance()) {
        <p class="vtx-empty__guidance">{{ guidance() }}</p>
      }
    </div>
  `,
  styles: `
    .vtx-empty {
      padding: var(--space-6) 0;
      max-width: 64ch;
    }

    .vtx-empty--compact {
      padding: var(--space-4) 0;
    }

    .vtx-empty__title {
      margin: 0;
      font-size: var(--text-sm);
      font-weight: 500;
      color: var(--text-primary);
    }

    .vtx-empty__guidance {
      margin: var(--space-1) 0 0;
      font-size: var(--text-sm);
      color: var(--text-secondary);
      line-height: 1.5;
    }
  `,
})
export class EmptyStateComponent {
  readonly title = input.required<string>();
  readonly guidance = input<string>('');
  readonly compact = input<boolean>(false);
}
