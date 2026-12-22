import { Component, input, output } from '@angular/core';

@Component({
  selector: 'vtx-confirm-bar',
  template: `
    @if (open()) {
      <div class="vtx-confirm" role="alertdialog" aria-modal="false" [attr.aria-label]="confirmLabel()">
        <p class="vtx-confirm__msg">{{ message() }}</p>
        <div class="vtx-confirm__actions">
          <button
            type="button"
            class="vtx-btn vtx-btn--compact"
            (click)="cancelled.emit()"
            [disabled]="busy()"
          >
            {{ cancelLabel() }}
          </button>
          <button
            type="button"
            class="vtx-btn vtx-btn--compact vtx-btn--primary"
            (click)="confirmed.emit()"
            [disabled]="busy()"
          >
            {{ busy() ? 'Working…' : confirmLabel() }}
          </button>
        </div>
      </div>
    }
  `,
  styles: `
    .vtx-confirm {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      padding: var(--space-3) var(--space-4);
      margin-bottom: var(--space-4);
      background: var(--bg-surface);
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-md);
      animation: vtx-reveal var(--dur-base) var(--ease-out);
    }

    .vtx-confirm__msg {
      margin: 0;
      font-size: var(--text-sm);
      color: var(--text-primary);
      max-width: 72ch;
    }

    .vtx-confirm__actions {
      display: flex;
      align-items: center;
      gap: var(--space-2);
    }

    @keyframes vtx-reveal {
      from {
        opacity: 0;
        transform: translateY(-4px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .vtx-confirm {
        animation: none;
      }
    }
  `,
})
export class ConfirmBarComponent {
  readonly open = input<boolean>(false);
  readonly message = input.required<string>();
  readonly confirmLabel = input<string>('Confirm');
  readonly cancelLabel = input<string>('Cancel');
  readonly busy = input<boolean>(false);

  readonly confirmed = output<void>();
  readonly cancelled = output<void>();
}
