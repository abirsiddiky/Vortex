import { Component, input, output } from '@angular/core';

@Component({
  selector: 'vtx-toast',
  template: `
    @if (message()) {
      <div
        class="vtx-toast"
        [attr.data-tone]="tone()"
        role="status"
        aria-live="polite"
      >
        <span class="vtx-toast__text">{{ message() }}</span>
        <button
          type="button"
          class="vtx-toast__close"
          aria-label="Dismiss notification"
          (click)="dismissed.emit()"
        >
          ×
        </button>
      </div>
    }
  `,
  styles: `
    .vtx-toast {
      position: fixed;
      right: var(--space-6);
      bottom: var(--space-6);
      z-index: 60;
      display: flex;
      align-items: center;
      gap: var(--space-3);
      max-width: min(420px, calc(100vw - 32px));
      padding: 10px 14px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-strong);
      background: var(--bg-surface);
      color: var(--text-primary);
      font-size: var(--text-sm);
      box-shadow: var(--shadow-popover);
      animation: vtx-toast-in var(--dur-base) var(--ease-out);
    }

    .vtx-toast[data-tone='error'] {
      border-color: var(--status-blocked);
    }

    .vtx-toast__text {
      line-height: 1.4;
    }

    .vtx-toast__close {
      border: 0;
      background: transparent;
      color: var(--text-secondary);
      font-size: 18px;
      line-height: 1;
      padding: 2px 4px;
      cursor: pointer;
    }

    .vtx-toast__close:hover {
      color: var(--text-primary);
    }

    @keyframes vtx-toast-in {
      from {
        opacity: 0;
        transform: translateY(6px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .vtx-toast {
        animation: none;
      }
    }
  `,
})
export class ToastComponent {
  readonly message = input<string>('');
  readonly tone = input<'neutral' | 'error'>('neutral');
  readonly dismissed = output<void>();
}
