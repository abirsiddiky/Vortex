import { Injectable, signal } from '@angular/core';

@Injectable({ providedIn: 'root' })
export class ToastService {
  readonly message = signal('');
  readonly tone = signal<'neutral' | 'error'>('neutral');
  private timer?: ReturnType<typeof setTimeout>;

  show(msg: string, tone: 'neutral' | 'error' = 'neutral', durationMs = 3400): void {
    this.message.set(msg);
    this.tone.set(tone);
    if (this.timer) {
      clearTimeout(this.timer);
    }
    this.timer = setTimeout(() => {
      this.message.set('');
    }, durationMs);
  }

  error(msg: string): void {
    this.show(msg, 'error', 4800);
  }

  dismiss(): void {
    if (this.timer) {
      clearTimeout(this.timer);
    }
    this.message.set('');
  }
}
