import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { AuthService } from '../../services/auth.service';
import { ThemeService } from '../../services/theme.service';

@Component({
  selector: 'app-login',
  imports: [FormsModule],
  template: `
    <div class="vtx-login">
      <div class="vtx-login__theme">
        <button type="button" class="vtx-btn vtx-btn--compact vtx-btn--ghost" (click)="theme.toggle()">
          {{ theme.dark() ? 'Light theme' : 'Dark theme' }}
        </button>
      </div>

      <form class="vtx-panel vtx-login__box" (ngSubmit)="submit()">
        <div class="vtx-login__brand">
          <svg width="20" height="20" viewBox="0 0 18 18" fill="none" aria-hidden="true">
            <circle cx="9" cy="9" r="7.25" stroke="currentColor" stroke-width="1.5" stroke-dasharray="14 6" />
            <circle cx="9" cy="9" r="3.75" stroke="currentColor" stroke-width="1.5" stroke-dasharray="9 4" />
            <circle cx="9" cy="9" r="1.25" fill="currentColor" />
          </svg>
          <h1 class="vtx-page-title">Vortex</h1>
        </div>
        <p class="vtx-page-subtitle vtx-login__sub">Sign in to manage DNS resolution, zones, and filtering</p>

        @if (notice()) {
          <div class="vtx-login__notice" role="status">{{ notice() }}</div>
        }

        @if (error()) {
          <div class="vtx-login__error" role="alert">{{ error() }}</div>
        }

        <div class="vtx-field vtx-mb-3">
          <label class="vtx-label" for="login-user">Username</label>
          <input id="login-user" class="vtx-input" name="username" [(ngModel)]="username" autocomplete="username" required />
        </div>

        <div class="vtx-field vtx-mb-4">
          <div class="vtx-login__pass-head">
            <label class="vtx-label" for="login-pass">Password</label>
            <button type="button" class="vtx-login__reveal" (click)="showPassword.set(!showPassword())">
              {{ showPassword() ? 'Hide' : 'Show' }}
            </button>
          </div>
          <input
            id="login-pass"
            class="vtx-input"
            [type]="showPassword() ? 'text' : 'password'"
            name="password"
            [(ngModel)]="password"
            autocomplete="current-password"
            required
          />
        </div>

        <button class="vtx-btn vtx-btn--primary vtx-login__submit" type="submit" [disabled]="loading()">
          {{ loading() ? 'Signing in…' : 'Sign in' }}
        </button>
      </form>
    </div>
  `,
  styles: `
    .vtx-login {
      position: relative;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: var(--space-5);
    }

    .vtx-login__theme {
      position: fixed;
      top: var(--space-4);
      right: var(--space-4);
    }

    .vtx-login__box {
      width: 100%;
      max-width: 380px;
    }

    .vtx-login__brand {
      display: flex;
      align-items: center;
      gap: var(--space-2);
    }

    .vtx-login__sub {
      margin-bottom: var(--space-5);
    }

    .vtx-login__pass-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .vtx-login__reveal {
      border: 0;
      background: transparent;
      color: var(--text-secondary);
      font-family: inherit;
      font-size: var(--text-xs);
      cursor: pointer;
      padding: 0;
    }

    .vtx-login__reveal:hover {
      color: var(--text-primary);
    }

    .vtx-login__submit {
      width: 100%;
    }

    .vtx-login__notice {
      margin-bottom: var(--space-3);
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--bg-subtle);
      color: var(--text-secondary);
      font-size: var(--text-xs);
    }

    .vtx-login__error {
      margin-bottom: var(--space-3);
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--status-blocked);
      background: var(--status-blocked-bg);
      color: var(--status-blocked);
      font-size: var(--text-xs);
    }
  `,
})
export class LoginComponent implements OnInit {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  readonly theme = inject(ThemeService);

  username = 'admin';
  password = '';
  readonly loading = signal(false);
  readonly showPassword = signal(false);
  readonly notice = signal('');
  readonly error = signal('');

  ngOnInit(): void {
    if (this.route.snapshot.queryParamMap.get('reason') === 'expired') {
      this.notice.set('Your session expired. Sign in again to continue.');
    }
  }

  submit(): void {
    this.error.set('');
    this.notice.set('');
    this.loading.set(true);
    this.auth.login(this.username, this.password).subscribe({
      next: () => {
        this.loading.set(false);
        void this.router.navigate(['/dashboard']);
      },
      error: (err) => {
        this.loading.set(false);
        this.error.set(
          err?.error?.error
            ? `${err.error.error}. Check your username and password and try again.`
            : 'Could not sign in. Check that the Vortex server is reachable and your credentials are correct.',
        );
      },
    });
  }
}
