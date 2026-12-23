import { Injectable, inject, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { Router } from '@angular/router';
import { catchError, tap, throwError } from 'rxjs';

const TOKEN_KEY = 'vortex_jwt';
const USER_KEY = 'vortex_user';
const EXPIRY_SKEW_MS = 5_000;
const REFRESH_THRESHOLD_MS = 6 * 60 * 60 * 1000; // refresh when < 6h left

export interface AuthUser {
  username: string;
  role: string;
}

function decodeJwtExpMs(token: string | null): number | null {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded)) as { exp?: number };
    return typeof payload.exp === 'number' ? payload.exp * 1000 : null;
  } catch {
    return null;
  }
}

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);
  private refreshing = false;

  readonly token = signal<string | null>(this.readValidToken());
  readonly user = signal<AuthUser | null>(this.token() ? this.readStoredUser() : null);

  private readValidToken(): string | null {
    const raw = localStorage.getItem(TOKEN_KEY);
    if (!raw) return null;
    if (this.isTokenExpired(raw)) {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(USER_KEY);
      return null;
    }
    return raw;
  }

  private readStoredUser(): AuthUser | null {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  isTokenExpired(token: string | null): boolean {
    if (!token) return true;
    const expMs = decodeJwtExpMs(token);
    if (expMs === null) return false; // non-JWT API token
    return Date.now() + EXPIRY_SKEW_MS >= expMs;
  }

  isAuthenticated(): boolean {
    const cur = this.token();
    if (!cur) return false;
    if (this.isTokenExpired(cur)) {
      this.clearSession();
      return false;
    }
    return true;
  }

  login(username: string, password: string) {
    return this.http
      .post<{ token: string; user: AuthUser }>('/api/v1/auth/login', { username, password })
      .pipe(
        tap((res) => {
          localStorage.setItem(TOKEN_KEY, res.token);
          localStorage.setItem(USER_KEY, JSON.stringify(res.user));
          this.token.set(res.token);
          this.user.set(res.user);
        }),
      );
  }

  maybeRefreshSession(): void {
    const cur = this.token();
    if (!cur || this.refreshing || this.isTokenExpired(cur)) return;
    const expMs = decodeJwtExpMs(cur);
    if (expMs === null) return;
    if (expMs - Date.now() > REFRESH_THRESHOLD_MS) return;

    this.refreshing = true;
    this.http.post<{ token: string; user?: AuthUser }>('/api/v1/auth/refresh', {}).subscribe({
      next: (res) => {
        this.refreshing = false;
        if (res?.token) {
          localStorage.setItem(TOKEN_KEY, res.token);
          this.token.set(res.token);
          if (res.user) {
            localStorage.setItem(USER_KEY, JSON.stringify(res.user));
            this.user.set(res.user);
          }
        }
      },
      error: () => {
        this.refreshing = false;
      },
    });
  }

  handleSessionExpired(): void {
    const hadSession = !!this.token() || !!localStorage.getItem(TOKEN_KEY);
    this.clearSession();
    if (!this.router.url.startsWith('/login')) {
      void this.router.navigate(['/login'], {
        queryParams: hadSession ? { reason: 'expired' } : undefined,
      });
    }
  }

  logout(): void {
    this.clearSession();
    void this.router.navigate(['/login']);
  }

  private clearSession(): void {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    this.token.set(null);
    this.user.set(null);
  }
}

export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const auth = inject(AuthService);
  const token = auth.token() ?? localStorage.getItem(TOKEN_KEY);
  const isApi = req.url.startsWith('/api/');
  const isLogin = req.url === '/api/v1/auth/login';

  if (token && isApi && !isLogin) {
    req = req.clone({
      setHeaders: { Authorization: `Bearer ${token}` },
    });
  }

  return next(req).pipe(
    catchError((err: unknown) => {
      if (err instanceof HttpErrorResponse && err.status === 401 && isApi && !isLogin) {
        auth.handleSessionExpired();
      }
      return throwError(() => err);
    }),
  );
};
