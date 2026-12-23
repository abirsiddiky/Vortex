import { Injectable, inject, signal } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Subject } from 'rxjs';
import { AuthService } from './auth.service';
import { DashboardPayload, QueryEvent } from '../models/vortex.models';

@Injectable({ providedIn: 'root' })
export class RealtimeService {
  private readonly auth = inject(AuthService);
  private readonly http = inject(HttpClient);

  private ws: WebSocket | null = null;
  private sse: EventSource | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private disconnectGraceTimer: ReturnType<typeof setTimeout> | null = null;
  private authProbeInFlight = false;
  private reconnectAttempt = 0;
  private shouldRun = false;

  readonly connected = signal(false);
  readonly transport = signal<'ws' | 'sse' | 'offline'>('offline');
  readonly latestSummary = signal<DashboardPayload | null>(null);
  readonly liveQueries = signal<QueryEvent[]>([]);
  readonly queryStream$ = new Subject<QueryEvent>();

  connect(): void {
    if (!this.auth.isAuthenticated()) {
      this.disconnect();
      return;
    }
    const token = this.auth.token();
    if (!token) return;
    this.auth.maybeRefreshSession();
    this.shouldRun = true;
    this.openWebSocket(token);
  }

  disconnect(): void {
    this.shouldRun = false;
    this.clearTimers();
    this.ws?.close();
    this.ws = null;
    this.sse?.close();
    this.sse = null;
    this.connected.set(false);
    this.transport.set('offline');
  }

  private clearTimers(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.disconnectGraceTimer) {
      clearTimeout(this.disconnectGraceTimer);
      this.disconnectGraceTimer = null;
    }
  }

  private markConnected(mode: 'ws' | 'sse'): void {
    if (this.disconnectGraceTimer) {
      clearTimeout(this.disconnectGraceTimer);
      this.disconnectGraceTimer = null;
    }
    this.connected.set(true);
    this.transport.set(mode);
  }

  // Only show "Reconnecting" in the UI if disconnected for more than 2 seconds.
  private scheduleDisconnectedState(): void {
    if (this.disconnectGraceTimer) return;
    this.disconnectGraceTimer = setTimeout(() => {
      this.disconnectGraceTimer = null;
      if (this.transport() === 'offline' || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
        this.connected.set(false);
        this.transport.set('offline');
      }
    }, 2000);
  }

  private backoffWithJitter(attempt: number): number {
    const base = Math.min(500 * Math.pow(2, Math.max(0, attempt - 1)), 15000);
    const jitter = base * (0.75 + Math.random() * 0.5);
    return Math.round(jitter);
  }

  private openWebSocket(token: string): void {
    this.ws?.close();
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${location.host}/api/v1/ws?token=${encodeURIComponent(token)}`;
    const socket = new WebSocket(url);
    this.ws = socket;

    socket.onopen = () => {
      this.reconnectAttempt = 0;
      this.markConnected('ws');
    };

    socket.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'summary' && msg.data) {
          this.latestSummary.set(msg.data as DashboardPayload);
          this.auth.maybeRefreshSession();
        } else if (msg.type === 'query' && msg.data) {
          this.pushQuery(msg.data as QueryEvent);
        }
      } catch {
        // ignore malformed frame
      }
    };

    socket.onerror = () => {
      socket.close();
    };

    socket.onclose = () => {
      if (!this.shouldRun) {
        this.connected.set(false);
        this.transport.set('offline');
        return;
      }
      if (!this.auth.isAuthenticated()) {
        this.disconnect();
        this.auth.handleSessionExpired();
        return;
      }
      this.scheduleDisconnectedState();
      this.reconnectAttempt++;
      if (this.reconnectAttempt === 2) {
        this.probeAuthOnFailure();
      }
      if (this.reconnectAttempt >= 4) {
        this.openSSEFallback(token);
        return;
      }
      const delay = this.backoffWithJitter(this.reconnectAttempt);
      this.reconnectTimer = setTimeout(() => {
        if (!this.auth.isAuthenticated()) {
          this.disconnect();
          this.auth.handleSessionExpired();
          return;
        }
        const cur = this.auth.token();
        if (cur && this.shouldRun) this.openWebSocket(cur);
      }, delay);
    };
  }

  private probeAuthOnFailure(): void {
    if (this.authProbeInFlight || !this.auth.token()) return;
    this.authProbeInFlight = true;
    this.http.get('/api/v1/auth/me').subscribe({
      next: () => {
        this.authProbeInFlight = false;
      },
      error: () => {
        this.authProbeInFlight = false;
      },
    });
  }

  private openSSEFallback(token: string): void {
    this.sse?.close();
    const es = new EventSource(`/api/v1/events?token=${encodeURIComponent(token)}`);
    this.sse = es;
    es.onopen = () => {
      this.markConnected('sse');
    };
    es.addEventListener('query', (evt: MessageEvent) => {
      try {
        this.pushQuery(JSON.parse(evt.data));
      } catch {}
    });
    es.onerror = () => {
      es.close();
      if (!this.auth.isAuthenticated()) {
        this.disconnect();
        this.auth.handleSessionExpired();
        return;
      }
      this.probeAuthOnFailure();
      this.scheduleDisconnectedState();
      if (this.shouldRun) {
        this.reconnectTimer = setTimeout(() => {
          const cur = this.auth.token();
          if (cur && this.shouldRun && this.auth.isAuthenticated()) {
            this.reconnectAttempt = 0;
            this.openWebSocket(cur);
          }
        }, 5000);
      }
    };
  }

  private pushQuery(ev: QueryEvent): void {
    this.queryStream$.next(ev);
    this.liveQueries.update((cur) => {
      const next = [ev, ...cur];
      return next.length > 300 ? next.slice(0, 300) : next;
    });
  }
}
