import { Injectable, inject, signal } from '@angular/core';
import { Subject } from 'rxjs';
import { AuthService } from './auth.service';
import { DashboardPayload, QueryEvent } from '../models/vortex.models';

@Injectable({ providedIn: 'root' })
export class RealtimeService {
  private readonly auth = inject(AuthService);

  private ws: WebSocket | null = null;
  private sse: EventSource | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private shouldRun = false;

  readonly connected = signal(false);
  readonly transport = signal<'ws' | 'sse' | 'offline'>('offline');
  readonly latestSummary = signal<DashboardPayload | null>(null);
  readonly liveQueries = signal<QueryEvent[]>([]);
  readonly queryStream$ = new Subject<QueryEvent>();

  connect(): void {
    const token = this.auth.token();
    if (!token) return;
    this.shouldRun = true;
    this.openWebSocket(token);
  }

  disconnect(): void {
    this.shouldRun = false;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.ws?.close();
    this.ws = null;
    this.sse?.close();
    this.sse = null;
    this.connected.set(false);
    this.transport.set('offline');
  }

  private openWebSocket(token: string): void {
    this.ws?.close();
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${location.host}/api/v1/ws?token=${encodeURIComponent(token)}`;
    const socket = new WebSocket(url);
    this.ws = socket;

    socket.onopen = () => {
      this.reconnectAttempt = 0;
      this.connected.set(true);
      this.transport.set('ws');
    };

    socket.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'summary' && msg.data) {
          this.latestSummary.set(msg.data as DashboardPayload);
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
      this.connected.set(false);
      this.transport.set('offline');
      if (!this.shouldRun) return;
      this.reconnectAttempt++;
      if (this.reconnectAttempt >= 3) {
        this.openSSEFallback(token);
        return;
      }
      const delay = Math.min(1000 * Math.pow(2, this.reconnectAttempt), 15000);
      this.reconnectTimer = setTimeout(() => {
        const cur = this.auth.token();
        if (cur && this.shouldRun) this.openWebSocket(cur);
      }, delay);
    };
  }

  private openSSEFallback(token: string): void {
    this.sse?.close();
    const es = new EventSource(`/api/v1/events?token=${encodeURIComponent(token)}`);
    this.sse = es;
    es.onopen = () => {
      this.connected.set(true);
      this.transport.set('sse');
    };
    es.addEventListener('query', (evt: MessageEvent) => {
      try {
        this.pushQuery(JSON.parse(evt.data));
      } catch {}
    });
    es.onerror = () => {
      es.close();
      this.connected.set(false);
      this.transport.set('offline');
      if (this.shouldRun) {
        this.reconnectTimer = setTimeout(() => {
          const cur = this.auth.token();
          if (cur && this.shouldRun) {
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
