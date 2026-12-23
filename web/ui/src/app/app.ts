import { Component, HostListener, OnDestroy, OnInit, computed, effect, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { AuthService } from './services/auth.service';
import { RealtimeService } from './services/realtime.service';
import { ThemeService } from './services/theme.service';
import { ToastService } from './services/toast.service';
import { ToastComponent } from './shared/toast.component';

interface NavGroup {
  label: string;
  items: { label: string; path: string; icon: string }[];
}

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, DecimalPipe, ToastComponent],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App implements OnInit, OnDestroy {
  readonly auth = inject(AuthService);
  readonly realtime = inject(RealtimeService);
  readonly theme = inject(ThemeService);
  readonly toast = inject(ToastService);

  readonly mobileMenuOpen = signal(false);

  readonly cacheMB = computed(() => {
    const bytes = this.realtime.latestSummary()?.cache?.memory_used_bytes ?? 0;
    return bytes / 1048576;
  });

  readonly liveQPS = computed(() => this.realtime.latestSummary()?.summary?.current_qps ?? 0);

  readonly navGroups: NavGroup[] = [
    {
      label: 'Monitor',
      items: [
        { label: 'Dashboard', path: '/dashboard', icon: 'dashboard' },
        { label: 'Query log', path: '/query-log', icon: 'log' },
      ],
    },
    {
      label: 'Manage',
      items: [
        { label: 'Filtering', path: '/filtering', icon: 'filter' },
        { label: 'Zones', path: '/zones', icon: 'zones' },
        { label: 'Clients', path: '/clients', icon: 'clients' },
        { label: 'Upstreams', path: '/upstreams', icon: 'upstreams' },
        { label: 'Cluster', path: '/cluster', icon: 'cluster' },
        { label: 'Settings', path: '/settings', icon: 'settings' },
      ],
    },
  ];

  constructor() {
    effect(() => {
      const tok = this.auth.token();
      if (tok && !this.auth.isTokenExpired(tok)) {
        this.realtime.connect();
      } else {
        this.realtime.disconnect();
      }
    });
  }

  @HostListener('document:visibilitychange')
  onVisibilityChange(): void {
    if (document.visibilityState === 'visible' && this.auth.isAuthenticated()) {
      this.auth.maybeRefreshSession();
    }
  }

  @HostListener('document:keydown.escape')
  onEscape(): void {
    if (this.mobileMenuOpen()) {
      this.mobileMenuOpen.set(false);
    }
  }

  ngOnInit(): void {
    if (this.auth.isAuthenticated()) {
      this.realtime.connect();
    }
  }

  ngOnDestroy(): void {
    this.realtime.disconnect();
  }
}
