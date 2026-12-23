import {
  AfterViewInit,
  Component,
  ElementRef,
  OnDestroy,
  OnInit,
  ViewChild,
  computed,
  effect,
  inject,
  signal,
} from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { Chart, Plugin, registerables } from 'chart.js';
import { ApiService } from '../../services/api.service';
import { RealtimeService } from '../../services/realtime.service';
import { ThemeService } from '../../services/theme.service';
import { DashboardPayload, TimeSeriesBucket } from '../../models/vortex.models';
import { QueryRiverComponent } from '../../shared/query-river.component';
import { StatBandComponent, StatBandData } from '../../shared/stat-band.component';
import { EmptyStateComponent } from '../../shared/empty-state.component';
import { ConfirmBarComponent } from '../../shared/confirm-bar.component';
import { ToastService } from '../../services/toast.service';

Chart.register(...registerables);

function cssToken(name: string, fallback: string): string {
  if (typeof window === 'undefined') return fallback;
  const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return val || fallback;
}

/** Custom Chart.js plugin: draws ms values at the end of horizontal upstream bars and a vertical mean line. */
const upstreamAnnotationsPlugin: Plugin<'bar'> = {
  id: 'vtxUpstreamAnnotations',
  afterDatasetsDraw(chart) {
    const ctx = chart.ctx;
    const meta = chart.getDatasetMeta(0);
    const dataset = chart.data.datasets[0];
    if (!meta || !dataset || !meta.data.length) return;

    const values = dataset.data as number[];
    const avg = values.reduce((acc, v) => acc + v, 0) / values.length;
    const xScale = chart.scales['x'];
    const yScale = chart.scales['y'];
    const textSecondary = cssToken('--text-secondary', '#9898a0');
    const textPrimary = cssToken('--text-primary', '#ececef');
    const borderStrong = cssToken('--border-strong', '#3e3e45');

    ctx.save();

    // Vertical dashed average marker line with clamped label so it never clips
    if (avg > 0 && xScale && yScale) {
      const avgX = xScale.getPixelForValue(avg);
      ctx.beginPath();
      ctx.setLineDash([3, 3]);
      ctx.strokeStyle = borderStrong;
      ctx.lineWidth = 1;
      ctx.moveTo(avgX, yScale.top);
      ctx.lineTo(avgX, yScale.bottom);
      ctx.stroke();
      ctx.setLineDash([]);

      const labelX = Math.max(xScale.left + 32, Math.min(xScale.right - 32, avgX));
      ctx.fillStyle = textSecondary;
      ctx.font = '400 11px "IBM Plex Sans", sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'bottom';
      ctx.fillText(`Avg ${Math.round(avg)} ms`, labelX, yScale.top - 4);
    }

    // Value label at the end of each horizontal bar
    ctx.fillStyle = textPrimary;
    ctx.font = '500 12px "IBM Plex Mono", monospace';
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    meta.data.forEach((bar, i) => {
      const val = values[i];
      ctx.fillText(`${val.toFixed(1)} ms`, bar.x + 8, bar.y);
    });

    ctx.restore();
  },
};

@Component({
  selector: 'app-dashboard',
  imports: [
    DecimalPipe,
    QueryRiverComponent,
    StatBandComponent,
    EmptyStateComponent,
    ConfirmBarComponent,
  ],
  templateUrl: './dashboard.component.html',
  styleUrl: './dashboard.component.scss',
})
export class DashboardComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly api = inject(ApiService);
  private readonly realtime = inject(RealtimeService);
  private readonly theme = inject(ThemeService);
  private readonly toast = inject(ToastService);

  @ViewChild('qpsCanvas') qpsCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('upstreamCanvas') upstreamCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('historyCanvas') historyCanvas?: ElementRef<HTMLCanvasElement>;

  readonly windows: ('24h' | '7d' | '30d')[] = ['24h', '7d', '30d'];
  readonly historyWindow = signal<'24h' | '7d' | '30d'>('24h');
  readonly data = signal<DashboardPayload | null>(null);
  readonly history = signal<TimeSeriesBucket[]>([]);
  readonly loadError = signal('');

  readonly confirmFlushOpen = signal(false);
  readonly flushing = signal(false);

  readonly hasLiveTraffic = computed(() => {
    const pts = this.data()?.summary.live_qps ?? [];
    return pts.some((p) => p.queries > 0 || p.blocked > 0);
  });

  readonly statBand = computed<StatBandData>(() => {
    const d = this.data();
    return {
      qps: d?.summary.current_qps ?? 0,
      totalQueries: d?.summary.total_queries ?? 0,
      blockedPct: d?.summary.blocked_pct ?? 0,
      blockedCount: d?.summary.blocked ?? 0,
      cacheHitPct: d?.summary.cache_hit_pct ?? 0,
      cacheEntries: d?.cache.entries ?? 0,
      avgLatencyMs: d?.summary.avg_latency_ms ?? 0,
    };
  });

  private qpsChart?: Chart;
  private upstreamChart?: Chart;
  private historyChart?: Chart;

  constructor() {
    effect(() => {
      const live = this.realtime.latestSummary();
      if (live) {
        this.data.set(live);
        queueMicrotask(() => this.updateCharts(live));
      }
    });

    // Re-read theme tokens into Chart.js canvases whenever dark/light toggles.
    effect(() => {
      this.theme.dark();
      const cur = this.data();
      if (cur) {
        setTimeout(() => {
          this.rebuildCharts(cur);
        }, 0);
      }
    });
  }

  ngOnInit(): void {
    this.api.getSummary().subscribe({
      next: (res) => {
        this.loadError.set('');
        this.data.set(res);
        setTimeout(() => this.updateCharts(res), 0);
      },
      error: () => {
        this.loadError.set(
          'Vortex did not respond to /api/v1/stats/summary. Check that the server is running and reload this page.',
        );
      },
    });
    this.loadHistory('24h');
  }

  ngAfterViewInit(): void {
    const cur = this.data();
    if (cur) this.updateCharts(cur);
  }

  ngOnDestroy(): void {
    this.qpsChart?.destroy();
    this.upstreamChart?.destroy();
    this.historyChart?.destroy();
  }

  loadHistory(w: '24h' | '7d' | '30d'): void {
    this.historyWindow.set(w);
    this.api.getHistory(w).subscribe({
      next: (buckets) => {
        const list = buckets || [];
        this.history.set(list);
        if (list.length === 0) {
          this.historyChart?.destroy();
          this.historyChart = undefined;
          return;
        }
        setTimeout(() => this.renderHistoryChart(list), 0);
      },
      error: () => {
        this.toast.error('Could not load historical query data. Check the server connection and try again.');
      },
    });
  }

  confirmFlush(): void {
    this.flushing.set(true);
    this.api.flushCache().subscribe({
      next: () => {
        this.flushing.set(false);
        this.confirmFlushOpen.set(false);
        this.toast.show('Cache flushed');
        this.api.getSummary().subscribe((res) => this.data.set(res));
      },
      error: () => {
        this.flushing.set(false);
        this.toast.error('Could not flush cache. Confirm you are signed in as an admin and try again.');
      },
    });
  }

  barPercent(count: number, items: { count: number }[]): number {
    if (!items || items.length === 0 || count <= 0) return 0;
    const max = items[0]?.count || 1;
    return Math.max(4, Math.min(100, (count / max) * 100));
  }

  formatUptime(sec: number): string {
    const total = Number.isFinite(sec) && sec > 0 ? Math.floor(sec) : 0;
    const d = Math.floor(total / 86400);
    const h = Math.floor((total % 86400) / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m`;
    return `${s}s`;
  }

  private rebuildCharts(payload: DashboardPayload): void {
    this.qpsChart?.destroy();
    this.qpsChart = undefined;
    this.upstreamChart?.destroy();
    this.upstreamChart = undefined;
    this.historyChart?.destroy();
    this.historyChart = undefined;
    this.updateCharts(payload);
    if (this.history().length > 0) {
      this.renderHistoryChart(this.history());
    }
  }

  private updateCharts(payload: DashboardPayload): void {
    const gridColor = cssToken('--border-hairline', '#2c2c31');
    const tickColor = cssToken('--text-secondary', '#9898a0');
    const forwardedColor = cssToken('--status-forwarded', '#5b9bd5');
    const blockedColor = cssToken('--status-blocked', '#df5c5c');
    const fontFamily = '"IBM Plex Sans", sans-serif';

    // 1. Live QPS line chart (only mounted when traffic > 0)
    if (this.hasLiveTraffic() && this.qpsCanvas?.nativeElement) {
      const labels = payload.summary.live_qps.map((p) =>
        new Date(p.timestamp * 1000).toLocaleTimeString([], { minute: '2-digit', second: '2-digit' }),
      );
      const total = payload.summary.live_qps.map((p) => p.queries);
      const blocked = payload.summary.live_qps.map((p) => p.blocked);

      if (!this.qpsChart) {
        this.qpsChart = new Chart(this.qpsCanvas.nativeElement, {
          type: 'line',
          data: {
            labels,
            datasets: [
              {
                label: 'Total',
                data: total,
                borderColor: forwardedColor,
                borderWidth: 1.75,
                backgroundColor: 'transparent',
                fill: false,
                tension: 0.2,
                pointRadius: 0,
                pointHoverRadius: 3,
              },
              {
                label: 'Blocked',
                data: blocked,
                borderColor: blockedColor,
                borderWidth: 1.5,
                backgroundColor: 'transparent',
                fill: false,
                tension: 0.2,
                pointRadius: 0,
                pointHoverRadius: 3,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
              legend: { display: false },
              tooltip: {
                displayColors: true,
                padding: 8,
                cornerRadius: 6,
              },
            },
            scales: {
              x: {
                grid: { display: false },
                border: { color: gridColor },
                ticks: {
                  color: tickColor,
                  maxTicksLimit: 6,
                  maxRotation: 0,
                  font: { family: fontFamily, size: 11 },
                },
              },
              y: {
                beginAtZero: true,
                grid: { color: gridColor },
                border: { display: false },
                ticks: {
                  color: tickColor,
                  precision: 0,
                  maxTicksLimit: 5,
                  font: { family: fontFamily, size: 11 },
                },
              },
            },
          },
        });
      } else {
        this.qpsChart.data.labels = labels;
        this.qpsChart.data.datasets[0].data = total;
        this.qpsChart.data.datasets[1].data = blocked;
        this.qpsChart.update('none');
      }
    } else if (!this.hasLiveTraffic() && this.qpsChart) {
      this.qpsChart.destroy();
      this.qpsChart = undefined;
    }

    // 2. Upstream response time: horizontal bars sorted slowest -> fastest + end labels + average line
    if (payload.upstreams.length > 0 && this.upstreamCanvas?.nativeElement) {
      const sorted = [...payload.upstreams].sort((a, b) => b.avg_rtt_ms - a.avg_rtt_ms);
      const labels = sorted.map((u) => u.name);
      const rtts = sorted.map((u) => Number(u.avg_rtt_ms.toFixed(1)));
      const colors = sorted.map((u) => (u.healthy ? forwardedColor : blockedColor));
      const maxVal = Math.max(...rtts, 10);

      if (!this.upstreamChart) {
        this.upstreamChart = new Chart(this.upstreamCanvas.nativeElement, {
          type: 'bar',
          data: {
            labels,
            datasets: [
              {
                label: 'Response time',
                data: rtts,
                backgroundColor: colors,
                borderRadius: 2,
                barThickness: 18,
              },
            ],
          },
          plugins: [upstreamAnnotationsPlugin],
          options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            layout: { padding: { top: 18, right: 56 } },
            plugins: {
              legend: { display: false },
              tooltip: {
                callbacks: {
                  label: (ctx) => `${Number(ctx.parsed.x).toFixed(1)} ms`,
                },
              },
            },
            scales: {
              x: {
                beginAtZero: true,
                suggestedMax: maxVal * 1.15,
                grid: { display: false },
                border: { display: false },
                ticks: { display: false },
              },
              y: {
                grid: { display: false },
                border: { display: false },
                ticks: {
                  color: tickColor,
                  font: { family: fontFamily, size: 12 },
                },
              },
            },
          },
        });
      } else {
        this.upstreamChart.data.labels = labels;
        this.upstreamChart.data.datasets[0].data = rtts;
        this.upstreamChart.data.datasets[0].backgroundColor = colors;
        if (this.upstreamChart.options.scales?.['x']) {
          (this.upstreamChart.options.scales['x'] as any).suggestedMax = maxVal * 1.15;
        }
        this.upstreamChart.update('none');
      }
    }
  }

  private renderHistoryChart(buckets: TimeSeriesBucket[]): void {
    if (!this.historyCanvas?.nativeElement || buckets.length === 0) return;

    const gridColor = cssToken('--border-hairline', '#2c2c31');
    const tickColor = cssToken('--text-secondary', '#9898a0');
    const forwardedColor = cssToken('--status-forwarded', '#5b9bd5');
    const blockedColor = cssToken('--status-blocked', '#df5c5c');
    const fontFamily = '"IBM Plex Sans", sans-serif';

    const labels = buckets.map((b) =>
      new Date(b.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    );
    const total = buckets.map((b) => b.total_queries);
    const blocked = buckets.map((b) => b.blocked);

    if (!this.historyChart) {
      this.historyChart = new Chart(this.historyCanvas.nativeElement, {
        type: 'bar',
        data: {
          labels,
          datasets: [
            { label: 'Total', data: total, backgroundColor: forwardedColor, borderRadius: 2 },
            { label: 'Blocked', data: blocked, backgroundColor: blockedColor, borderRadius: 2 },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          plugins: { legend: { display: false } },
          scales: {
            x: {
              grid: { display: false },
              border: { color: gridColor },
              ticks: {
                color: tickColor,
                maxTicksLimit: 8,
                maxRotation: 0,
                font: { family: fontFamily, size: 11 },
              },
            },
            y: {
              beginAtZero: true,
              grid: { color: gridColor },
              border: { display: false },
              ticks: {
                color: tickColor,
                precision: 0,
                maxTicksLimit: 5,
                font: { family: fontFamily, size: 11 },
              },
            },
          },
        },
      });
    } else {
      this.historyChart.data.labels = labels;
      this.historyChart.data.datasets[0].data = total;
      this.historyChart.data.datasets[1].data = blocked;
      this.historyChart.update();
    }
  }
}
