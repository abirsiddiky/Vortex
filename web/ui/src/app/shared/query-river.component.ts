import {
  AfterViewInit,
  Component,
  ElementRef,
  OnDestroy,
  OnInit,
  ViewChild,
  computed,
  inject,
  signal,
} from '@angular/core';
import { DatePipe, DecimalPipe } from '@angular/common';
import { Subscription } from 'rxjs';
import { RealtimeService } from '../services/realtime.service';
import { QueryEvent } from '../models/vortex.models';
import { StatusChipComponent } from './status-chip.component';
import { EmptyStateComponent } from './empty-state.component';

interface RiverMark {
  id: number;
  event: QueryEvent;
  lane: number; // 0..3 vertical lane inside strip
  bornAt: number;
}

const RIVER_DURATION_MS = 22000;
const MAX_RIVER_MARKS = 120;

@Component({
  selector: 'vtx-query-river',
  imports: [DatePipe, DecimalPipe, StatusChipComponent, EmptyStateComponent],
  template: `
    <section class="vtx-river" aria-label="Live query river">
      <div class="vtx-river__head">
        <div class="vtx-river__title-group">
          <h2 class="vtx-panel__title">Query river</h2>
          <span class="vtx-river__state">
            @if (paused()) {
              Paused
            } @else if (reducedMotion()) {
              Latest 30 queries
            } @else if (marks().length > 0) {
              Live stream
            } @else {
              Listening for queries
            }
          </span>
        </div>

        <div class="vtx-river__controls">
          <div class="vtx-river__key" aria-label="Status key">
            <span class="vtx-river__key-item" data-status="cached"><i aria-hidden="true">●</i> Cached</span>
            <span class="vtx-river__key-item" data-status="forwarded"><i aria-hidden="true">■</i> Forwarded</span>
            <span class="vtx-river__key-item" data-status="blocked"><i aria-hidden="true">│</i> Blocked</span>
            <span class="vtx-river__key-item" data-status="authoritative"><i aria-hidden="true">◆</i> Authoritative</span>
            <span class="vtx-river__key-item" data-status="allowed"><i aria-hidden="true">○</i> Allowed</span>
          </div>

          <button
            type="button"
            class="vtx-btn vtx-btn--compact"
            [attr.aria-pressed]="paused()"
            (click)="togglePause()"
          >
            {{ paused() ? 'Resume' : 'Pause' }}
          </button>
        </div>
      </div>

      @if (reducedMotion()) {
        @if (recentStatic().length === 0) {
          <div class="vtx-river__empty-box">
            <vtx-empty-state
              [compact]="true"
              title="No queries yet"
              guidance="Set this server's IP as the DNS server on a device or router to see traffic here."
            />
          </div>
        } @else {
          <div class="vtx-river__static-list" role="list">
            @for (ev of recentStatic(); track ev.id) {
              <div class="vtx-river__static-row" role="listitem">
                <span class="vtx-data vtx-river__static-time">{{ ev.timestamp | date:'HH:mm:ss' }}</span>
                <vtx-status-chip [status]="ev.status" />
                <span class="vtx-data vtx-river__static-domain">{{ ev.domain }}</span>
                <span class="vtx-tag">{{ ev.type }}</span>
                <span class="vtx-data vtx-secondary">{{ ev.client }}</span>
                <span class="vtx-data vtx-num vtx-secondary">{{ ev.latency_ms | number:'1.2-2' }} ms</span>
              </div>
            }
          </div>
        }
      } @else {
        <div
          #trackEl
          class="vtx-river__track"
          [class.vtx-river__track--paused]="paused()"
          [style.--river-travel.px]="trackWidth()"
          (mouseleave)="hovered.set(null)"
        >
          <div class="vtx-river__stage">
            @if (marks().length === 0) {
              <div class="vtx-river__empty-inline">
                @if (paused()) {
                  River paused. Select Resume to continue streaming incoming queries.
                } @else {
                  No queries yet. Set this server's IP as the DNS server on a device or router to see traffic here.
                }
              </div>
            } @else {
              @for (m of marks(); track m.id) {
                <button
                  type="button"
                  class="vtx-river__mark"
                  [attr.data-status]="m.event.status"
                  [style.top.%]="18 + m.lane * 20"
                  [style.animation-duration.ms]="riverDurationMs"
                  [attr.aria-label]="m.event.domain + ', ' + m.event.status + ', ' + m.event.type + ', ' + m.event.client"
                  (mouseenter)="selectMark(m, $event)"
                  (focus)="selectMark(m, $event)"
                  (blur)="hovered.set(null)"
                >
                  <span aria-hidden="true">{{ glyphFor(m.event.status) }}</span>
                </button>
              }
            }
          </div>

          @if (hovered(); as tip) {
            <div
              class="vtx-river__tooltip"
              role="tooltip"
              [style.left.px]="tooltipX()"
            >
              <div class="vtx-river__tooltip-top">
                <span class="vtx-data">{{ tip.domain }}</span>
                <vtx-status-chip [status]="tip.status" />
              </div>
              <div class="vtx-river__tooltip-meta">
                <span>Client <strong class="vtx-data">{{ tip.client || 'local' }}</strong></span>
                <span>Type <strong>{{ tip.type }}</strong></span>
                <span>Latency <strong class="vtx-data">{{ tip.latency_ms | number:'1.2-2' }} ms</strong></span>
              </div>
            </div>
          }
        </div>
      }
    </section>
  `,
  styles: `
    .vtx-river {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      padding: var(--space-4) var(--space-5);
    }

    .vtx-river__head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      margin-bottom: var(--space-3);
    }

    .vtx-river__title-group {
      display: flex;
      align-items: baseline;
      gap: var(--space-3);
    }

    .vtx-river__state {
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-river__controls {
      display: flex;
      align-items: center;
      gap: var(--space-4);
      flex-wrap: wrap;
    }

    .vtx-river__key {
      display: flex;
      align-items: center;
      gap: var(--space-3);
      flex-wrap: wrap;
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-river__key-item {
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }

    .vtx-river__key-item i {
      font-style: normal;
      font-size: 10px;
    }

    .vtx-river__key-item[data-status='cached'] i { color: var(--status-cached); }
    .vtx-river__key-item[data-status='forwarded'] i { color: var(--status-forwarded); }
    .vtx-river__key-item[data-status='blocked'] i { color: var(--status-blocked); }
    .vtx-river__key-item[data-status='authoritative'] i { color: var(--status-authoritative); }
    .vtx-river__key-item[data-status='allowed'] i { color: var(--status-allowed); }

    .vtx-river__track {
      position: relative;
      height: 60px;
      border-radius: var(--radius-sm);
      background: var(--bg-rail);
      border: 1px solid var(--border-hairline);
      overflow: visible;
    }

    .vtx-river__stage {
      position: relative;
      width: 100%;
      height: 100%;
      overflow: hidden;
    }

    .vtx-river__empty-inline {
      height: 100%;
      display: flex;
      align-items: center;
      padding: 0 var(--space-4);
      font-size: var(--text-sm);
      color: var(--text-secondary);
      max-width: 72ch;
    }

    .vtx-river__mark {
      position: absolute;
      right: 6px;
      width: 18px;
      height: 18px;
      margin-top: -9px;
      padding: 0;
      border: 0;
      background: transparent;
      cursor: pointer;
      display: grid;
      place-items: center;
      font-size: 12px;
      line-height: 1;
      color: var(--status-allowed);
      will-change: transform, opacity;
      animation-name: vtx-flow-rtl;
      animation-timing-function: linear;
      animation-fill-mode: forwards;
    }

    .vtx-river__track--paused .vtx-river__mark,
    .vtx-river__mark:hover,
    .vtx-river__mark:focus-visible {
      animation-play-state: paused;
    }

    .vtx-river__mark:hover,
    .vtx-river__mark:focus-visible {
      z-index: 5;
    }

    .vtx-river__mark[data-status='cached'] { color: var(--status-cached); }
    .vtx-river__mark[data-status='forwarded'] { color: var(--status-forwarded); }
    .vtx-river__mark[data-status='blocked'] { color: var(--status-blocked); font-weight: 600; }
    .vtx-river__mark[data-status='authoritative'] { color: var(--status-authoritative); }
    .vtx-river__mark[data-status='error'] { color: var(--status-error); }

    @keyframes vtx-flow-rtl {
      from {
        transform: translate3d(0, 0, 0);
        opacity: 1;
      }
      92% {
        opacity: 1;
      }
      to {
        transform: translate3d(calc(-1 * var(--river-travel, 960px)), 0, 0);
        opacity: 0;
      }
    }

    .vtx-river__tooltip {
      position: absolute;
      bottom: calc(100% + 8px);
      transform: translateX(-50%);
      z-index: 20;
      min-width: 240px;
      max-width: min(380px, 90vw);
      padding: 10px 12px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-strong);
      background: var(--bg-surface);
      box-shadow: var(--shadow-popover);
      pointer-events: none;
    }

    .vtx-river__tooltip-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      margin-bottom: 6px;
      word-break: break-all;
    }

    .vtx-river__tooltip-meta {
      display: flex;
      flex-wrap: wrap;
      gap: var(--space-3);
      font-size: var(--text-xs);
      color: var(--text-secondary);
    }

    .vtx-river__tooltip-meta strong {
      font-weight: 500;
      color: var(--text-primary);
    }

    .vtx-river__empty-box {
      padding: 0 var(--space-2);
    }

    .vtx-river__static-list {
      max-height: 240px;
      overflow-y: auto;
      border-top: 1px solid var(--border-hairline);
    }

    .vtx-river__static-row {
      display: grid;
      grid-template-columns: 72px 116px minmax(0, 1fr) 56px 120px 76px;
      align-items: center;
      gap: var(--space-3);
      padding: 7px 0;
      border-bottom: 1px solid var(--border-hairline);
      font-size: var(--text-xs);
    }

    .vtx-river__static-time {
      color: var(--text-secondary);
    }

    .vtx-river__static-domain {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    @media (max-width: 720px) {
      .vtx-river {
        padding: var(--space-3) var(--space-4);
      }

      .vtx-river__key {
        display: none;
      }

      .vtx-river__static-row {
        grid-template-columns: 1fr auto;
      }
    }
  `,
})
export class QueryRiverComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly realtime = inject(RealtimeService);
  private sub?: Subscription;
  private pruneTimer?: ReturnType<typeof setInterval>;
  private mediaQuery?: MediaQueryList;
  private resizeObserver?: ResizeObserver;
  private laneCursor = 0;

  @ViewChild('trackEl') trackEl?: ElementRef<HTMLDivElement>;

  readonly riverDurationMs = RIVER_DURATION_MS;
  readonly paused = signal(false);
  readonly reducedMotion = signal(false);
  readonly marks = signal<RiverMark[]>([]);
  readonly hovered = signal<QueryEvent | null>(null);
  readonly tooltipX = signal(160);
  readonly trackWidth = signal(960);

  readonly recentStatic = computed(() => this.realtime.liveQueries().slice(0, 30));

  private readonly onMotionChange = (e: MediaQueryListEvent) => {
    this.reducedMotion.set(e.matches);
  };

  ngOnInit(): void {
    if (typeof window !== 'undefined' && window.matchMedia) {
      this.mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
      this.reducedMotion.set(this.mediaQuery.matches);
      this.mediaQuery.addEventListener('change', this.onMotionChange);
    }

    const existing = this.realtime.liveQueries().slice(0, 24).reverse();
    const now = performance.now();
    if (existing.length > 0) {
      this.marks.set(
        existing.map((ev, idx) => ({
          id: ev.id,
          event: ev,
          lane: idx % 4,
          bornAt: now,
        })),
      );
    }

    this.sub = this.realtime.queryStream$.subscribe((ev) => {
      if (this.paused() || this.reducedMotion()) return;
      const mark: RiverMark = {
        id: ev.id,
        event: ev,
        lane: this.laneCursor++ % 4,
        bornAt: performance.now(),
      };
      this.marks.update((list) => {
        const next = [...list, mark];
        return next.length > MAX_RIVER_MARKS ? next.slice(next.length - MAX_RIVER_MARKS) : next;
      });
    });

    this.pruneTimer = setInterval(() => {
      if (this.paused()) return;
      const cutoff = performance.now() - RIVER_DURATION_MS;
      this.marks.update((list) => {
        const kept = list.filter((m) => m.bornAt > cutoff);
        return kept.length === list.length ? list : kept;
      });
    }, 2000);
  }

  ngAfterViewInit(): void {
    const el = this.trackEl?.nativeElement;
    if (el && typeof ResizeObserver !== 'undefined') {
      this.trackWidth.set(Math.max(el.clientWidth - 24, 240));
      this.resizeObserver = new ResizeObserver((entries) => {
        for (const entry of entries) {
          this.trackWidth.set(Math.max(entry.contentRect.width - 24, 240));
        }
      });
      this.resizeObserver.observe(el);
    }
  }

  ngOnDestroy(): void {
    this.sub?.unsubscribe();
    if (this.pruneTimer) clearInterval(this.pruneTimer);
    this.mediaQuery?.removeEventListener('change', this.onMotionChange);
    this.resizeObserver?.disconnect();
  }

  togglePause(): void {
    this.paused.update((v) => !v);
    if (this.paused()) {
      this.hovered.set(null);
    }
  }

  selectMark(mark: RiverMark, evt: Event): void {
    this.hovered.set(mark.event);
    const el = evt.currentTarget as HTMLElement | null;
    const track = this.trackEl?.nativeElement;
    if (el && track) {
      const rect = el.getBoundingClientRect();
      const trackRect = track.getBoundingClientRect();
      const rawX = rect.left - trackRect.left + rect.width / 2;
      const clamped = Math.max(130, Math.min(trackRect.width - 130, rawX));
      this.tooltipX.set(clamped);
    }
  }

  glyphFor(status: string): string {
    switch (status) {
      case 'cached':
        return '●';
      case 'forwarded':
        return '■';
      case 'authoritative':
        return '◆';
      case 'blocked':
        return '│';
      case 'error':
        return '▲';
      default:
        return '○';
    }
  }
}
