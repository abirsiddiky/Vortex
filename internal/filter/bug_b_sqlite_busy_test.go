package filter_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/stats"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestBugB_ConcurrentBlocklistStatsAndQueryLogWritesZeroSQLiteBusy(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Use the same maxOpenConns=4 as production default config.
	st, err := store.OpenSQLite(filepath.Join(tmp, "vortex.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ql, err := stats.OpenQueryLogStore(filepath.Join(tmp, "querylog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	// Serve 8 distinct medium-sized blocklists so concurrent UpdateBlocklist calls contend heavily.
	var payload strings.Builder
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&payload, "0.0.0.0 busy-test-%d.ads.invalid\n", i)
	}
	baseBody := payload.String()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("# list " + r.URL.Path + "\n" + baseBody))
	}))
	defer srv.Close()

	eng := filter.New(config.FilterConfig{Enabled: true, BlockMode: "zero_ip"}, st, nil)
	eng.SetCacheDir(filepath.Join(tmp, "lists"))

	var ids []int64
	for i := 0; i < 8; i++ {
		bl := store.Blocklist{
			Name:    fmt.Sprintf("list-%d", i),
			URL:     fmt.Sprintf("%s/list-%d.txt", srv.URL, i),
			Format:  "hosts",
			Enabled: true,
		}
		if err := st.CreateBlocklist(ctx, &bl); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, bl.ID)
	}

	col := stats.New(1000, 7, st, false)
	col.SetQueryLogStore(ql, 7)
	defer col.Close()

	var busyErrors atomic.Int64
	var anyErrors sync.Map

	stopBg := make(chan struct{})
	var bgWG sync.WaitGroup

	// Concurrent stats rollups & buckets writer goroutines against vortex.db.
	for g := 0; g < 4; g++ {
		bgWG.Add(1)
		go func(worker int) {
			defer bgWG.Done()
			for i := 0; ; i++ {
				select {
				case <-stopBg:
					return
				default:
				}
				ts := time.Now().UTC().Truncate(time.Minute)
				if err := st.InsertTimeSeriesBucket(ctx, store.TimeSeriesBucket{
					Timestamp:    ts.Add(time.Duration(worker*1000+i) * time.Second),
					TotalQueries: 5,
					Blocked:      1,
				}); err != nil {
					if strings.Contains(strings.ToLower(err.Error()), "locked") || strings.Contains(strings.ToLower(err.Error()), "busy") {
						busyErrors.Add(1)
					}
					anyErrors.Store(fmt.Sprintf("stats-%d-%d", worker, i), err.Error())
				}
				if err := st.UpsertTimeSeriesRollup(ctx, "1h", store.TimeSeriesBucket{
					Timestamp:    ts.Truncate(time.Hour),
					TotalQueries: 1,
				}); err != nil {
					if strings.Contains(strings.ToLower(err.Error()), "locked") || strings.Contains(strings.ToLower(err.Error()), "busy") {
						busyErrors.Add(1)
					}
					anyErrors.Store(fmt.Sprintf("rollup-%d-%d", worker, i), err.Error())
				}
			}
		}(g)
	}

	// Concurrent querylog.db writes.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		for i := 0; ; i++ {
			select {
			case <-stopBg:
				return
			default:
			}
			ql.Enqueue(stats.QueryEvent{
				Timestamp: time.Now().UTC(),
				Domain:    fmt.Sprintf("q-%d.example.com.", i),
				Type:      "A",
				Client:    "192.168.1.50",
				Protocol:  "udp",
				Status:    stats.StatusCached,
				Rcode:     "NOERROR",
			})
			if i%50 == 0 {
				ql.Flush()
			}
		}
	}()

	// Run all 8 blocklist updates concurrently!
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(listID int64) {
			defer wg.Done()
			if err := eng.RefreshBlocklist(ctx, listID); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "locked") || strings.Contains(strings.ToLower(err.Error()), "busy") {
					busyErrors.Add(1)
				}
				anyErrors.Store(fmt.Sprintf("list-%d", listID), err.Error())
			}
		}(id)
	}
	wg.Wait()
	close(stopBg)
	bgWG.Wait()

	if busyErrors.Load() > 0 {
		anyErrors.Range(func(k, v any) bool {
			t.Logf("error[%v]: %v", k, v)
			return true
		})
		t.Fatalf("expected 0 SQLITE_BUSY errors under 8 concurrent list updates + stats + querylog writes, got %d", busyErrors.Load())
	}
	var errCount int
	anyErrors.Range(func(k, v any) bool {
		t.Logf("unexpected error[%v]: %v", k, v)
		errCount++
		return true
	})
	if errCount > 0 {
		t.Fatalf("expected 0 errors, got %d", errCount)
	}
}
