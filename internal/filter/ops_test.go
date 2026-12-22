package filter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestDisableAndDeleteCancelHangingDownloadQuickly(t *testing.T) {
	reqStarted := make(chan struct{}, 2)
	reqCancelled := make(chan struct{}, 2)

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
			select {
			case reqCancelled <- struct{}{}:
			default:
			}
		case <-time.After(30 * time.Second):
		}
	}))
	defer slowSrv.Close()

	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||fast.example.com^\n"))
	}))
	defer fastSrv.Close()

	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 4)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	eng := New(config.Default().Filter, st, nil)
	eng.SetCacheDir(filepath.Join(dir, "lists"))
	eng.retryBase = 1 * time.Millisecond

	slowList := &store.Blocklist{Name: "Slow Hanging List", URL: slowSrv.URL + "/hang", Format: "adblock", Enabled: true}
	fastList := &store.Blocklist{Name: "Fast List", URL: fastSrv.URL + "/fast", Format: "adblock", Enabled: true}
	if err := st.CreateBlocklist(context.Background(), slowList); err != nil {
		t.Fatalf("create slow list: %v", err)
	}
	if err := st.CreateBlocklist(context.Background(), fastList); err != nil {
		t.Fatalf("create fast list: %v", err)
	}

	// Start hanging download of slowList in background.
	refreshDone := make(chan error, 1)
	go func() {
		refreshDone <- eng.RefreshBlocklist(context.Background(), slowList.ID)
	}()

	select {
	case <-reqStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("hanging download never reached fake server")
	}

	// 1. Refreshing a DIFFERENT list must NOT be blocked by the hanging download!
	t0 := time.Now()
	if err := eng.RefreshBlocklist(context.Background(), fastList.ID); err != nil {
		t.Fatalf("fast list refresh failed while slow list hanging: %v", err)
	}
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("fast list refresh took too long (%v) while slow list was hanging", d)
	}

	// 2. Cancelling/disabling the hanging list must return in <200ms and abort the HTTP request!
	t1 := time.Now()
	cancelled := eng.CancelBlocklistOp(slowList.ID)
	slowList.Enabled = false
	slowList.State = "disabled"
	if err := st.UpdateBlocklist(context.Background(), slowList); err != nil {
		t.Fatalf("disable slow list: %v", err)
	}
	eng.TriggerReload(nil)
	if d := time.Since(t1); d > 200*time.Millisecond {
		t.Fatalf("disable took %v (want <200ms)", d)
	}
	if !cancelled {
		t.Fatalf("expected CancelBlocklistOp to report active download cancelled")
	}

	select {
	case err := <-refreshDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancelled download error, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("hanging download goroutine did not exit after cancellation")
	}

	select {
	case <-reqCancelled:
	case <-time.After(2 * time.Second):
		t.Fatalf("fake server did not observe client context cancellation")
	}
}
