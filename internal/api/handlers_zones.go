package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/authority"
	"github.com/vortex-dns/vortex/internal/store"
)

func (s *Server) handleListZones(w http.ResponseWriter, r *http.Request) {
	zones, err := s.deps.Store.ListZones(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if zones == nil {
		zones = []store.Zone{}
	}
	writeJSON(w, http.StatusOK, zones)
}

func (s *Server) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	var z store.Zone
	if err := json.NewDecoder(r.Body).Decode(&z); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	z.Name = strings.ToLower(dns.Fqdn(strings.TrimSpace(z.Name)))
	if z.Name == "." && z.Type == "" {
		writeError(w, http.StatusBadRequest, "zone name is required")
		return
	}
	if z.PrimaryNS == "" {
		z.PrimaryNS = "ns1." + z.Name
	}
	if z.AdminEmail == "" {
		z.AdminEmail = "hostmaster." + z.Name
	}
	if err := s.deps.Store.CreateZone(r.Context(), &z); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "zone already exists in this view")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Authority.Reload(r.Context())
	s.updateGauges()
	writeJSON(w, http.StatusCreated, z)
}

func (s *Server) handleGetZone(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	z, err := s.deps.Store.GetZone(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, z)
}

func (s *Server) handleUpdateZone(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	var z store.Zone
	if err := json.NewDecoder(r.Body).Decode(&z); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	z.ID = id
	z.Name = strings.ToLower(dns.Fqdn(strings.TrimSpace(z.Name)))
	if err := s.deps.Store.UpdateZone(r.Context(), &z); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "zone not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Authority.Reload(r.Context())
	s.deps.Cache.FlushDomain(z.Name)
	writeJSON(w, http.StatusOK, z)
}

func (s *Server) handleDeleteZone(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	z, _ := s.deps.Store.GetZone(r.Context(), id)
	if err := s.deps.Store.DeleteZone(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "zone not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Authority.Reload(r.Context())
	if z != nil {
		s.deps.Cache.FlushDomain(z.Name)
	}
	s.updateGauges()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRecords(w http.ResponseWriter, r *http.Request) {
	zoneID, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	recs, err := s.deps.Store.ListRecords(r.Context(), zoneID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if recs == nil {
		recs = []store.Record{}
	}
	writeJSON(w, http.StatusOK, recs)
}

func (s *Server) handleCreateRecord(w http.ResponseWriter, r *http.Request) {
	zoneID, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	z, err := s.deps.Store.GetZone(r.Context(), zoneID)
	if err != nil {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	var rec store.Record
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rec.ZoneID = zoneID
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if rec.Name == "" || rec.Name == "@" {
		rec.Name = z.Name
	} else if !strings.HasSuffix(rec.Name, ".") {
		rec.Name = strings.ToLower(rec.Name + "." + z.Name)
	}
	if err := s.deps.Store.CreateRecord(r.Context(), &rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Authority.IncrementZoneSerial(r.Context(), zoneID, []store.ZoneChange{
		{Action: "add", RecordName: rec.Name, RecordType: rec.Type, RecordTTL: rec.TTL, RecordData: rec.Value},
	})
	s.deps.Cache.FlushDomain(rec.Name)
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	zoneID, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	recID, err := pathID(r, "recId")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid record id")
		return
	}
	oldRec, err := s.deps.Store.GetRecord(r.Context(), recID)
	if err != nil {
		writeError(w, http.StatusNotFound, "record not found")
		return
	}
	var rec store.Record
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rec.ID = recID
	rec.ZoneID = zoneID
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if err := s.deps.Store.UpdateRecord(r.Context(), &rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Authority.IncrementZoneSerial(r.Context(), zoneID, []store.ZoneChange{
		{Action: "delete", RecordName: oldRec.Name, RecordType: oldRec.Type, RecordTTL: oldRec.TTL, RecordData: oldRec.Value},
		{Action: "add", RecordName: rec.Name, RecordType: rec.Type, RecordTTL: rec.TTL, RecordData: rec.Value},
	})
	s.deps.Cache.FlushDomain(rec.Name)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDeleteRecord(w http.ResponseWriter, r *http.Request) {
	zoneID, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	recID, err := pathID(r, "recId")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid record id")
		return
	}
	oldRec, err := s.deps.Store.GetRecord(r.Context(), recID)
	if err != nil {
		writeError(w, http.StatusNotFound, "record not found")
		return
	}
	if err := s.deps.Store.DeleteRecord(r.Context(), recID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Authority.IncrementZoneSerial(r.Context(), zoneID, []store.ZoneChange{
		{Action: "delete", RecordName: oldRec.Name, RecordType: oldRec.Type, RecordTTL: oldRec.TTL, RecordData: oldRec.Value},
	})
	s.deps.Cache.FlushDomain(oldRec.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleImportZone(w http.ResponseWriter, r *http.Request) {
	origin := r.URL.Query().Get("origin")
	view := r.URL.Query().Get("view")
	if origin == "" {
		writeError(w, http.StatusBadRequest, "origin query parameter is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	z, count, err := s.deps.Authority.ImportBIND(r.Context(), origin, view, strings.NewReader(string(body)))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.deps.Cache.FlushDomain(z.Name)
	s.updateGauges()
	writeJSON(w, http.StatusOK, map[string]any{"zone": z, "imported_records": count})
}

func (s *Server) handleExportZone(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	content, err := s.deps.Authority.ExportBIND(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
}

func (s *Server) handleZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	keys, err := s.deps.Store.ListDNSSECKeys(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if keys == nil {
		keys = []store.DNSSECKey{}
	}
	writeJSON(w, http.StatusOK, keys)
}

func (s *Server) handleSyncSecondaryZone(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	z, err := s.deps.Store.GetZone(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	if err := s.deps.Authority.PullSecondaryZone(r.Context(), z.Name); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
}

func (s *Server) handleListTSIGKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.deps.Store.ListTSIGKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if keys == nil {
		keys = []store.TSIGKey{}
	}
	// Redact shared secrets when listing keys.
	for i := range keys {
		keys[i].Secret = "***REDACTED***"
	}
	writeJSON(w, http.StatusOK, keys)
}

func (s *Server) handleCreateTSIGKey(w http.ResponseWriter, r *http.Request) {
	var k store.TSIGKey
	if err := json.NewDecoder(r.Body).Decode(&k); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	k.Name = strings.ToLower(dns.Fqdn(strings.TrimSpace(k.Name)))
	if k.Name == "." {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	alg, err := authority.NormalizeTSIGAlgorithm(k.Algorithm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k.Algorithm = alg
	if strings.TrimSpace(k.Secret) == "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		k.Secret = base64.StdEncoding.EncodeToString(raw)
	} else if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.Secret)); err != nil {
		writeError(w, http.StatusBadRequest, "secret must be valid base64")
		return
	}
	if err := s.deps.Store.CreateTSIGKey(r.Context(), &k); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "TSIG key name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Authority.Reload(r.Context())
	writeJSON(w, http.StatusCreated, k)
}

func (s *Server) handleDeleteTSIGKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid TSIG key id")
		return
	}
	if err := s.deps.Store.DeleteTSIGKey(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "TSIG key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Authority.Reload(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func pathID(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(r.PathValue(name), 10, 64)
}
