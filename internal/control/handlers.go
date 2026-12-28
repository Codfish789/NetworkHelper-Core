package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const maxRuleImportBytes = 2*catalog.MaxPackBytes + 64*1024

func (s *Server) registerRoutes() {
	m := s.mux

	m.HandleFunc("GET /api/v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	m.HandleFunc("GET /api/v1/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.Info())
	})
	m.HandleFunc("GET /api/v1/snapshot", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.Snapshot(r.Context()))
	})
	m.HandleFunc("POST /api/v1/events/ticket", func(w http.ResponseWriter, r *http.Request) {
		if !s.rateDisabled {
			if ok, retry := s.tktLimiter.allow(clientRateKey(r)); !ok {
				writeRateLimited(w, "too many SSE ticket requests; retry later", retry)
				return
			}
		}
		tkt, err := s.issueSSETicket()
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, tkt)
	})
	m.HandleFunc("GET /api/v1/events", s.handleSSE)
	m.HandleFunc("GET /api/v1/logs/stream", s.handleLogSSE)

	// Jobs
	m.HandleFunc("GET /api/v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.Jobs().List())
	})
	m.HandleFunc("GET /api/v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		snap, ok := s.daemon.Jobs().Get(r.PathValue("id"))
		if !ok {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeNotFound, "job not found", false, nil))
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})
	m.HandleFunc("POST /api/v1/jobs/probe", s.handleStartProbe)
	m.HandleFunc("POST /api/v1/jobs/health", s.handleStartHealth)
	m.HandleFunc("POST /api/v1/jobs/resolvers", s.handleStartResolvers)
	m.HandleFunc("POST /api/v1/jobs/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		snap, err := s.daemon.Jobs().Cancel(r.PathValue("id"))
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	// Preview-then-Commit & Hosts mutations
	m.HandleFunc("POST /api/v1/apply/previews", s.handleStartPreview)
	m.HandleFunc("GET /api/v1/apply/previews/{planId}", func(w http.ResponseWriter, r *http.Request) {
		pl, ok := s.daemon.Planner().Get(r.PathValue("planId"))
		if !ok {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeNotFound, "preview plan not found", false, nil))
			return
		}
		writeJSON(w, http.StatusOK, pl)
	})
	m.HandleFunc("POST /api/v1/apply/previews/{planId}/commit", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		out, err := s.daemon.CommitPreviewPlan(r.Context(), r.PathValue("planId"))
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	m.HandleFunc("POST /api/v1/hosts/apply", s.handleDirectApply)
	m.HandleFunc("GET /api/v1/hosts/raw", func(w http.ResponseWriter, r *http.Request) {
		doc, err := s.daemon.ReadHostsRaw()
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, doc)
	})
	m.HandleFunc("PUT /api/v1/hosts/raw", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.HostsRawWriteRequest
		if err := decodeJSON(w, r, &req, 6<<20); err != nil {
			writeAPIError(w, err)
			return
		}
		out, err := s.daemon.WriteHostsRaw(r.Context(), req)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	m.HandleFunc("GET /api/v1/hosts/backups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.ListHostsBackups())
	})
	m.HandleFunc("GET /api/v1/hosts/backups/{backupId}", func(w http.ResponseWriter, r *http.Request) {
		doc, err := s.daemon.ReadHostsBackup(r.PathValue("backupId"))
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, doc)
	})
	m.HandleFunc("POST /api/v1/hosts/flush", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, s.daemon.FlushHostsDNS(r.Context()))
	})
	m.HandleFunc("POST /api/v1/hosts/restore/{backupId}", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		out, err := s.daemon.RestoreHostsBackupByID(r.Context(), r.PathValue("backupId"))
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	m.HandleFunc("POST /api/v1/hosts/restore", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.RestoreRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		out, err := s.daemon.RestoreHostsWithOptions(r.Context(), req.FromBackup, req.RestoreInitial)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	// Rules CRUD & packs
	m.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		rules, groups, ver := s.daemon.RuleStore().Snapshot()
		writeJSON(w, http.StatusOK, v1.RulesResponse{Version: ver, Rules: rules, Groups: groups})
	})
	m.HandleFunc("POST /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var rule v1.Rule
		if err := decodeJSON(w, r, &rule, maxRuleJSONBytes); err != nil {
			writeAPIError(w, err)
			return
		}
		// Prevent API callers from forging subscription ownership on manually created rules.
		rule.SubscriptionID = ""
		rules, groups, ver, err := s.daemon.RuleStore().Upsert(r.Context(), rule)
		if err != nil {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
			return
		}
		s.daemon.Planner().InvalidateAll()
		s.daemon.SyncProxyAllowlist()
		s.daemon.RecordAudit("rules.upsert", "api", "ok", fmt.Sprintf("rule=%s version=%d", rule.ID, ver), nil)
		resp := v1.RulesResponse{Version: ver, Rules: rules, Groups: groups}
		s.daemon.Bus().Publish("rules.updated", "", resp)
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("PATCH /api/v1/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var patch v1.RulePatch
		if err := decodeJSON(w, r, &patch, maxRuleJSONBytes); err != nil {
			writeAPIError(w, err)
			return
		}
		ruleID := r.PathValue("id")
		rules, groups, ver, err := s.daemon.RuleStore().Patch(r.Context(), ruleID, patch)
		if err != nil {
			if errors.Is(err, catalog.ErrRulesVersionConflict) {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeVersionConflict, err.Error(), false, map[string]any{"currentVersion": ver}))
				return
			}
			code := v1.ErrCodeValidationFailed
			if errors.Is(err, catalog.ErrRuleNotFound) {
				code = v1.ErrCodeNotFound
			}
			writeAPIError(w, v1.NewAPIError(code, err.Error(), false, nil))
			return
		}
		s.daemon.Planner().InvalidateAll()
		s.daemon.SyncProxyAllowlist()
		s.daemon.RecordAudit("rules.patch", "api", "ok", fmt.Sprintf("rule=%s version=%d", ruleID, ver), nil)
		resp := v1.RulesResponse{Version: ver, Rules: rules, Groups: groups}
		s.daemon.Bus().Publish("rules.updated", "", resp)
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("DELETE /api/v1/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		ruleID := r.PathValue("id")
		rules, groups, ver, err := s.daemon.RuleStore().Delete(r.Context(), ruleID)
		if err != nil {
			code := v1.ErrCodeValidationFailed
			if errors.Is(err, catalog.ErrRuleNotFound) {
				code = v1.ErrCodeNotFound
			}
			writeAPIError(w, v1.NewAPIError(code, err.Error(), false, nil))
			return
		}
		s.daemon.Planner().InvalidateAll()
		s.daemon.SyncProxyAllowlist()
		s.daemon.RecordAudit("rules.delete", "api", "ok", fmt.Sprintf("rule=%s version=%d", ruleID, ver), nil)
		resp := v1.RulesResponse{Version: ver, Rules: rules, Groups: groups}
		s.daemon.Bus().Publish("rules.updated", "", resp)
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("POST /api/v1/rules/reset-builtins", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		resetCount, rules, groups, ver, err := s.daemon.RuleStore().ResetBuiltins(r.Context())
		if err != nil {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil))
			return
		}
		resp := v1.RulesResponse{Version: ver, Rules: rules, Groups: groups}
		if resetCount > 0 {
			s.daemon.Planner().InvalidateAll()
			s.daemon.SyncProxyAllowlist()
			s.daemon.RecordAudit("rules.reset_builtins", "api", "ok", fmt.Sprintf("reset=%d version=%d", resetCount, ver), nil)
			s.daemon.Bus().Publish("rules.updated", "", resp)
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("POST /api/v1/rules/{id}/reset", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		ruleID := r.PathValue("id")
		rules, groups, ver, err := s.daemon.RuleStore().ResetRule(r.Context(), ruleID)
		if err != nil {
			code := v1.ErrCodeValidationFailed
			if errors.Is(err, catalog.ErrRuleNotFound) {
				code = v1.ErrCodeNotFound
			}
			writeAPIError(w, v1.NewAPIError(code, err.Error(), false, nil))
			return
		}
		s.daemon.Planner().InvalidateAll()
		s.daemon.SyncProxyAllowlist()
		s.daemon.RecordAudit("rules.reset", "api", "ok", fmt.Sprintf("rule=%s version=%d", ruleID, ver), nil)
		resp := v1.RulesResponse{Version: ver, Rules: rules, Groups: groups}
		s.daemon.Bus().Publish("rules.updated", "", resp)
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("POST /api/v1/rules/selection", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.RuleSelectionRequest
		if err := decodeJSON(w, r, &req, 2<<20); err != nil {
			writeAPIError(w, err)
			return
		}
		rules, groups, ver, err := s.daemon.RuleStore().ApplySelection(r.Context(), req)
		if err != nil {
			if errors.Is(err, catalog.ErrRulesVersionConflict) {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeVersionConflict, err.Error(), false, map[string]any{"currentVersion": ver}))
			} else {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
			}
			return
		}
		resp := v1.RulesResponse{Version: ver, Rules: rules, Groups: groups}
		if ver != req.ExpectedVersion {
			s.daemon.Planner().InvalidateAll()
			s.daemon.SyncProxyAllowlist()
			s.daemon.RecordAudit("rules.selection", "api", "ok", fmt.Sprintf("enabled=%d version=%d", len(req.EnabledRuleIDs), ver), nil)
			s.daemon.Bus().Publish("rules.updated", "", resp)
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("POST /api/v1/rules/group-toggle", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.GroupToggleRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		changed, total, ver, err := s.daemon.RuleStore().ToggleGroup(r.Context(), req.Group, req.Enabled)
		if err != nil {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
			return
		}
		if changed > 0 {
			s.daemon.Planner().InvalidateAll()
			s.daemon.SyncProxyAllowlist()
			s.daemon.RecordAudit("rules.group_toggle", "api", "ok", fmt.Sprintf("group=%s enabled=%v changed=%d", req.Group, req.Enabled, changed), nil)
			rulesSnap, groupsSnap, snapVer := s.daemon.RuleStore().Snapshot()
			s.daemon.Bus().Publish("rules.updated", "", v1.RulesResponse{Version: snapVer, Rules: rulesSnap, Groups: groupsSnap})
		}
		writeJSON(w, http.StatusOK, v1.GroupToggleResponse{Version: ver, Changed: changed, Total: total})
	})
	m.HandleFunc("POST /api/v1/rules/restore", s.handleRuleRestore)
	m.HandleFunc("POST /api/v1/rules/import", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.RuleImportRequest
		if err := decodeJSON(w, r, &req, maxRuleImportBytes); err != nil {
			writeAPIError(w, err)
			return
		}
		verifyOpts := catalog.PackVerifyOptions{
			ExpectedSHA256:   req.ExpectedSHA256,
			Ed25519PublicKey: req.Ed25519PublicKey,
			Signature:        req.Signature,
		}
		var pack catalog.CloudPack
		var parseWarnings []string
		var err error
		if strings.TrimSpace(req.URL) != "" {
			pack, parseWarnings, err = catalog.FetchRuleImportURLVerified(r.Context(), req.URL, verifyOpts)
		} else {
			raw := []byte(req.Content)
			if verifyOpts.ExpectedSHA256 != "" || verifyOpts.Ed25519PublicKey != "" || verifyOpts.Signature != "" {
				sum := sha256.Sum256(raw)
				if _, verr := catalog.VerifyPackIntegrity(raw, hex.EncodeToString(sum[:]), verifyOpts, ""); verr != nil {
					writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, verr.Error(), false, nil))
					return
				}
			}
			pack, parseWarnings, err = catalog.ParseRuleImport(raw)
		}
		if err != nil {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
			return
		}
		imported, total, ver, err := s.daemon.RuleStore().ImportRulesWithOptions(r.Context(), pack.Rules, catalog.ImportOptions{
			AllowOverwrite: req.AllowOverwrite,
		})
		if err != nil {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
			return
		}
		customIPs, ipFeeds, poolWarnings := s.daemon.MergeImportedPackPools(r.Context(), pack)
		warnings := append(parseWarnings, poolWarnings...)
		s.daemon.Planner().InvalidateAll()
		s.daemon.SyncProxyAllowlist()
		s.daemon.RecordAudit("rules.import", "api", "ok", fmt.Sprintf("imported=%d total=%d customIps=%d ipFeeds=%d version=%d", imported, total, customIPs, ipFeeds, ver), nil)
		rulesSnap, groupsSnap, snapVer := s.daemon.RuleStore().Snapshot()
		s.daemon.Bus().Publish("rules.updated", "", v1.RulesResponse{Version: snapVer, Rules: rulesSnap, Groups: groupsSnap})
		writeJSON(w, http.StatusOK, v1.RuleImportResponse{
			Version:           ver,
			Imported:          imported,
			Total:             total,
			CustomIPsImported: customIPs,
			IPFeedsImported:   ipFeeds,
			Warnings:          warnings,
		})
	})
	m.HandleFunc("GET /api/v1/rules/export", func(w http.ResponseWriter, r *http.Request) {
		raw, err := s.daemon.RuleStore().ExportYAML()
		if err != nil {
			writeAPIError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="networkhelper-rules.yaml"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})

	// Config & Network Interfaces
	m.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.ConfigResponse())
	})
	m.HandleFunc("PATCH /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.ConfigPatchRequest
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeAPIError(w, err)
			return
		}
		resp, err := s.daemon.UpdateConfig(r.Context(), req)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("GET /api/v1/network/interfaces", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.NetworkInterfaces())
	})

	// Proxy
	m.HandleFunc("GET /api/v1/proxy/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.ProxyStatus())
	})
	m.HandleFunc("GET /api/v1/proxy/upstreams", func(w http.ResponseWriter, r *http.Request) {
		up := s.daemon.OptimizedUpstreams()
		if up == nil {
			up = map[string][]string{}
		}
		writeJSON(w, http.StatusOK, v1.ProxyUpstreamsResponse{Upstreams: up})
	})
	m.HandleFunc("GET /api/v1/proxy/sni-cache", func(w http.ResponseWriter, r *http.Request) {
		entries := s.daemon.ProxySNICache()
		if entries == nil {
			entries = []v1.ProxySNICacheEntry{}
		}
		writeJSON(w, http.StatusOK, v1.ProxySNICacheResponse{Entries: entries})
	})
	m.HandleFunc("GET /api/v1/proxy/stats", func(w http.ResponseWriter, r *http.Request) {
		limit, err := parseNonNegIntQuery(r.URL.Query().Get("limit"), "limit")
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.daemon.ProxyStats(limit))
	})
	m.HandleFunc("DELETE /api/v1/proxy/stats", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		s.daemon.ResetProxyStats()
		writeJSON(w, http.StatusOK, map[string]bool{"reset": true})
	})
	m.HandleFunc("POST /api/v1/proxy/start", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		if err := s.daemon.StartProxy(); err != nil {
			s.daemon.RecordAudit("proxy.start", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		st := s.daemon.ProxyStatus()
		s.daemon.RecordAudit("proxy.start", "api", "ok", st.Listen, nil)
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/proxy/stop", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		if err := s.daemon.StopProxy(r.Context()); err != nil {
			s.daemon.RecordAudit("proxy.stop", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		s.daemon.RecordAudit("proxy.stop", "api", "ok", "stopped", nil)
		writeJSON(w, http.StatusOK, s.daemon.ProxyStatus())
	})
	m.HandleFunc("POST /api/v1/proxy/restart", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		if err := s.daemon.RestartProxy(); err != nil {
			s.daemon.RecordAudit("proxy.restart", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		st := s.daemon.ProxyStatus()
		s.daemon.RecordAudit("proxy.restart", "api", "ok", st.Listen, nil)
		writeJSON(w, http.StatusOK, st)
	})

	// CA & Trust
	m.HandleFunc("GET /api/v1/ca/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.CAStatus(r.Context()))
	})
	m.HandleFunc("GET /api/v1/ca/cert", func(w http.ResponseWriter, r *http.Request) {
		pemBytes, err := s.daemon.CARootCertPEM()
		if err != nil {
			writeAPIError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="networkhelper-ca.pem"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pemBytes)
	})
	m.HandleFunc("GET /api/v1/ca/bundle", func(w http.ResponseWriter, r *http.Request) {
		pemBytes, err := s.daemon.CACombinedBundlePEM()
		if err != nil {
			writeAPIError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="ca-bundle.pem"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pemBytes)
	})
	m.HandleFunc("GET /api/v1/ca/firefox-policy", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.CAFirefoxPolicy())
	})
	m.HandleFunc("POST /api/v1/ca/firefox-policy/apply", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		res, err := s.daemon.CAApplyFirefoxPolicy(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	m.HandleFunc("POST /api/v1/ca/firefox-policy/remove", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		res, err := s.daemon.CARemoveFirefoxPolicy(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	m.HandleFunc("POST /api/v1/ca/init", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st, err := s.daemon.CAInit(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/ca/install", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st, err := s.daemon.CAInstall(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/ca/remove", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st, err := s.daemon.CARemove(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/ca/rotate", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.CARotateRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		st, err := s.daemon.CARotate(r.Context(), req.ReinstallTrust)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})

	// Redirect
	m.HandleFunc("GET /api/v1/redirect/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.RedirectStatus(r.Context()))
	})
	m.HandleFunc("POST /api/v1/redirect/install", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st, err := s.daemon.RedirectInstall(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/redirect/remove", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st, err := s.daemon.RedirectRemove(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})

	// Scheduler
	m.HandleFunc("GET /api/v1/scheduler/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.Scheduler().Status())
	})
	m.HandleFunc("POST /api/v1/scheduler/start", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.SchedulerStartRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		st, err := s.daemon.Scheduler().Start(req)
		if err != nil {
			s.daemon.RecordAudit("scheduler.start", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		s.daemon.RecordAudit("scheduler.start", "api", "ok", fmt.Sprintf("refresh=%ds health=%ds", st.RefreshIntervalSec, st.HealthCheckSec), nil)
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/scheduler/stop", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st := s.daemon.Scheduler().Stop()
		s.daemon.RecordAudit("scheduler.stop", "api", "ok", "stopped", nil)
		writeJSON(w, http.StatusOK, st)
	})

	// Cloudflare
	m.HandleFunc("GET /api/v1/cloudflare/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.CloudflareStatus())
	})
	m.HandleFunc("POST /api/v1/cloudflare/refresh", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		provider := strings.TrimSpace(r.URL.Query().Get("provider"))
		st, err := s.daemon.CloudflareRefresh(r.Context(), provider)
		if err != nil {
			s.daemon.RecordAudit("cloudflare.refresh", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		outcome := "ok"
		target := provider
		if target == "" {
			target = "all"
		}
		detail := fmt.Sprintf("provider=%s poolSize=%d origin=%s", target, st.PoolSize, st.Origin)
		if st.LastError != "" {
			outcome = "error"
			detail = st.LastError
		}
		s.daemon.RecordAudit("cloudflare.refresh", "api", outcome, detail, nil)
		writeJSON(w, http.StatusOK, st)
	})

	// DNS diagnostics & cache
	m.HandleFunc("GET /api/v1/dns/resolve", func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		fresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("fresh")), "true")
		resp, err := s.daemon.ResolveDNS(r.Context(), domain, fresh)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("POST /api/v1/dns/cache/clear", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		s.daemon.ClearDNSCache()
		writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
	})
	m.HandleFunc("POST /api/v1/dns/system/apply", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		res, err := s.daemon.ApplySystemDNS(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	m.HandleFunc("POST /api/v1/dns/system/restore", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		res, err := s.daemon.RestoreSystemDNS(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// Cloud Subscriptions
	m.HandleFunc("GET /api/v1/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.Subscriptions().List())
	})
	m.HandleFunc("POST /api/v1/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var sub v1.Subscription
		if err := decodeJSON(w, r, &sub, 256*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		resp, err := s.daemon.Subscriptions().Upsert(r.Context(), sub)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("PATCH /api/v1/subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var patch v1.SubscriptionPatch
		if err := decodeJSON(w, r, &patch, 256*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		resp, err := s.daemon.Subscriptions().Patch(r.Context(), r.PathValue("id"), patch)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("DELETE /api/v1/subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		removeRules := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("removeRules")), "false")
		resp, err := s.daemon.Subscriptions().Delete(r.Context(), r.PathValue("id"), removeRules)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("POST /api/v1/subscriptions/{id}/preview", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		res, err := s.daemon.Subscriptions().Preview(r.Context(), r.PathValue("id"))
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	m.HandleFunc("POST /api/v1/subscriptions/{id}/sync", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.SubscriptionSyncRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		subID := r.PathValue("id")
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("async")), "true") {
			snap, err := s.daemon.Jobs().Start("subscription-sync", "api", "", "sub-sync|"+subID, func(ctx context.Context, rep runtime.JobReporter) (any, error) {
				rep.Progress("sync", 0, 1, "Synchronizing subscription "+subID)
				res, serr := s.daemon.Subscriptions().SyncOne(ctx, subID, req)
				if serr == nil {
					rep.Progress("sync", 1, 1, "Completed")
				}
				return res, serr
			})
			if err != nil {
				writeAPIError(w, err)
				return
			}
			writeJSON(w, http.StatusAccepted, snap)
			return
		}
		res, err := s.daemon.Subscriptions().SyncOne(r.Context(), subID, req)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	m.HandleFunc("POST /api/v1/subscriptions/sync-all", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.SubscriptionSyncRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("async")), "true") {
			snap, err := s.daemon.Jobs().Start("subscription-sync", "api", "", "sub-sync-all", func(ctx context.Context, rep runtime.JobReporter) (any, error) {
				rep.Progress("sync", 0, 1, "Synchronizing all enabled subscriptions")
				res, serr := s.daemon.Subscriptions().SyncAll(ctx, req)
				if serr == nil {
					rep.Progress("sync", 1, 1, "Completed")
				}
				return res, serr
			})
			if err != nil {
				writeAPIError(w, err)
				return
			}
			writeJSON(w, http.StatusAccepted, snap)
			return
		}
		results, err := s.daemon.Subscriptions().SyncAll(r.Context(), req)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, results)
	})

	// Scheduled IP-List Auto-Update
	m.HandleFunc("GET /api/v1/ip-update/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.IPUpdater().Status())
	})
	m.HandleFunc("POST /api/v1/ip-update/start", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st := s.daemon.IPUpdater().Start()
		s.daemon.RecordAudit("ip_update.start", "api", "ok", fmt.Sprintf("running=%v", st.Running), nil)
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/ip-update/stop", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st := s.daemon.IPUpdater().Stop()
		s.daemon.RecordAudit("ip_update.stop", "api", "ok", "stopped", nil)
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/ip-update/run", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("async")), "true") {
			snap, err := s.daemon.Jobs().Start("ip-update", "api", "", "ip-update-run", func(ctx context.Context, rep runtime.JobReporter) (any, error) {
				rep.Progress("ip-update", 0, 1, "Refreshing CDN edge IP pools")
				st, rerr := s.daemon.IPUpdater().TriggerNow(ctx)
				if rerr != nil {
					s.daemon.RecordAudit("ip_update.run", "api", "error", rerr.Error(), nil)
					return st, rerr
				}
				outcome := "ok"
				detail := fmt.Sprintf("poolSize=%d total=%d", st.LastPoolSize, st.TotalAttempts)
				if st.LastError != "" {
					outcome = "error"
					detail = st.LastError
				}
				s.daemon.RecordAudit("ip_update.run", "api", outcome, detail, nil)
				rep.Progress("ip-update", 1, 1, "Completed")
				return st, nil
			})
			if err != nil {
				writeAPIError(w, err)
				return
			}
			writeJSON(w, http.StatusAccepted, snap)
			return
		}
		st, err := s.daemon.IPUpdater().TriggerNow(r.Context())
		if err != nil {
			s.daemon.RecordAudit("ip_update.run", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		outcome := "ok"
		detail := fmt.Sprintf("poolSize=%d total=%d", st.LastPoolSize, st.TotalAttempts)
		if st.LastError != "" {
			outcome = "error"
			detail = st.LastError
		}
		s.daemon.RecordAudit("ip_update.run", "api", outcome, detail, nil)
		writeJSON(w, http.StatusOK, st)
	})

	// Scheduled Speed Test
	m.HandleFunc("GET /api/v1/speed-test/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.SpeedTestScheduler().Status())
	})
	m.HandleFunc("POST /api/v1/speed-test/start", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st := s.daemon.SpeedTestScheduler().Start()
		s.daemon.RecordAudit("speed_test.start", "api", "ok", fmt.Sprintf("running=%v interval=%ds", st.Running, st.IntervalSec), nil)
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/speed-test/stop", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		st := s.daemon.SpeedTestScheduler().Stop()
		s.daemon.RecordAudit("speed_test.stop", "api", "ok", "stopped", nil)
		writeJSON(w, http.StatusOK, st)
	})
	m.HandleFunc("POST /api/v1/speed-test/run", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.SpeedTestRunRequest
		if err := decodeJSON(w, r, &req, 256*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		snap, err := s.daemon.SpeedTestScheduler().RunNowWithRequest(r.Context(), req)
		if err != nil {
			s.daemon.RecordAudit("speed_test.run", "api", "error", err.Error(), nil)
			writeAPIError(w, err)
			return
		}
		s.daemon.RecordAudit("speed_test.run", "api", "ok", fmt.Sprintf("jobId=%s", snap.JobID), nil)
		writeJSON(w, http.StatusAccepted, snap)
	})

	// Locales, Doctor, Logs, Audit, Support Bundle, Metrics, Shutdown
	m.HandleFunc("GET /api/v1/locales", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.Locales(r.URL.Query().Get("lang"), r.Header.Get("Accept-Language")))
	})
	m.HandleFunc("GET /api/v1/doctor", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.RunDoctorLocalized(r.Context(), r.URL.Query().Get("lang"), r.Header.Get("Accept-Language")))
	})
	m.HandleFunc("POST /api/v1/diagnostics/domain", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		var req v1.DomainDiagnoseRequest
		if err := decodeJSON(w, r, &req, 64*1024); err != nil {
			writeAPIError(w, err)
			return
		}
		rep, err := s.daemon.DiagnoseDomain(r.Context(), req)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})
	m.HandleFunc("GET /api/v1/diagnostics/history", func(w http.ResponseWriter, r *http.Request) {
		limit, err := parseNonNegIntQuery(r.URL.Query().Get("limit"), "limit")
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.daemon.DiagnosticsHistory(limit))
	})
	m.HandleFunc("POST /api/v1/alerts/test", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		res := s.daemon.Alerts().SendTest(r.Context())
		outcome := "ok"
		if !res.Sent {
			outcome = "error"
		}
		s.daemon.RecordAudit("alerts.test", "api", outcome, res.Error, map[string]any{"provider": res.Provider, "statusCode": res.StatusCode})
		writeJSON(w, http.StatusOK, res)
	})
	m.HandleFunc("GET /api/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		level := strings.TrimSpace(r.URL.Query().Get("level"))
		if level != "" {
			if _, _, ok := runtime.ParseLogLevel(level); !ok {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid level query parameter %q: expected debug, info, warn, or error", level), false, nil))
				return
			}
		}
		minLevel := strings.TrimSpace(r.URL.Query().Get("minLevel"))
		if minLevel != "" {
			if _, _, ok := runtime.ParseLogLevel(minLevel); !ok {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid minLevel query parameter %q: expected debug, info, warn, or error", minLevel), false, nil))
				return
			}
		}
		limit, err := parseNonNegIntQuery(r.URL.Query().Get("limit"), "limit")
		if err != nil {
			writeAPIError(w, err)
			return
		}
		since, err := parseNonNegInt64Query(r.URL.Query().Get("sinceSeq"), "sinceSeq")
		if err != nil {
			writeAPIError(w, err)
			return
		}
		component := strings.TrimSpace(r.URL.Query().Get("component"))
		search := strings.TrimSpace(r.URL.Query().Get("q"))
		writeJSON(w, http.StatusOK, s.daemon.Logs().QueryFilter(runtime.LogFilter{
			Level:     level,
			MinLevel:  minLevel,
			Component: component,
			Search:    search,
			Limit:     limit,
			SinceSeq:  since,
		}))
	})
	m.HandleFunc("DELETE /api/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		s.daemon.Logs().Clear()
		s.daemon.RecordAudit("logs.clear", "api", "ok", "cleared in-memory log ring", nil)
		writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
	})
	m.HandleFunc("GET /api/v1/logs/download", func(w http.ResponseWriter, r *http.Request) {
		name, raw, err := s.daemon.Logs().ReadLogFile(r.URL.Query().Get("file"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeNotFound, "log file not found", false, nil))
				return
			}
			if strings.Contains(err.Error(), "invalid log file name") {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
				return
			}
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})
	m.HandleFunc("POST /api/v1/state/reset", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		resp, err := s.daemon.ResetState(r.Context())
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	m.HandleFunc("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		limit, err := parseNonNegIntQuery(r.URL.Query().Get("limit"), "limit")
		if err != nil {
			writeAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.daemon.AuditEntries(limit))
	})
	m.HandleFunc("GET /api/v1/support-bundle", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.daemon.SupportBundle(r.Context()))
	})
	m.HandleFunc("GET /api/v1/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(s.daemon.RenderMetrics(r.Context())))
	})
	m.HandleFunc("POST /api/v1/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkMutationRate(w, r) {
			return
		}
		// The CLI and native clients send {}. An unread request body can
		// reset a closing TCP connection before the client receives the 202.
		if err := decodeJSON(w, r, &struct{}{}, 64<<10); err != nil {
			writeAPIError(w, err)
			return
		}
		s.daemon.RecordAudit("daemon.shutdown", "api", "ok", "graceful shutdown requested", nil)
		// Frame the complete acknowledgement and flush before closing either
		// listener. Shutdown still proceeds if the caller has disconnected.
		const ack = `{"status":"shutting_down"}` + "\n"
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(ack)))
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, ack)
		_ = http.NewResponseController(w).Flush()
		s.daemon.TriggerShutdown()
	})
}

func parseNonNegIntQuery(raw, name string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid %s query parameter: must be a non-negative integer", name), false, nil)
	}
	return v, nil
}

func parseNonNegInt64Query(raw, name string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid %s query parameter: must be a non-negative integer", name), false, nil)
	}
	return v, nil
}

func canonicalProbeFingerprint(kind string, req v1.ProbeJobRequest) string {
	ids := append([]string(nil), req.RuleIDs...)
	sort.Strings(ids)
	raw, _ := json.Marshal([]any{kind, ids, req.Fresh, req.WithSpeed, req.Force})
	return string(raw)
}

func (s *Server) handleStartProbe(w http.ResponseWriter, r *http.Request) {
	if !s.checkMutationRate(w, r) {
		return
	}
	var req v1.ProbeJobRequest
	if err := decodeJSON(w, r, &req, 256*1024); err != nil {
		writeAPIError(w, err)
		return
	}
	fp := canonicalProbeFingerprint("probe", req)
	snap, err := s.daemon.Jobs().Start("probe", req.Source, req.RequestID, fp, func(ctx context.Context, rep runtime.JobReporter) (any, error) {
		return s.daemon.EvaluateRules(ctx, req.RuleIDs, req.Fresh, req.WithSpeed, rep)
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) handleStartPreview(w http.ResponseWriter, r *http.Request) {
	if !s.checkMutationRate(w, r) {
		return
	}
	var req v1.ProbeJobRequest
	if err := decodeJSON(w, r, &req, 256*1024); err != nil {
		writeAPIError(w, err)
		return
	}
	fp := canonicalProbeFingerprint("preview", req)
	snap, err := s.daemon.Jobs().Start("preview", req.Source, req.RequestID, fp, func(ctx context.Context, rep runtime.JobReporter) (any, error) {
		return s.daemon.BuildApplyPreview(ctx, req, rep)
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) handleDirectApply(w http.ResponseWriter, r *http.Request) {
	if !s.checkMutationRate(w, r) {
		return
	}
	var req v1.ProbeJobRequest
	if err := decodeJSON(w, r, &req, 256*1024); err != nil {
		writeAPIError(w, err)
		return
	}
	fp := canonicalProbeFingerprint("apply", req)
	snap, err := s.daemon.Jobs().Start("apply", req.Source, req.RequestID, fp, func(ctx context.Context, rep runtime.JobReporter) (any, error) {
		return s.daemon.DirectApply(ctx, req, rep)
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) handleStartHealth(w http.ResponseWriter, r *http.Request) {
	if !s.checkMutationRate(w, r) {
		return
	}
	var req struct {
		RequestID string `json:"requestId"`
		Source    string `json:"source"`
	}
	if err := decodeJSON(w, r, &req, 64*1024); err != nil {
		writeAPIError(w, err)
		return
	}
	snap, err := s.daemon.Jobs().Start("health", req.Source, req.RequestID, "health", func(ctx context.Context, rep runtime.JobReporter) (any, error) {
		return s.daemon.RunHealthCheck(ctx, rep)
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) handleStartResolvers(w http.ResponseWriter, r *http.Request) {
	if !s.checkMutationRate(w, r) {
		return
	}
	var req v1.ResolverBenchRequest
	if err := decodeJSON(w, r, &req, 64*1024); err != nil {
		writeAPIError(w, err)
		return
	}
	fp := "resolvers|" + req.Domain
	snap, err := s.daemon.Jobs().Start("resolvers", req.Source, req.RequestID, fp, func(ctx context.Context, rep runtime.JobReporter) (any, error) {
		rep.Progress("resolvers", 0, 1, "Benchmarking upstream DNS resolvers")
		res := s.daemon.BenchmarkResolvers(ctx, req.Domain)
		rep.Progress("resolvers", 1, 1, "Completed")
		return res, nil
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, snap)
}

func supportsFlush(w http.ResponseWriter) bool {
	for w != nil {
		if _, ok := w.(interface{ FlushError() error }); ok {
			return true
		}
		if _, ok := w.(http.Flusher); ok {
			return true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
	return false
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	includeLogs := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("includeLogs")), "false")
	s.serveSSEStream(w, r, s.daemon.Bus(), func(afterSeq int64) (*runtime.EventSubscription, error) {
		return s.daemon.Bus().SubscribeWithOptions(afterSeq, includeLogs)
	})
}

func (s *Server) handleLogSSE(w http.ResponseWriter, r *http.Request) {
	s.serveSSEStream(w, r, s.daemon.Logs().LogBus(), func(afterSeq int64) (*runtime.EventSubscription, error) {
		return s.daemon.Logs().SubscribeStream(afterSeq)
	})
}

func (s *Server) serveSSEStream(w http.ResponseWriter, r *http.Request, bus *runtime.EventBus, subscribe func(int64) (*runtime.EventSubscription, error)) {
	if !supportsFlush(w) {
		writeAPIError(w, v1.NewAPIError(v1.ErrCodeInternalError, "streaming unsupported", false, nil))
		return
	}
	if bus == nil {
		writeAPIError(w, v1.NewAPIError(v1.ErrCodeInternalError, "event stream unavailable", false, nil))
		return
	}

	var afterSeq int64
	if raw := strings.TrimSpace(r.URL.Query().Get("cursor")); raw != "" {
		parsed, err := parseNonNegInt64Query(raw, "cursor")
		if err != nil {
			writeAPIError(w, err)
			return
		}
		afterSeq = parsed
	} else if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed >= 0 {
			afterSeq = parsed
		}
	}

	sub, err := subscribe(afterSeq)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	defer sub.Close()

	rc := http.NewResponseController(w)
	writeChunk := func(format string, args ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(s.sseWriteTimeout))
		_, werr := fmt.Fprintf(w, format, args...)
		if werr == nil {
			werr = rc.Flush()
		}
		_ = rc.SetWriteDeadline(time.Time{})
		if werr != nil {
			if !errors.Is(werr, context.Canceled) && r.Context().Err() == nil && s.daemon != nil && s.daemon.Logs() != nil {
				s.daemon.Logs().Warn("control", "SSE stream write closed", map[string]any{
					"error":     werr.Error(),
					"cursor":    afterSeq,
					"transport": requestTransport(r),
				})
			}
			return false
		}
		return true
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if !writeChunk(": connected\n\n") {
		return
	}

	writeResync := func(seq int64) bool {
		fallback := v1.EventEnvelope{
			InstanceID: bus.InstanceID(),
			Generation: bus.Generation(),
			Seq:        seq,
			Type:       "resync_required",
			Timestamp:  time.Now().UTC(),
		}
		fbRaw, fbErr := json.Marshal(fallback)
		if fbErr != nil {
			return false
		}
		return writeChunk("id: %d\nevent: %s\ndata: %s\n\n", fallback.Seq, fallback.Type, fbRaw)
	}

	writeEvent := func(ev v1.EventEnvelope) bool {
		raw, err := json.Marshal(ev)
		if err != nil {
			if s.daemon != nil && s.daemon.Logs() != nil {
				s.daemon.Logs().Warn("control", "Dropped unserializable SSE event; sending resync_required", map[string]any{
					"seq":   ev.Seq,
					"type":  ev.Type,
					"error": err.Error(),
				})
			}
			return writeResync(ev.Seq)
		}
		return writeChunk("id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, raw)
	}

	if sub.Gap {
		// Use the atomic snapshot cursor captured under EventBus.mu so subsequent events from sub.Events
		// always carry strictly monotonic IDs > sub.Cursor.
		if !writeResync(sub.Cursor) {
			return
		}
	} else {
		for _, ev := range sub.Backlog {
			if !writeEvent(ev) {
				return
			}
		}
	}

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		// Prioritize slow-subscriber resync signals so dropped terminal events emit resync_required
		// immediately instead of letting clients drain stale events or hang indefinitely.
		select {
		case <-sub.Resync:
			if sub.IsClosed() {
				return
			}
			if seq, ok := sub.ConsumeResync(); ok {
				if !writeResync(seq) {
					return
				}
				continue
			}
		default:
		}

		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if !writeChunk(": heartbeat\n\n") {
				return
			}
		case <-sub.Resync:
			if sub.IsClosed() {
				return
			}
			if seq, ok := sub.ConsumeResync(); ok {
				if !writeResync(seq) {
					return
				}
			}
		case ev, open := <-sub.Events:
			if !open {
				return
			}
			if !writeEvent(ev) {
				return
			}
		}
	}
}
