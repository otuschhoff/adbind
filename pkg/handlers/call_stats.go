package handlers

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

type callDurBreakdown struct {
	cache time.Duration
	ldap  time.Duration
}

type callAggregate struct {
	count   uint64
	totalNs uint64
	cacheNs uint64
	ldapNs  uint64
	appNs   uint64

	lastCount   uint64
	lastTotalNs uint64
	lastCacheNs uint64
	lastLDAPNs  uint64
	lastAppNs   uint64
}

// SetLogCallStats configures periodic aggregate call statistics reporting.
func (h *Handler) SetLogCallStats(enabled bool, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}

	h.callStatsMu.Lock()
	h.logCallStats = enabled
	h.callStatsInterval = interval
	if h.callStats == nil {
		h.callStats = make(map[uint32]*callAggregate)
	}
	if h.callInFlight == nil {
		h.callInFlight = make(map[*protocol.WinbinddRequest]callDurBreakdown)
	}

	if !enabled {
		if h.callStatsStop != nil {
			close(h.callStatsStop)
			h.callStatsStop = nil
		}
		h.callStatsStartedAt = time.Time{}
		h.callStatsLastAt = time.Time{}
		h.callStatsMu.Unlock()
		return
	}
	if h.callStatsStartedAt.IsZero() {
		now := time.Now()
		h.callStatsStartedAt = now
		h.callStatsLastAt = now
	}

	if h.callStatsStop != nil {
		close(h.callStatsStop)
	}
	stopCh := make(chan struct{})
	h.callStatsStop = stopCh
	h.callStatsMu.Unlock()

	go h.runCallStatsLogger(stopCh, interval)
}

func (h *Handler) runCallStatsLogger(stopCh chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			h.logCallStatsSnapshot()
		case <-stopCh:
			return
		}
	}
}

func (h *Handler) beginCallStats(req *protocol.WinbinddRequest) {
	if req == nil {
		return
	}

	h.callStatsMu.Lock()
	defer h.callStatsMu.Unlock()
	if !h.logCallStats {
		return
	}
	if h.callInFlight == nil {
		h.callInFlight = make(map[*protocol.WinbinddRequest]callDurBreakdown)
	}
	h.callInFlight[req] = callDurBreakdown{}
}

func (h *Handler) setCurrentCallDurations(req *protocol.WinbinddRequest, cache, ldap time.Duration) {
	if req == nil {
		return
	}

	h.callStatsMu.Lock()
	defer h.callStatsMu.Unlock()
	if !h.logCallStats {
		return
	}
	if h.callInFlight == nil {
		return
	}
	if _, ok := h.callInFlight[req]; !ok {
		return
	}
	h.callInFlight[req] = callDurBreakdown{cache: cache, ldap: ldap}
}

func (h *Handler) finishCallStats(req *protocol.WinbinddRequest, cmd uint32, total time.Duration) {
	h.callStatsMu.Lock()
	defer h.callStatsMu.Unlock()
	if !h.logCallStats {
		return
	}

	var breakdown callDurBreakdown
	if req != nil && h.callInFlight != nil {
		if got, ok := h.callInFlight[req]; ok {
			breakdown = got
			delete(h.callInFlight, req)
		}
	}

	if total < 0 || breakdown.cache < 0 || breakdown.ldap < 0 {
		h.logger.Warn("[CALL-STATS] Ignoring sample with negative duration")
		return
	}

	if h.callStats == nil {
		h.callStats = make(map[uint32]*callAggregate)
	}
	agg, ok := h.callStats[cmd]
	if !ok {
		agg = &callAggregate{}
		h.callStats[cmd] = agg
	}

	agg.count++
	agg.totalNs += uint64(total)
	agg.cacheNs += uint64(breakdown.cache)
	agg.ldapNs += uint64(breakdown.ldap)

	app := max(max(total-breakdown.cache, 0)-breakdown.ldap, 0)
	agg.appNs += uint64(app)
}

func (h *Handler) logCallStatsSnapshot() {
	h.callStatsMu.Lock()
	defer h.callStatsMu.Unlock()
	if !h.logCallStats || len(h.callStats) == 0 {
		return
	}
	now := time.Now()
	if h.callStatsStartedAt.IsZero() {
		h.callStatsStartedAt = now
	}
	if h.callStatsLastAt.IsZero() {
		h.callStatsLastAt = now
	}

	keys := make([]uint32, 0, len(h.callStats))
	for cmd, agg := range h.callStats {
		if agg != nil && agg.count > 0 {
			keys = append(keys, cmd)
		}
	}
	if len(keys) == 0 {
		return
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	cumulativeWindowSec := callStatsWindow(now.Sub(h.callStatsStartedAt), h.callStatsInterval)
	intervalWindowSec := callStatsWindow(now.Sub(h.callStatsLastAt), h.callStatsInterval)

	h.logCumulativeCallStats(keys, cumulativeWindowSec)
	h.logIntervalCallStats(keys, intervalWindowSec)
	h.callStatsLastAt = now
}

func (h *Handler) logCumulativeCallStats(keys []uint32, cumulativeWindowSec float64) {
	h.logger.Infof("[CALL-STATS] cumulative averages")
	h.logger.Infof("%s", callStatsHeaderLine("all"))
	for _, cmd := range keys {
		agg := h.callStats[cmd]
		if agg == nil || agg.count == 0 {
			continue
		}
		h.logger.Infof("%s", callStatsDataLine(
			"all",
			cmd,
			callCommandName(cmd),
			agg.count,
			callsPerHour(agg.count, cumulativeWindowSec),
			formatAvgDurationMs(h.logger, agg.totalNs, agg.count),
			formatAvgDurationMs(h.logger, agg.cacheNs, agg.count),
			formatAvgDurationMs(h.logger, agg.ldapNs, agg.count),
			formatAvgDurationMs(h.logger, agg.appNs, agg.count),
		))
	}
}

func (h *Handler) logIntervalCallStats(keys []uint32, intervalWindowSec float64) {
	h.logger.Infof("[CALL-STATS] interval averages (since last print)")
	h.logger.Infof("%s", callStatsHeaderLine("delta"))
	for _, cmd := range keys {
		agg := h.callStats[cmd]
		if agg == nil {
			continue
		}
		deltaCount := agg.count - agg.lastCount
		deltaTotal := agg.totalNs - agg.lastTotalNs
		deltaCache := agg.cacheNs - agg.lastCacheNs
		deltaLDAP := agg.ldapNs - agg.lastLDAPNs
		deltaApp := agg.appNs - agg.lastAppNs

		if deltaCount == 0 {
			continue
		}

		h.logger.Infof("%s", callStatsDataLine(
			"delta",
			cmd,
			callCommandName(cmd),
			deltaCount,
			callsPerHour(deltaCount, intervalWindowSec),
			formatAvgDurationMs(h.logger, deltaTotal, deltaCount),
			formatAvgDurationMs(h.logger, deltaCache, deltaCount),
			formatAvgDurationMs(h.logger, deltaLDAP, deltaCount),
			formatAvgDurationMs(h.logger, deltaApp, deltaCount),
		))

		agg.lastCount = agg.count
		agg.lastTotalNs = agg.totalNs
		agg.lastCacheNs = agg.cacheNs
		agg.lastLDAPNs = agg.ldapNs
		agg.lastAppNs = agg.appNs
	}
}

func callStatsWindow(elapsed, interval time.Duration) float64 {
	switch {
	case elapsed > 0:
		return elapsed.Seconds()
	case interval > 0:
		return interval.Seconds()
	default:
		return 1
	}
}

func callsPerHour(count uint64, windowSec float64) int64 {
	if count == 0 || windowSec <= 0 {
		return 0
	}
	return int64(math.Round(float64(count) * 3600 / windowSec))
}

func callStatsHeaderLine(kind string) string {
	return fmt.Sprintf("[CALL-STATS][%s] %-4s %-28s %8s %8s %10s %10s %10s %10s",
		kind,
		"cmd",
		"name",
		"count",
		"calls_hr",
		"avg_total",
		"avg_cache",
		"avg_ldap",
		"avg_app",
	)
}

func callStatsDataLine(kind string, cmd uint32, name string, count uint64, callsHr int64, avgTotal, avgCache, avgLDAP, avgApp string) string {
	return fmt.Sprintf("[CALL-STATS][%s] %-4d %-28.28s %8d %8d %10s %10s %10s %10s",
		kind,
		cmd,
		name,
		count,
		callsHr,
		avgTotal,
		avgCache,
		avgLDAP,
		avgApp,
	)
}

func avgDuration(appLogger *logging.Logger, totalNs uint64, count uint64) time.Duration {
	if count == 0 {
		return 0
	}
	avg := totalNs / count
	if avg > math.MaxInt64 {
		appLogger.Warn("[CALL-STATS] Average duration exceeds representable range; reporting maximum")
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(avg)
}

func formatAvgDurationMs(appLogger *logging.Logger, totalNs uint64, count uint64) string {
	avg := avgDuration(appLogger, totalNs, count)
	if avg == 0 {
		return ""
	}
	if avg < 50*time.Microsecond {
		return "  <   "
	}
	formatted := fmt.Sprintf("%.1f ms", avg.Seconds()*1000.0)
	if strings.HasPrefix(formatted, "0.") {
		formatted = " " + formatted[1:]
	}
	return formatted
}

func callCommandName(cmd uint32) string {
	if cmd == compatWinbinddPingDC {
		return "WINBINDD_PING_DC"
	}
	if cmd == compatWinbinddPing {
		return "WINBINDD_PING"
	}
	if cmd == compatWinbinddInfo {
		return "WINBINDD_INFO"
	}
	if cmd == compatWinbinddLookupSid {
		return "WINBINDD_LOOKUPSID"
	}
	if cmd == compatWinbinddLookupName {
		return "WINBINDD_LOOKUPNAME"
	}
	if cmd == compatWinbinddSID2XID {
		return "WINBINDD_SID2XID"
	}
	if cmd == compatWinbinddGetSidAliases || cmd == compatWinbinddGetSidAliasesV2 {
		return "WINBINDD_GETSIDALIASES"
	}

	switch cmd {
	case protocol.WinbindCmdNull:
		return "WINBINDD_NULL"
	case protocol.WinbindCmdGetUserByName:
		return "WINBINDD_GETPWNAM"
	case protocol.WinbindCmdGetUserByUID:
		return "WINBINDD_GETPWUID"
	case protocol.WinbindCmdGetGroupByName:
		return "WINBINDD_GETGRNAM"
	case protocol.WinbindCmdGetGroupByGID:
		return "WINBINDD_GETGRGID"
	case protocol.WinbindCmdGetGroups:
		return "WINBINDD_GETGROUPS"
	case protocol.WinbindCmdSetGroupEntries:
		return "WINBINDD_SETGRENT"
	case protocol.WinbindCmdPAMAuth:
		return "WINBINDD_PAM_AUTH"
	case protocol.WinbindCmdGetUserSIDs:
		return "WINBINDD_GETUSERSIDS"
	case protocol.WinbindCmdLookupSID:
		return "WINBINDD_LOOKUPSID"
	case protocol.WinbindCmdLookupName:
		return "WINBINDD_LOOKUPNAME"
	case protocol.WinbindCmdSIDToUID:
		return "WINBINDD_SID_TO_UID"
	case protocol.WinbindCmdSIDToGID:
		return "WINBINDD_SID_TO_GID"
	case protocol.WinbindCmdUIDToSID:
		return "WINBINDD_UID_TO_SID"
	case protocol.WinbindCmdGIDToSID:
		return "WINBINDD_GID_TO_SID"
	case protocol.WinbindCmdListUsers:
		return "WINBINDD_LIST_USERS"
	case protocol.WinbindCmdListGroups:
		return "WINBINDD_LIST_GROUPS"
	case protocol.WinbindCmdListTrustedDomains:
		return "WINBINDD_LIST_TRUSTDOM"
	case protocol.WinbindCmdCheckMachineAccount:
		return "WINBINDD_LOOKUPRIDS"
	case protocol.WinbindCmdPing:
		return "WINBINDD_PING"
	case protocol.WinbindCmdUnixIDsToSIDs:
		return "WINBINDD_XIDS_TO_SIDS"
	case protocol.WinbindCmdInfo:
		return "WINBINDD_INFO"
	case protocol.WinbindCmdInterfaceVersion:
		return "WINBINDD_INTERFACE_VERSION_OP"
	case protocol.WinbindCmdDomainName:
		return "WINBINDD_DOMAIN_NAME"
	case protocol.WinbindCmdDomainInfo:
		return "WINBINDD_DOMAIN_INFO"
	case protocol.WinbindCmdGetDCName:
		return "WINBINDD_GETDCNAME"
	case protocol.WinbindCmdDSGetDCName:
		return "WINBINDD_DSGETDCNAME"
	case protocol.WinbindCmdNetBIOSName:
		return "WINBINDD_NETBIOS_NAME"
	case protocol.WinbindCmdGetGroupEntry:
		return "WINBINDD_GETGRENT"
	case protocol.WinbindCmdInterfaceVersionQuery:
		return "WINBINDD_INTERFACE_VERSION_QUERY"
	case protocol.WinbindCmdGetUserEntry:
		return "WINBINDD_GETPWENT"
	case protocol.WinbindCmdGetUserBySID:
		return "WINBINDD_GETPWSID"
	default:
		return fmt.Sprintf("UNKNOWN_CMD_%d", cmd)
	}
}
