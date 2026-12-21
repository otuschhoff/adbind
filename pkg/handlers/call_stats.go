package handlers

import (
	"fmt"
	"math"
	"slices"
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

const (
	defaultCallStatsInterval = 60 * time.Second
	secondsPerHour           = 3600
	minDisplayDuration       = 50 * time.Microsecond
	msPerSecond              = 1000.0
)

// SetLogCallStats configures periodic aggregate call statistics reporting.
func (h *Handler) SetLogCallStats(enabled bool, interval time.Duration) {
	if h == nil || h.handlerState == nil {
		return
	}
	if interval <= 0 {
		interval = defaultCallStatsInterval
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
	defer func() {
		if recovered := recover(); recovered != nil && h != nil && h.logger != nil {
			h.logger.Errorf("[CALL-STATS] recovered panic in stats logger: %v", recovered)
		}
	}()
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
	if h == nil || h.handlerState == nil || req == nil {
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
	if h == nil || h.handlerState == nil || req == nil {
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
	if h == nil || h.handlerState == nil {
		return
	}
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
		if h.logger != nil {
			h.logger.Warn("[CALL-STATS] Ignoring sample with negative duration")
		}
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
	if h == nil || h.handlerState == nil || h.logger == nil {
		return
	}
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
	slices.Sort(keys)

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
	return int64(math.Round(float64(count) * secondsPerHour / windowSec))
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
		if appLogger != nil {
			appLogger.Warn("[CALL-STATS] Average duration exceeds representable range; reporting maximum")
		}
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(avg)
}

func formatAvgDurationMs(appLogger *logging.Logger, totalNs uint64, count uint64) string {
	avg := avgDuration(appLogger, totalNs, count)
	if avg == 0 {
		return ""
	}
	if avg < minDisplayDuration {
		return "  <   "
	}
	formatted := fmt.Sprintf("%.1f ms", avg.Seconds()*msPerSecond)
	if strings.HasPrefix(formatted, "0.") {
		formatted = " " + formatted[1:]
	}
	return formatted
}

//nolint:gochecknoglobals // Immutable call-stats command-name lookup table.
var callCommandNames = map[uint32]string{
	protocol.WinbindCmdNull:                  "WINBINDD_NULL",
	protocol.WinbindCmdGetUserByName:         "WINBINDD_GETPWNAM",
	protocol.WinbindCmdGetUserByUID:          "WINBINDD_GETPWUID",
	protocol.WinbindCmdGetGroupByName:        "WINBINDD_GETGRNAM",
	protocol.WinbindCmdGetGroupByGID:         "WINBINDD_GETGRGID",
	protocol.WinbindCmdGetGroups:             "WINBINDD_GETGROUPS",
	protocol.WinbindCmdSetGroupEntries:       "WINBINDD_SETGRENT",
	protocol.WinbindCmdPAMAuth:               "WINBINDD_PAM_AUTH",
	protocol.WinbindCmdGetUserSIDs:           "WINBINDD_GETUSERSIDS",
	protocol.WinbindCmdLookupSID:             "WINBINDD_LOOKUPSID",
	protocol.WinbindCmdLookupName:            "WINBINDD_LOOKUPNAME",
	protocol.WinbindCmdSIDToUID:              "WINBINDD_SID_TO_UID",
	protocol.WinbindCmdSIDToGID:              "WINBINDD_SID_TO_GID",
	protocol.WinbindCmdUIDToSID:              "WINBINDD_UID_TO_SID",
	protocol.WinbindCmdGIDToSID:              "WINBINDD_GID_TO_SID",
	protocol.WinbindCmdListUsers:             "WINBINDD_LIST_USERS",
	protocol.WinbindCmdListGroups:            "WINBINDD_LIST_GROUPS",
	protocol.WinbindCmdListTrustedDomains:    "WINBINDD_LIST_TRUSTDOM",
	protocol.WinbindCmdCheckMachineAccount:   "WINBINDD_LOOKUPRIDS",
	protocol.WinbindCmdPing:                  "WINBINDD_PING",
	protocol.WinbindCmdUnixIDsToSIDs:         "WINBINDD_XIDS_TO_SIDS",
	protocol.WinbindCmdInfo:                  "WINBINDD_INFO",
	protocol.WinbindCmdInterfaceVersion:      "WINBINDD_INTERFACE_VERSION_OP",
	protocol.WinbindCmdDomainName:            "WINBINDD_DOMAIN_NAME",
	protocol.WinbindCmdDomainInfo:            "WINBINDD_DOMAIN_INFO",
	protocol.WinbindCmdGetDCName:             "WINBINDD_GETDCNAME",
	protocol.WinbindCmdDSGetDCName:           "WINBINDD_DSGETDCNAME",
	protocol.WinbindCmdNetBIOSName:           "WINBINDD_NETBIOS_NAME",
	protocol.WinbindCmdGetGroupEntry:         "WINBINDD_GETGRENT",
	protocol.WinbindCmdInterfaceVersionQuery: "WINBINDD_INTERFACE_VERSION_QUERY",
	protocol.WinbindCmdGetUserEntry:          "WINBINDD_GETPWENT",
	protocol.WinbindCmdGetUserBySID:          "WINBINDD_GETPWSID",
}

func callCommandName(cmd uint32) string {
	switch cmd {
	case compatWinbinddPingDC:
		return "WINBINDD_PING_DC"
	case compatWinbinddPing:
		return "WINBINDD_PING"
	case compatWinbinddInfo:
		return "WINBINDD_INFO"
	case compatWinbinddLookupSid:
		return "WINBINDD_LOOKUPSID"
	case compatWinbinddLookupName:
		return "WINBINDD_LOOKUPNAME"
	case compatWinbinddSID2XID:
		return "WINBINDD_SID2XID"
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		return "WINBINDD_GETSIDALIASES"
	}
	if name, ok := callCommandNames[cmd]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN_CMD_%d", cmd)
}
