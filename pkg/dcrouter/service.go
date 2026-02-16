package dcrouter

import (
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var (
	routerMu     sync.RWMutex
	routers      = make(map[string]*Router)
	debugEnabled bool
)

// GetDomainRouter returns the DC router for a domain, creating one if needed.
// Router manages domain controller selection and preference ordering per domain.
func GetDomainRouter(dnsDomain string) *Router {
	if dnsDomain == "" {
		router := NewRouter()
		if debugEnabled {
			router.SetDebug(true)
		}
		return router
	}
	key := strings.ToLower(dnsDomain)
	routerMu.Lock()
	defer routerMu.Unlock()
	if router, ok := routers[key]; ok {
		return router
	}
	router := NewRouter()
	if debugEnabled {
		router.SetDebug(true)
	}
	routers[key] = router
	return router
}

// SetDCRouterDebug enables or disables debug logging for all DC routers.
func SetDCRouterDebug(enabled bool) {
	routerMu.Lock()
	debugEnabled = enabled
	routes := routers
	routerMu.Unlock()

	// Enable debug on any existing routers
	for _, router := range routes {
		router.SetDebug(enabled)
	}

	if enabled {
		logging.Infof("[DCROUTER] Global debug enabled (further routers created will have debug enabled)")
	}
}
