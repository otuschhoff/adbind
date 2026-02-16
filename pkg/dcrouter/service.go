package dcrouter

import (
	"strings"
	"sync"
)

var (
	routerMu sync.RWMutex
	routers  = make(map[string]*Router)
)

// GetDomainRouter returns the DC router for a domain, creating one if needed.
// Router manages domain controller selection and preference ordering per domain.
func GetDomainRouter(dnsDomain string) *Router {
	if dnsDomain == "" {
		return NewRouter()
	}
	key := strings.ToLower(dnsDomain)
	routerMu.Lock()
	defer routerMu.Unlock()
	if router, ok := routers[key]; ok {
		return router
	}
	router := NewRouter()
	routers[key] = router
	return router
}
