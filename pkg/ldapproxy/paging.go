package ldapproxy

import (
	"crypto/rand"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const (
	pageCredit   = 131072
	pageLifetime = 2 * time.Minute
)

type pagePin struct {
	result *readResult
	key    [32]byte
	total  int
	timer  *time.Timer
}

func (c *connection) takePage(q *Query) (*pagePin, bool, error) {
	if q.Page == nil || len(q.Page.Cookie) == 0 {
		if q.Page != nil && q.Page.Size == 0 {
			return nil, false, denied(2, "paging abandonment requires an owning cookie")
		}
		return nil, false, nil
	}
	if len(q.Page.Cookie) != 32 {
		return nil, false, denied(53, "paging cookie is not owned by this connection")
	}
	var token [32]byte
	copy(token[:], q.Page.Cookie)
	c.mu.Lock()
	pin := c.pages[token]
	if pin == nil || pin.key != queryKey(*q) {
		c.mu.Unlock()
		return nil, false, denied(53, "paging cookie is expired, replayed or belongs to another query")
	}
	delete(c.pages, token)
	pin.timer.Stop()
	c.mu.Unlock()
	c.work.Release(pageCredit)
	if !pin.result.lease.Current() {
		pin.result.close()
		return nil, false, denied(52, "paging owner is no longer available")
	}
	page, ok := ldap.FindControl(pin.result.result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || page == nil {
		pin.result.close()
		return nil, false, denied(12, "upstream did not return bounded paging state")
	}
	q.Page.Cookie = append([]byte(nil), page.Cookie...)
	return pin, true, nil
}

func (c *connection) pinPageLocked(q Query, read *readResult, total int) ([]byte, error) {
	page, ok := ldap.FindControl(read.result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || page == nil || len(page.Cookie) == 0 || q.Page.Size == 0 {
		return nil, nil
	}
	if len(c.pages) >= 16 || !c.work.Acquire(pageCredit) {
		return nil, denied(51, "paging state admission limit exceeded")
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		c.work.Release(pageCredit)
		return nil, denied(52, "could not allocate opaque paging state")
	}
	cursor := &readResult{logger: c.logger, result: &ldap.SearchResult{Controls: read.result.Controls}, lease: read.lease, query: read.query}
	pin := &pagePin{result: cursor, key: queryKey(q), total: total}
	c.pages[token] = pin
	pin.timer = time.AfterFunc(pageLifetime, func() { c.expirePage(token, pin) })
	return append([]byte(nil), token[:]...), nil
}

func (c *connection) expirePage(token [32]byte, pin *pagePin) {
	c.mu.Lock()
	if c.pages[token] != pin {
		c.mu.Unlock()
		return
	}
	delete(c.pages, token)
	c.mu.Unlock()
	defer c.work.Release(pageCredit)
	pin.result.close()
}
