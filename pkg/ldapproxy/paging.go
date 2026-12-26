package ldapproxy

import (
	"crypto/rand"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

const (
	pageCredit       = 131072
	pageLifetime     = 2 * time.Minute
	pageTokenSize    = 32
	maxPinnedPages   = 16
	ldapResultTimeEx = 3
)

type pagePin struct {
	result *readResult
	key    [pageTokenSize]byte
	total  int
	timer  *time.Timer
}

func (c *connection) takePage(q *Query) (*pagePin, bool, error) {
	if q.Page == nil || len(q.Page.Cookie) == 0 {
		if q.Page != nil && q.Page.Size == 0 {
			return nil, false, denied(ldapResultProtocol, "paging abandonment requires an owning cookie")
		}
		return nil, false, nil
	}
	if len(q.Page.Cookie) != pageTokenSize {
		return nil, false, denied(ldapResultUnwilling, "paging cookie is not owned by this connection")
	}
	var token [pageTokenSize]byte
	copy(token[:], q.Page.Cookie)
	c.mu.Lock()
	pin := c.pages[token]
	if pin == nil || pin.key != queryKey(*q) {
		c.mu.Unlock()
		return nil, false, denied(ldapResultUnwilling, "paging cookie is expired, replayed or belongs to another query")
	}
	delete(c.pages, token)
	pin.timer.Stop()
	c.mu.Unlock()
	c.work.Release(pageCredit)
	if pin.result == nil || pin.result.lease == nil || !pin.result.lease.Current() {
		if pin.result != nil {
			pin.result.close()
		}
		return nil, false, denied(ldapResultUnavail, "paging owner is no longer available")
	}
	if pin.result.result == nil {
		pin.result.close()
		return nil, false, denied(ldapResultCritExt, "upstream did not return bounded paging state")
	}
	page, ok := ldap.FindControl(pin.result.result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || page == nil {
		pin.result.close()
		return nil, false, denied(ldapResultCritExt, "upstream did not return bounded paging state")
	}
	q.Page.Cookie = append([]byte(nil), page.Cookie...)
	return pin, true, nil
}

func (c *connection) pinPageLocked(q Query, read *readResult, total int) ([]byte, error) {
	if q.Page == nil || read == nil || read.result == nil {
		return nil, nil
	}
	page, ok := ldap.FindControl(read.result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || page == nil || len(page.Cookie) == 0 || q.Page.Size == 0 {
		return nil, nil
	}
	if len(c.pages) >= maxPinnedPages || !c.work.Acquire(pageCredit) {
		return nil, denied(ldapResultBusy, "paging state admission limit exceeded")
	}
	var token [pageTokenSize]byte
	if _, err := rand.Read(token[:]); err != nil {
		c.work.Release(pageCredit)
		return nil, denied(ldapResultUnavail, "could not allocate opaque paging state")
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
	defer func() {
		if recovered := recover(); recovered != nil {
			c.logger.Errorf("[LDAP-SVC] recovered panic expiring pinned LDAP page: %v", recovered)
		}
	}()
	pin.result.close()
}
