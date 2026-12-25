package ldapproxy

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"time"
)

const userSessionCredit = MaxFrame + 65536

func (c *connection) passwordBind(id int32, name string, password []byte) bool {
	b := c.server.backend
	if b == nil || b.resolveIdentity == nil || b.bindCandidates == nil {
		return c.write(result(id, berTagBindResponse, ldapResultUnavail, "protected user authentication backend is unavailable", ""))
	}
	remoteAddr := c.raw.RemoteAddr()
	if remoteAddr == nil {
		return c.write(result(id, berTagBindResponse, ldapResultUnavail, "caller identity unavailable", ""))
	}
	host, _, err := net.SplitHostPort(remoteAddr.String())
	address, parseErr := netip.ParseAddr(host)
	if err != nil || parseErr != nil {
		return c.write(result(id, berTagBindResponse, ldapResultUnavail, "caller identity unavailable", ""))
	}
	release, admitted := c.server.auth.admit(address.Unmap().String())
	if !admitted {
		return c.write(result(id, berTagBindResponse, ldapResultBusy, "authentication admission limit exceeded", ""))
	}
	limit := c.server.auth.policy.MaxDCs
	if c.server.auth.policy.Mode == authModeSingleDC {
		limit = 1
	}
	credit := int64(limit*(MaxFrame+65536) + 65536)
	if !c.work.Acquire(userSessionCredit) {
		release()
		return c.write(result(id, berTagBindResponse, ldapResultBusy, "authentication session admission limit exceeded", ""))
	}
	if !c.work.Acquire(credit) {
		c.work.Release(userSessionCredit)
		release()
		return c.write(result(id, berTagBindResponse, ldapResultBusy, "authentication worker or byte limit exceeded", ""))
	}
	ctx, cancel := context.WithTimeout(c.work.Context, c.server.auth.policy.Deadline)
	op := &operation{cancel: cancel, bind: true}
	c.mu.Lock()
	c.ops[id] = op
	forceLive := c.forceLive
	c.mu.Unlock()
	secret := bytes.Clone(password)
	caller := address.Unmap().String()
	c.workers.Go(func() {
		c.runBindWorker(ctx, cancel, b, id, op, name, secret, caller, release, credit, forceLive)
	})
	return true
}

func (c *connection) runBindWorker(
	ctx context.Context,
	cancel context.CancelFunc,
	b *Backend,
	id int32,
	op *operation,
	name string,
	secret []byte,
	caller string,
	release func(),
	credit int64,
	forceLive bool,
) {
	defer cancel()
	defer clear(secret)
	retained := false
	var cleanup <-chan struct{}
	defer func() {
		if cleanup != nil {
			<-cleanup
		}
		c.work.Release(credit)
		if !retained {
			c.work.Release(userSessionCredit)
		}
		if recover() != nil {
			c.recoverOpPanic(id, op, "bind")
		}
	}()
	decision := b.authenticateWithMode(ctx, c.server.auth, name, secret, release, forceLive)
	cleanup = decision.cleanup
	retained = decision.user != nil
	if retained {
		decision.user.release = func() { c.work.Release(userSessionCredit) }
		decision.user.caller = caller
	}
	c.finishPasswordBind(ctx, id, op, decision, b)
}

func (c *connection) recoverOpPanic(id int32, op *operation, kind string) {
	c.logger.Errorf("[LDAP-SVC] recovered panic in %s worker", kind)
	c.mu.Lock()
	if c.ops[id] == op {
		delete(c.ops, id)
	}
	c.mu.Unlock()
	_ = c.raw.Close()
}

func (c *connection) finishPasswordBind(ctx context.Context, id int32, op *operation, decision bindDecision, b *Backend) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ops[id] != op || ctx.Err() == context.Canceled {
		if decision.user != nil {
			decision.user.close()
		}
		return
	}
	delete(c.ops, id)
	if decision.user != nil && !b.credentialStillValid(decision.user) {
		decision.user.close()
		decision.user = nil
		decision.code = ldapResultUnavail
	}
	if !c.writeLocked(result(id, berTagBindResponse, decision.code, bindDiagnostic(decision.code), "")) {
		if decision.user != nil {
			decision.user.close()
		}
		return
	}
	c.user = decision.user
	if decision.user != nil && !decision.user.cached {
		c.forceLive = false
	}
	// A Bind can take longer than the ordinary five-second request budget;
	// subsequent idle reads return to the listener's ordinary deadline.
	if err := c.conn.SetReadDeadline(time.Now().Add(c.work.Limits.IOTimeout)); err != nil {
		if closeErr := c.raw.Close(); closeErr != nil {
			c.logger.Warnf("Failed to close LDAP connection after deadline failure")
		}
	}
}

func bindDiagnostic(code uint16) string {
	switch code {
	case ldapResultInvalidCrd:
		return "credentials not confirmed"
	case ldapResultBusy:
		return "authentication admission limit exceeded"
	case ldapResultUnavail:
		return "protected authentication unavailable"
	default:
		return ""
	}
}
