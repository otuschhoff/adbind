package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

func failureKind(err error, message *dnsmessage.Message) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrCapacity):
		return "capacity"
	case errors.Is(err, ErrMalformed):
		return "malformed"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrNoData):
		return "no_data"
	case errors.Is(err, ErrInconsistent):
		return "inconsistent"
	}
	if message != nil {
		switch message.RCode {
		case dnsmessage.RCodeRefused:
			return "refused"
		case dnsmessage.RCodeServerFailure:
			return "servfail"
		case dnsmessage.RCodeSuccess, dnsmessage.RCodeFormatError, dnsmessage.RCodeNameError, dnsmessage.RCodeNotImplemented:
		}
		return "unusable_response"
	}
	if network, ok := errors.AsType[net.Error](err); ok && network.Timeout() {
		return "timeout"
	}
	return "transport"
}

func externalQuestion(policy dnswire.QueryPolicy, message *dnsmessage.Message, query dnsmessage.Question, limit int) bool {
	for range limit + 1 {
		name := strings.TrimSuffix(strings.ToLower(query.Name.String()), ".")
		if name != policy.Domain && !strings.HasSuffix(name, "."+policy.Domain) {
			return true
		}
		if message == nil {
			return false
		}
		_, alias, err := answerData(message, query)
		if err != nil || alias == "" {
			return false
		}
		query, err = question(alias, query.Type)
		if err != nil {
			return false
		}
	}
	return false
}

type questionFailures struct {
	mu     sync.Mutex
	events []dnswire.FailureEvidence
}

func (failures *questionFailures) record(event dnswire.FailureEvidence) {
	failures.mu.Lock()
	defer failures.mu.Unlock()
	failures.events = append(failures.events, event)
}
