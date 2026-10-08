package windowsinstall

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

func (n *nativeInstall) verificationTimeout(ctx context.Context) error {
	var endpoints, roles, sinks []string
	for _, endpoint := range n.finalStatus.Listeners {
		endpoints = append(endpoints, endpoint.Service+"/"+endpoint.Transport+"="+endpoint.State)
	}
	for _, dc := range n.finalStatus.DCs {
		roles = append(roles, fmt.Sprintf("%d=%s", dc.Role, dc.State))
	}
	for _, sink := range n.finalStatus.Logging.Sinks {
		sinks = append(sinks, sink.Name+"="+sink.State)
	}
	return errors.Join(fmt.Errorf("service verification deadline: process=%s readiness=%s listeners=[%s] dc_roles=[%s] sinks=[%s]",
		n.finalStatus.ProcessState, n.finalStatus.Readiness, strings.Join(endpoints, ","),
		strings.Join(roles, ","), strings.Join(sinks, ",")), ctx.Err())
}
