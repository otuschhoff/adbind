package windowsinstall

import (
	"errors"

	ole "github.com/go-ole/go-ole"
)

func (n *nativeInstall) inspectFirewall() error {
	desired, err := firewallPlan(n.plan)
	if err != nil {
		return err
	}
	previous := map[string]firewallRule{}
	if n.prior != nil {
		previous = n.prior.Firewall
	}
	names := make(map[string]bool)
	for name := range desired {
		names[name] = true
	}
	for name := range previous {
		names[name] = true
	}
	return withFirewall(func(rules *ole.IDispatch) error {
		for name := range names {
			before, existed := previous[name]
			if err := inspectFirewallRule(rules, name, before, existed); err != nil {
				return err
			}
		}
		return nil
	})
}

func inspectFirewallRule(rules *ole.IDispatch, name string, previous firewallRule, owned bool) error {
	item, found, err := firewallItem(rules, name)
	if err != nil {
		return err
	}
	if !found {
		if owned {
			return errors.New("owned firewall rule is missing; refusing implicit repair")
		}
		return nil
	}
	defer item.Release()
	if !owned {
		return errors.New("refusing an unrelated firewall rule collision")
	}
	return checkFirewallRule(item, previous)
}
