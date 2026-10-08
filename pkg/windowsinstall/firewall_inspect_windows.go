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
			item, found, err := firewallItem(rules, name)
			if err != nil {
				return err
			}
			before, existed := previous[name]
			if !found {
				if existed {
					return errors.New("owned firewall rule is missing; refusing implicit repair")
				}
				continue
			}
			if !existed {
				item.Release()
				return errors.New("refusing an unrelated firewall rule collision")
			}
			err = checkFirewallRule(item, before)
			item.Release()
			if err != nil {
				return err
			}
		}
		return nil
	})
}
