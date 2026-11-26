package windowsinstall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sort"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

func withFirewall(operation func(*ole.IDispatch) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil {
		var native *ole.OleError
		if !errors.As(err, &native) || native.Code() != 1 {
			return fmt.Errorf("initialize firewall COM apartment: %w", err)
		}
	}
	defer ole.CoUninitialize()
	object, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		return fmt.Errorf("create firewall policy object: %w", err)
	}
	defer object.Release()
	policy, err := object.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return fmt.Errorf("query firewall policy dispatch interface: %w", err)
	}
	defer policy.Release()
	value, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return fmt.Errorf("get firewall rules collection: %w", err)
	}
	rules := value.ToIDispatch()
	if rules == nil {
		return errors.Join(errors.New("firewall returned no rules collection"), value.Clear())
	}
	rules.AddRef()
	if err := value.Clear(); err != nil {
		rules.Release()
		return fmt.Errorf("clear firewall rules collection variant: %w", err)
	}
	defer rules.Release()
	return operation(rules)
}

func firewallItem(rules *ole.IDispatch, name string) (*ole.IDispatch, bool, error) {
	value, err := oleutil.CallMethod(rules, "Item", name)
	if err != nil {
		code, ok := firewallHRESULT(err)
		switch {
		case !ok:
			return nil, false, fmt.Errorf("read firewall rule: %w", err)
		case code == 0x80070002:
			return nil, false, nil
		default:
			return nil, false, fmt.Errorf("read firewall rule (HRESULT=%#x): %w", code, err)
		}
	}
	item := value.ToIDispatch()
	if item == nil {
		return nil, false, errors.Join(errors.New("firewall returned no rule object"), value.Clear())
	}
	item.AddRef()
	if err := value.Clear(); err != nil {
		item.Release()
		return nil, false, fmt.Errorf("clear firewall rule lookup variant: %w", err)
	}
	return item, true, nil
}

func firewallHRESULT(err error) (uint32, bool) {
	var native *ole.OleError
	if !errors.As(err, &native) {
		return 0, false
	}
	// HRESULT is a 32-bit value even though go-ole exposes the syscall word.
	code := uint32(native.Code() & 0xffffffff)
	var exception ole.EXCEPINFO
	if code == 0x80020009 && errors.As(native.SubError(), &exception) {
		code = exception.SCODE()
	}
	return code, true
}

func ruleProperties(rule firewallRule) []struct {
	name  string
	value interface{}
} {
	return []struct {
		name  string
		value interface{}
	}{
		{"Name", rule.Name},
		{"Description", rule.Description},
		{"Grouping", rule.Grouping},
		{"ApplicationName", rule.ApplicationName},
		{"ServiceName", rule.ServiceName},
		{"Protocol", rule.Protocol},
		{"LocalAddresses", rule.LocalAddresses},
		{"RemoteAddresses", rule.RemoteAddresses},
		{"LocalPorts", rule.LocalPorts},
		{"Direction", rule.Direction},
		{"Action", rule.Action},
		{"Profiles", rule.Profiles},
		{"Enabled", rule.Enabled},
	}
}

func checkFirewallRule(item *ole.IDispatch, expected firewallRule) error {
	for _, property := range ruleProperties(expected) {
		value, err := oleutil.GetProperty(item, property.name)
		if err != nil {
			return fmt.Errorf("read firewall rule property %s: %w", property.name, err)
		}
		matches := firewallPropertyMatches(property.name, value, property.value)
		clearErr := value.Clear()
		if !matches || clearErr != nil {
			return errors.Join(fmt.Errorf("firewall rule %s differs from owned property %s", expected.Name, property.name), clearErr)
		}
	}
	return nil
}

func firewallPropertyMatches(name string, value *ole.VARIANT, expected any) bool {
	switch want := expected.(type) {
	case string:
		if value.VT != ole.VT_BSTR {
			return false
		}
		if name == "LocalAddresses" || name == "RemoteAddresses" {
			actual, actualErr := canonicalFirewallAddresses(value.ToString())
			expected, expectedErr := canonicalFirewallAddresses(want)
			return actualErr == nil && expectedErr == nil && actual == expected
		}
		return value.ToString() == want
	case int32:
		return value.VT == ole.VT_I4 && value.Val == int64(want)
	case bool:
		return value.VT == ole.VT_BOOL && (value.Val != 0) == want
	default:
		return false
	}
}

func removeFirewallRule(rules *ole.IDispatch, name string) error {
	value, err := oleutil.CallMethod(rules, "Remove", name)
	if err != nil {
		return fmt.Errorf("remove firewall rule: %w", err)
	}
	if clearErr := value.Clear(); clearErr != nil {
		return fmt.Errorf("clear firewall rule removal result: %w", clearErr)
	}
	return nil
}

func addFirewallRule(rules *ole.IDispatch, rule firewallRule) error {
	item, err := createFirewallRule(rule)
	if err != nil {
		return err
	}
	defer item.Release()
	value, err := oleutil.CallMethod(rules, "Add", item)
	if err != nil {
		return fmt.Errorf("add firewall rule: %w", err)
	}
	if clearErr := value.Clear(); clearErr != nil {
		return fmt.Errorf("clear firewall rule addition result: %w", clearErr)
	}
	return nil
}

func createFirewallRule(rule firewallRule) (*ole.IDispatch, error) {
	object, err := oleutil.CreateObject("HNetCfg.FWRule")
	if err != nil {
		return nil, fmt.Errorf("create firewall rule object: %w", err)
	}
	defer object.Release()
	item, err := object.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, fmt.Errorf("query firewall rule dispatch interface: %w", err)
	}
	for _, property := range ruleProperties(rule) {
		value, err := oleutil.PutProperty(item, property.name, property.value)
		if err != nil {
			item.Release()
			return nil, fmt.Errorf("set firewall rule property %s: %w", property.name, err)
		}
		if err := value.Clear(); err != nil {
			item.Release()
			return nil, fmt.Errorf("clear firewall rule property %s result: %w", property.name, err)
		}
	}
	return item, nil
}

func (n *nativeInstall) firewallActions() ([]Action, error) {
	desired, err := firewallPlan(n.plan)
	if err != nil {
		return nil, err
	}
	previous := map[string]firewallRule{}
	if n.prior != nil && n.prior.Firewall != nil {
		previous = n.prior.Firewall
	}
	names := make(map[string]bool)
	for name := range desired {
		names[name] = true
	}
	for name := range previous {
		names[name] = true
	}
	var ordered []string
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	var actions []Action
	for _, name := range ordered {
		before, existed := previous[name]
		after, needed := desired[name]
		change := firewallChange{name: name, before: before, after: after, existed: existed, needed: needed}
		actions = append(actions, Action{Name: "firewall:" + name, Apply: change.apply})
	}
	n.next.Firewall = desired
	return actions, nil
}

type firewallChange struct {
	name          string
	before, after firewallRule
	existed       bool
	needed        bool
}

func (c firewallChange) apply(ctx context.Context) (Undo, error) {
	changed := false
	undo := func(ctx context.Context) error {
		if !changed {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("roll back Windows firewall rule: %w", err)
		}
		return withFirewall(c.restore)
	}
	if err := ctx.Err(); err != nil {
		return undo, fmt.Errorf("apply Windows firewall rule: %w", err)
	}
	err := withFirewall(func(rules *ole.IDispatch) error {
		return c.replace(rules, &changed)
	})
	return undo, err
}

func (c firewallChange) replace(rules *ole.IDispatch, changed *bool) error {
	item, found, err := firewallItem(rules, c.name)
	if err != nil {
		return err
	}
	if found {
		defer item.Release()
	}
	if err := c.verifyCurrent(item, found); err != nil {
		return err
	}
	if found && c.needed && c.before == c.after {
		return nil
	}
	*changed = true
	if found {
		if err := removeFirewallRule(rules, c.name); err != nil {
			return err
		}
	}
	if c.needed {
		return addFirewallRule(rules, c.after)
	}
	return nil
}

func (c firewallChange) verifyCurrent(item *ole.IDispatch, found bool) error {
	switch {
	case found && !c.existed:
		return errors.New("refusing an unrelated firewall rule collision")
	case !found && c.existed:
		return errors.New("owned firewall rule is missing; refusing implicit repair")
	case found:
		return checkFirewallRule(item, c.before)
	default:
		return nil
	}
}

func (c firewallChange) restore(rules *ole.IDispatch) error {
	item, found, err := firewallItem(rules, c.name)
	if err != nil {
		return err
	}
	if found {
		check := checkFirewallRule(item, c.after)
		alreadyRestored := check != nil && c.existed && checkFirewallRule(item, c.before) == nil
		item.Release()
		if alreadyRestored {
			return nil
		}
		if check != nil {
			return check
		}
		if err := removeFirewallRule(rules, c.name); err != nil {
			return err
		}
	}
	if c.existed {
		return addFirewallRule(rules, c.before)
	}
	return nil
}
