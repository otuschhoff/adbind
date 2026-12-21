//go:build !windows

package adbind

import (
	"fmt"
	"os"
	"strconv"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/nslcdquery"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/sssdautofs"
	"github.com/otuschhoff/adbind/pkg/sssdquery"
	"github.com/otuschhoff/adbind/pkg/sssdssh"
	"github.com/otuschhoff/adbind/pkg/sssdsudo"
	"github.com/otuschhoff/adbind/pkg/userdbquery"
	"github.com/otuschhoff/adbind/pkg/winbindquery"
	"github.com/otuschhoff/adbind/pkg/wins"
)

func (engine *linuxEngine) startQueryListeners(cfg *config.Config, settings config.LinuxSettings, opts linuxRuntimeOptions) error {
	if settings.WinbindEnabled {
		var err error
		engine.winbind, err = server.NewServerWithLimits(engine.logger, settings.SocketPath, engine.manager, cfg.ServiceLimits, &engine.requestCounters)
		if err != nil {
			return fmt.Errorf("initialize legacy winbind server: %w", err)
		}
		engine.winbind.SetDebugSocketSetup(opts.DebugSocket)
		engine.winbind.SetDebugSocketRequests(opts.DebugRequests)
		if winbindSetRecordSocketDirErr := engine.winbind.SetRecordSocketDir(opts.RecordSocketDirectory, &engine.records); winbindSetRecordSocketDirErr != nil {
			return fmt.Errorf("configure legacy winbind socket recording: %w", winbindSetRecordSocketDirErr)
		}
	}
	endpoints := make([]server.QueryEndpoint, 0, len(settings.IdentityQueries))
	for _, endpoint := range settings.IdentityQueries {
		if !endpoint.Enabled {
			continue
		}
		query, err := engine.buildQueryEndpoint(cfg, settings, endpoint)
		if err != nil {
			return err
		}
		endpoints = append(endpoints, query)
	}
	engine.queryWork = netutil.NewWork(cfg.ServiceLimits)
	if len(endpoints) > 0 {
		activated := engine.activations
		engine.activations = nil
		var err error
		engine.queries, err = server.PrepareQueryEndpointsWithAdmission(engine.logger, endpoints, cfg.ServiceLimits, activated, engine.queryWork)
		if err != nil {
			return fmt.Errorf("prepare linux identity query listeners: %w", err)
		}
		engine.bound.Store(true)
		done := make(chan struct{})
		engine.background = append(engine.background, done)
		go func() {
			defer close(done)
			queriesRunErr := engine.queries.Run(engine.ctx)
			engine.bound.Store(false)
			engine.socketDone <- queriesRunErr
			engine.cancel()
		}()
	}
	return nil
}

func (engine *linuxEngine) buildQueryEndpoint(cfg *config.Config, settings config.LinuxSettings, endpoint config.EffectiveQueryEndpoint) (server.QueryEndpoint, error) {
	adapter, capabilities, access, err := engine.queryResponder(cfg, settings, endpoint)
	if err != nil {
		return server.QueryEndpoint{}, err
	}
	mode, parseUintErr := strconv.ParseUint(endpoint.Mode, 8, 12)
	if parseUintErr != nil {
		return server.QueryEndpoint{}, fmt.Errorf("parse socket mode for endpoint %s: %w", endpoint.Name, parseUintErr)
	}
	activationName := endpoint.ActivationName
	if endpoint.Legacy && engine.activations[endpoint.Name] != nil {
		activationName = endpoint.Name
	}
	return server.QueryEndpoint{
		Name: endpoint.Name, Kind: endpoint.Kind,
		Profile: endpoint.Profile, Service: endpoint.Service, Path: endpoint.Path, Mode: os.FileMode(mode), UID: endpoint.UID, GID: endpoint.GID,
		ActivationName: activationName, Legacy: endpoint.Legacy, Limits: endpoint.Limits,
		Enumeration: endpoint.Enumeration, Netgroups: endpoint.Netgroups, Services: endpoint.Services, Hosts: endpoint.Hosts, Networks: endpoint.Networks, Automount: endpoint.Automount,
		SSHUsers: endpoint.SSHUsers, SSHHosts: endpoint.SSHHosts,
		Sudo:         endpoint.Sudo,
		SubIDs:       endpoint.SubIDs,
		Certificates: endpoint.Certificates,
		WINS:         endpoint.WINS,
		Capabilities: capabilities, Adapter: adapter, Access: access,
	}, nil
}

func (engine *linuxEngine) queryResponder(cfg *config.Config, settings config.LinuxSettings, endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, queryaccess.Policy, error) {
	switch {
	case endpoint.Legacy:
		if engine.winbind == nil {
			return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("legacy winbind responder is not initialized for endpoint %s", endpoint.Name)
		}
		return engine.winbind.QueryAdapter(), nil, queryaccess.Policy{}, nil
	case endpoint.Kind == "sssd-sudo":
		return engine.buildSSSDSudoResponder(settings, endpoint)
	case endpoint.Kind == "sssd-ssh":
		return engine.buildSSSDSSHResponder(settings, endpoint)
	case endpoint.Kind == "sssd-autofs":
		adapter, capabilities, err := engine.buildSSSDAutofsResponder(endpoint)
		return adapter, capabilities, queryaccess.Policy{}, err
	case endpoint.Kind == "userdb":
		adapter, capabilities, err := engine.buildUserDBResponder(endpoint)
		return adapter, capabilities, queryaccess.Policy{}, err
	case endpoint.Kind == "nslcd":
		adapter, capabilities, err := engine.buildNSLCDResponder(endpoint)
		return adapter, capabilities, queryaccess.Policy{}, err
	case endpoint.Kind == "sssd-nss":
		adapter, capabilities, err := engine.buildSSSDNSSResponder(endpoint)
		return adapter, capabilities, queryaccess.Policy{}, err
	default:
		adapter, capabilities, err := engine.buildWinbindResponder(cfg, endpoint)
		return adapter, capabilities, queryaccess.Policy{}, err
	}
}

func (engine *linuxEngine) buildSSSDSudoResponder(settings config.LinuxSettings, endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, queryaccess.Policy, error) {
	responder, sssdsudoNewErr := sssdsudo.NewWithRequestCounters(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, &engine.requestCounters)
	if sssdsudoNewErr != nil {
		return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, sssdsudoNewErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, sssdsudoNewErr := sssdsudo.Capabilities(endpoint.Profile)
	if sssdsudoNewErr != nil {
		return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("resolve sssd sudo capabilities for endpoint %s: %w", endpoint.Name, sssdsudoNewErr)
	}
	access, sssdsudoNewErr := settings.QueryAccess.Policy(queryaccess.Sudo)
	if sssdsudoNewErr != nil {
		return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("resolve sssd sudo access policy for endpoint %s: %w", endpoint.Name, sssdsudoNewErr)
	}
	return adapter, capabilities, access, nil
}

func (engine *linuxEngine) buildSSSDSSHResponder(settings config.LinuxSettings, endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, queryaccess.Policy, error) {
	responder, sssdsshNewErr := sssdssh.NewWithRequestCounters(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, &engine.requestCounters)
	if sssdsshNewErr != nil {
		return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, sssdsshNewErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, sssdsshNewErr := sssdssh.Capabilities(endpoint.Profile, endpoint.SSHUsers, endpoint.SSHHosts)
	if sssdsshNewErr != nil {
		return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("resolve sssd ssh capabilities for endpoint %s: %w", endpoint.Name, sssdsshNewErr)
	}
	access, sssdsshNewErr := settings.QueryAccess.Policy(queryaccess.SSH)
	if sssdsshNewErr != nil {
		return server.QueryAdapter{}, nil, queryaccess.Policy{}, fmt.Errorf("resolve sssd ssh access policy for endpoint %s: %w", endpoint.Name, sssdsshNewErr)
	}
	return adapter, capabilities, access, nil
}

func (engine *linuxEngine) buildSSSDAutofsResponder(endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, error) {
	responder, sssdautofsNewErr := sssdautofs.NewWithRequestCounters(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, &engine.requestCounters)
	if sssdautofsNewErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, sssdautofsNewErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, sssdautofsNewErr := sssdautofs.Capabilities(endpoint.Profile)
	if sssdautofsNewErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("resolve sssd autofs capabilities for endpoint %s: %w", endpoint.Name, sssdautofsNewErr)
	}
	return adapter, capabilities, nil
}

func (engine *linuxEngine) buildUserDBResponder(endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, error) {
	options := userdbquery.Options{Service: endpoint.Service, Enumeration: endpoint.Enumeration, RequestCounters: &engine.requestCounters}
	responder, userdbqueryNewWithOptionsErr := userdbquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
	if userdbqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, userdbqueryNewWithOptionsErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, userdbqueryNewWithOptionsErr := userdbquery.OptionsCapabilities(endpoint.Profile, options)
	if userdbqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("resolve userdb capabilities for endpoint %s: %w", endpoint.Name, userdbqueryNewWithOptionsErr)
	}
	return adapter, capabilities, nil
}

func (engine *linuxEngine) buildNSLCDResponder(endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, error) {
	options := nslcdquery.Options{
		RequestCounters: &engine.requestCounters,
		Enumeration:     endpoint.Enumeration, Netgroups: endpoint.Netgroups,
		Services: endpoint.Services, Hosts: endpoint.Hosts, Networks: endpoint.Networks,
	}
	responder, nslcdqueryNewWithOptionsErr := nslcdquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
	if nslcdqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, nslcdqueryNewWithOptionsErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, nslcdqueryNewWithOptionsErr := nslcdquery.OptionsCapabilities(endpoint.Profile, options)
	if nslcdqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("resolve nslcd capabilities for endpoint %s: %w", endpoint.Name, nslcdqueryNewWithOptionsErr)
	}
	return adapter, capabilities, nil
}

func (engine *linuxEngine) buildSSSDNSSResponder(endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, error) {
	options := sssdquery.Options{
		RequestCounters: &engine.requestCounters,
		Enumeration:     endpoint.Enumeration, Netgroups: endpoint.Netgroups,
		Services: endpoint.Services, Hosts: endpoint.Hosts, Networks: endpoint.Networks, SubIDs: endpoint.SubIDs, Certificates: endpoint.Certificates,
	}
	responder, sssdqueryNewWithOptionsErr := sssdquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
	if sssdqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, sssdqueryNewWithOptionsErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, sssdqueryNewWithOptionsErr := sssdquery.OptionsCapabilities(endpoint.Profile, options)
	if sssdqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("resolve sssd nss capabilities for endpoint %s: %w", endpoint.Name, sssdqueryNewWithOptionsErr)
	}
	return adapter, capabilities, nil
}

func (engine *linuxEngine) buildWinbindResponder(cfg *config.Config, endpoint config.EffectiveQueryEndpoint) (server.QueryAdapter, []string, error) {
	options := winbindquery.Options{Enumeration: endpoint.Enumeration, RequestCounters: &engine.requestCounters}
	if endpoint.WINS {
		policy, winsParseConfigErr := cfg.EffectiveQueryWINS()
		if winsParseConfigErr != nil {
			return server.QueryAdapter{}, nil, fmt.Errorf("resolve wins settings for endpoint %s: %w", endpoint.Name, winsParseConfigErr)
		}
		provider, winsParseConfigErr := wins.ParseConfig(policy.Server, policy.AllowedReverseNetworks)
		if winsParseConfigErr != nil {
			return server.QueryAdapter{}, nil, fmt.Errorf("parse wins settings for endpoint %s: %w", endpoint.Name, winsParseConfigErr)
		}
		options.WINS, winsParseConfigErr = wins.New(provider)
		if winsParseConfigErr != nil {
			return server.QueryAdapter{}, nil, fmt.Errorf("initialize wins provider for endpoint %s: %w", endpoint.Name, winsParseConfigErr)
		}
	}
	responder, winbindqueryNewWithOptionsErr := winbindquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
	if winbindqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, winbindqueryNewWithOptionsErr)
	}
	adapter := server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
	capabilities, winbindqueryNewWithOptionsErr := winbindquery.OptionsCapabilities(endpoint.Profile, options)
	if winbindqueryNewWithOptionsErr != nil {
		return server.QueryAdapter{}, nil, fmt.Errorf("resolve winbind capabilities for endpoint %s: %w", endpoint.Name, winbindqueryNewWithOptionsErr)
	}
	return adapter, capabilities, nil
}
