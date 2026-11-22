package handlers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
	"github.com/otuschhoff/adbind/pkg/subidranges"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

type queryDurationsKey struct{}

func userNameRecords(names []string) []*ldapattr.UserInfo {
	var users []*ldapattr.UserInfo
	for _, name := range names {
		users = append(users, &ldapattr.UserInfo{Username: name})
	}
	return users
}

func groupNameRecords(names []string) []*ldapattr.GroupInfo {
	var groups []*ldapattr.GroupInfo
	for _, name := range names {
		groups = append(groups, &ldapattr.GroupInfo{Name: name})
	}
	return groups
}

type queryBackend struct {
	domainBackend
	domainMembershipReads
	domainInventoryReads
	durations *domain.CallDurations
}

type domainMembershipReads interface {
	NativeUserSIDs(sid string, domainOnly bool) ([]string, error)
	NativeGroupMemberSIDs(sid string) ([]string, error)
	NativeAliasSIDs(domainSID string, members []string) ([]string, error)
	NativeSIDNameType(sid string) (uint32, error)
	ResolveMemberName(dn string) (string, error)
}

type domainInventoryReads interface {
	ListPOSIXUsers() ([]*ldapattr.UserInfo, error)
	ListPOSIXGroups() ([]*ldapattr.GroupInfo, error)
	CompletePOSIXUsers() ([]*ldapattr.UserInfo, error)
	CompletePOSIXGroups() ([]*ldapattr.GroupInfo, error)
	GetQueryController() (identityquery.ControllerInfo, error)
}

func (b queryBackend) GetDomainProperties() (identityquery.DomainProperties, error) {
	info, err := b.domainObj.GetQueryDomainProperties()
	if err != nil {
		return info, fmt.Errorf("read query domain properties: %w", err)
	}
	return info, nil
}

func (b queryBackend) record(durations domain.CallDurations) {
	if b.durations != nil {
		b.durations.Cache += durations.Cache
		b.durations.LDAP += durations.LDAP
	}
}

func (b queryBackend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	user, durations, err := b.domainObj.GetUserTimed(name)
	b.record(durations)
	if err != nil {
		return user, fmt.Errorf("read user by name: %w", err)
	}
	return user, nil
}

func (b queryBackend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	user, durations, err := b.domainObj.GetUserByUIDTimed(id)
	b.record(durations)
	if err != nil {
		return user, fmt.Errorf("read user by UID: %w", err)
	}
	return user, nil
}

func (b queryBackend) GetGroupByName(name string) (*ldapattr.GroupInfo, error) {
	group, durations, err := b.domainObj.GetGroupTimed(name)
	b.record(durations)
	if err != nil {
		return group, fmt.Errorf("read group by name: %w", err)
	}
	return group, nil
}

func (b queryBackend) GetGroupByGID(id uint32) (*ldapattr.GroupInfo, error) {
	group, durations, err := b.domainObj.GetGroupByGIDTimed(id)
	b.record(durations)
	if err != nil {
		return group, fmt.Errorf("read group by GID: %w", err)
	}
	return group, nil
}

func (b queryBackend) GetUserGroups(name string) ([]uint32, error) {
	gids, durations, err := b.domainObj.GetUserGroupsTimed(name)
	b.record(durations)
	if err != nil {
		return gids, fmt.Errorf("read user group IDs: %w", err)
	}
	return gids, nil
}

func (b queryBackend) ListUsers() ([]*ldapattr.UserInfo, error) {
	users, durations, err := b.domainObj.ListUsersTimed()
	b.record(durations)
	if err != nil {
		return users, fmt.Errorf("read user list: %w", err)
	}
	return users, nil
}

func (b queryBackend) ListGroups() ([]*ldapattr.GroupInfo, error) {
	groups, durations, err := b.domainObj.ListGroupsTimed()
	b.record(durations)
	if err != nil {
		return groups, fmt.Errorf("read group list: %w", err)
	}
	return groups, nil
}

func (h *Handler) initializeQueryBoundary() error {
	h.queries = nil
	if h.domainObj == nil {
		return nil
	}
	var err error
	h.queries, err = newDomainIdentityQueries(h.domainObj, h.domain, h.dnsDomain, "", h.config)
	return err
}

// NewDomainIdentityQueries exposes the same read-only boundary without
// constructing or exposing a credential-capable legacy request handler.
func NewDomainIdentityQueries(owner *domain.Domain, cfg *config.Config) (*identityquery.Service, error) {
	if owner == nil || cfg == nil {
		return nil, fmt.Errorf("identity queries require a Domain owner and configuration")
	}
	var computerName string
	if cfg.Kerberos != nil && cfg.Kerberos.JoinIdentity != nil {
		identity := cfg.Kerberos.JoinIdentity
		if err := identity.Validate(); err != nil {
			return nil, fmt.Errorf("validate query computer identity: %w", err)
		}
		parts, err := keytabutil.ParsePrincipal(identity.Principal, strings.ToUpper(identity.Domain))
		if err != nil {
			return nil, fmt.Errorf("parse query computer principal: %w", err)
		}
		computerName = strings.TrimSuffix(parts[0], "$")
	} else {
		host, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("read native query computer identity: %w", err)
		}
		computerName, _, _ = strings.Cut(host, ".")
	}
	return newDomainIdentityQueries(owner, cfg.Domain.Name, cfg.Domain.DNSDomain, strings.ToUpper(computerName), cfg)
}

func newDomainIdentityQueries(owner *domain.Domain, name, dnsName, computerName string, cfg *config.Config) (*identityquery.Service, error) {
	if dnsName != "" && !strings.EqualFold(strings.TrimSuffix(dnsName, "."), owner.DNSDomain()) {
		return nil, fmt.Errorf("handler query scope does not match its Domain owner")
	}
	var aliases []string
	if name != "" && (cfg == nil || !cfg.Domain.NameAuto) {
		aliases = append(aliases, name)
	}
	if cfg != nil && cfg.Domain.NetbiosName != "" {
		aliases = append(aliases, cfg.Domain.NetbiosName)
	}
	var netgroups func(context.Context, string) ([]netgroup.Triple, error)
	var services func(context.Context) ([]nssdb.Service, error)
	var hosts func(context.Context) ([]nssdb.Host, error)
	var networks func(context.Context) ([]nssdb.Network, error)
	var automaps func(context.Context) ([]automountmap.Map, error)
	var sshUsers, sshHosts func(context.Context) ([]sshkeys.Record, error)
	var sudo func(context.Context) ([]sudorules.Rule, error)
	var subids func(context.Context) ([]subidranges.Record, error)
	var certificates func(context.Context) ([]certmapping.Record, error)
	if cfg != nil {
		policy, policyErr := cfg.EffectiveQueryNetgroups()
		if policyErr != nil {
			return nil, fmt.Errorf("configure netgroup queries: %w", policyErr)
		}
		if policy.Enabled {
			netgroups = func(ctx context.Context, name string) ([]netgroup.Triple, error) {
				session, err := owner.WithContext(ctx).BorrowMachineReadSession()
				if err != nil {
					return nil, fmt.Errorf("open netgroup query session: %w", err)
				}
				defer session.Close()
				return netgroup.Read(ctx, session, policy.BaseDN, name)
			}
		}
		databases, err := cfg.EffectiveQueryDatabases()
		if err != nil {
			return nil, fmt.Errorf("configure database queries: %w", err)
		}
		services = directoryProvider(owner, databases.Services, nssdb.ReadServices)
		hosts = directoryProvider(owner, databases.Hosts, nssdb.ReadHosts)
		networks = directoryProvider(owner, databases.Networks, nssdb.ReadNetworks)
		sshPolicy, err := cfg.EffectiveQuerySSH()
		if err != nil {
			return nil, fmt.Errorf("configure SSH queries: %w", err)
		}
		sshUsers = directoryProvider(owner, sshPolicy.Users, sshkeys.ReadUsers)
		sshHosts = directoryProvider(owner, sshPolicy.Hosts, sshkeys.ReadHosts)
		sudoPolicy, err := cfg.EffectiveQuerySudo()
		if err != nil {
			return nil, fmt.Errorf("configure sudo queries: %w", err)
		}
		sudo = directoryProvider(owner, sudoPolicy, sudorules.Read)
		subidPolicy, err := cfg.EffectiveQuerySubIDs()
		if err != nil {
			return nil, fmt.Errorf("configure subordinate ID queries: %w", err)
		}
		subids = directoryProvider(owner, subidPolicy, subidranges.Read)
		certificatePolicy, err := cfg.EffectiveQueryCertificates()
		if err != nil {
			return nil, fmt.Errorf("configure certificate queries: %w", err)
		}
		certificates = directoryProvider(owner, certificatePolicy, certmapping.Read)
		automountPolicy, err := cfg.EffectiveQueryAutomount()
		if err != nil {
			return nil, fmt.Errorf("configure automount queries: %w", err)
		}
		if automountPolicy.Enabled {
			reader, err := automount.NewQueryReader(cfg, func(ctx context.Context) (automount.QuerySession, error) {
				session, err := owner.WithContext(ctx).BorrowMachineReadSession()
				if err != nil {
					return nil, fmt.Errorf("open automount query session: %w", err)
				}
				return session, nil
			})
			if err != nil {
				return nil, fmt.Errorf("initialize automount query reader: %w", err)
			}
			automaps = func(ctx context.Context) ([]automountmap.Map, error) {
				maps, err := reader.Read(ctx)
				switch {
				case errors.Is(err, automount.ErrLimit):
					return nil, &identityquery.Error{Code: identityquery.TooLarge, Cause: err}
				case errors.Is(err, automount.ErrBusy), errors.Is(err, automount.ErrUnstable):
					return nil, &identityquery.Error{Code: identityquery.Busy, Cause: err}
				case errors.Is(err, automount.ErrSchema), errors.Is(err, automount.ErrScope):
					return nil, &identityquery.Error{Code: identityquery.InvalidMapping, Cause: err}
				default:
					if err != nil {
						return maps, fmt.Errorf("read automount maps: %w", err)
					}
					return maps, nil
				}
			}
		}
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: owner.DNSDomain(), Aliases: aliases, ComputerName: computerName, Primary: true,
		Netgroups: netgroups,
		Services:  services, Hosts: hosts, Networks: networks, Automount: automaps, DatabaseCheckpoint: owner.QueryDirectoryCheckpoint,
		SSHUsers: sshUsers, SSHHosts: sshHosts,
		Sudo:         sudo,
		SubIDs:       subids,
		Certificates: certificates,
		Checkpoint:   owner.QueryCheckpoint,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := owner.WithContext(ctx)
			durations, _ := ctx.Value(queryDurationsKey{}).(*domain.CallDurations)
			return queryBackend{
				domainBackend:         newDomainBackend(view),
				domainMembershipReads: view,
				domainInventoryReads:  view,
				durations:             durations,
			}, view.QueryFence()
		},
	}})
	if err != nil {
		return nil, fmt.Errorf("initialize domain identity queries: %w", err)
	}
	return service, nil
}

func directoryProvider[T any](owner *domain.Domain, policy config.QueryDatabaseConfig, read func(context.Context, directoryquery.Session, string) ([]T, error)) func(context.Context) ([]T, error) {
	if !policy.Enabled {
		return nil
	}
	return func(ctx context.Context) ([]T, error) {
		session, err := owner.WithContext(ctx).BorrowMachineReadSession()
		if err != nil {
			return nil, fmt.Errorf("open directory query session: %w", err)
		}
		defer session.Close()
		return read(ctx, session, policy.BaseDN)
	}
}

func (h *Handler) readContext() context.Context {
	if h.requestCtx != nil {
		return h.requestCtx
	}
	return context.Background()
}

func (h *Handler) timedQueryContext() (context.Context, *domain.CallDurations) {
	durations := new(domain.CallDurations)
	return h.queryContext(durations), durations
}

func (h *Handler) queryContext(durations *domain.CallDurations) context.Context {
	ctx := h.readContext()
	if durations == nil {
		return ctx
	}
	return context.WithValue(ctx, queryDurationsKey{}, durations)
}
