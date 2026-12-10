package directory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	defaultWalkMaxGroups = 1_000
	defaultWalkMaxLinks  = 10_000
)

// ErrWalkLimitExceeded indicates that [WalkMemberOf] exceeded MaxGroups or MaxLinks.
var ErrWalkLimitExceeded = errors.New("memberOf graph walk exceeded limit")

// WalkOptions bounds iterative transitive memberOf traversal in [WalkMemberOf].
// Zero MaxGroups defaults to 1,000; zero MaxLinks defaults to 10,000.
type WalkOptions struct {
	// DomainBaseDN, when non-empty, restricts traversal and returned edges to
	// objects within that naming context (checked via parsed DN ancestry).
	DomainBaseDN string
	// MaxGroups caps the number of unique nodes visited.
	MaxGroups int
	// MaxLinks caps the total number of memberOf edges recorded.
	MaxLinks int
	// Ranged configures bounds for ranged memberOf retrieval on each node.
	Ranged RangedOptions
}

// MemberOfEdge represents one directed memberOf link from FromDN to ToDN.
type MemberOfEdge struct {
	FromDN string
	ToDN   string
	Direct bool
}

// MemberOfGraph is the caller-owned result of [WalkMemberOf].
type MemberOfGraph struct {
	Visited       []string
	DirectEdges   []MemberOfEdge
	IndirectEdges []MemberOfEdge
	Edges         []MemberOfEdge
	HasCycles     bool
}

type walkNode struct {
	dn    string
	key   string
	depth int
}

// WalkMemberOf iteratively reads ranged memberOf attributes starting from
// start, confining traversal to opts.DomainBaseDN when specified, caching
// visited nodes, detecting cycles, enforcing MaxGroups and MaxLinks caps, and
// returning direct and indirect edges without site-specific filtering.
func WalkMemberOf(
	ctx context.Context,
	q Querier,
	start []string,
	opts WalkOptions,
) (MemberOfGraph, error) {
	domainDN, maxGroups, maxLinks, err := validateWalkInputs(ctx, q, opts)
	if err != nil {
		return MemberOfGraph{}, err
	}
	if len(start) == 0 {
		return MemberOfGraph{}, nil
	}

	queue, queued, err := seedWalkQueue(start, domainDN)
	if err != nil {
		return MemberOfGraph{}, err
	}

	state := &walkState{
		querier:   q,
		searcher:  querierSearcher{querier: q},
		domainDN:  domainDN,
		ranged:    opts.Ranged,
		maxGroups: maxGroups,
		maxLinks:  maxLinks,
		queue:     queue,
		queued:    queued,
		visited:   make(map[string]string, len(queue)),
		adj:       make(map[string][]string, len(queue)),
	}
	if err := state.run(ctx); err != nil {
		return MemberOfGraph{}, err
	}
	return buildMemberOfGraph(state.visited, state.adj, state.edges), nil
}

type walkState struct {
	querier   Querier
	searcher  Searcher
	domainDN  *adldap.DN
	ranged    RangedOptions
	maxGroups int
	maxLinks  int
	queue     []walkNode
	queued    map[string]struct{}
	visited   map[string]string
	adj       map[string][]string
	edges     []MemberOfEdge
}

func (s *walkState) run(ctx context.Context) error {
	for len(s.queue) > 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("walk memberOf: %w", err)
		}
		cur := s.queue[0]
		s.queue = s.queue[1:]
		if _, done := s.visited[cur.key]; done {
			continue
		}
		if len(s.visited) >= s.maxGroups {
			return fmt.Errorf("%w: exceeded MaxGroups (%d)", ErrWalkLimitExceeded, s.maxGroups)
		}
		s.visited[cur.key] = cur.dn
		if err := s.expandNode(ctx, cur); err != nil {
			return err
		}
	}
	return nil
}

func (s *walkState) expandNode(ctx context.Context, cur walkNode) error {
	parents, err := readNodeMemberOf(ctx, s.querier, s.searcher, cur.dn, s.ranged)
	if err != nil {
		return err
	}
	for _, parentDN := range parents {
		parentKey, ok := filterWalkDN(parentDN, s.domainDN)
		if !ok {
			continue
		}
		if len(s.edges) >= s.maxLinks {
			return fmt.Errorf("%w: exceeded MaxLinks (%d)", ErrWalkLimitExceeded, s.maxLinks)
		}
		s.edges = append(s.edges, MemberOfEdge{
			FromDN: cur.dn,
			ToDN:   parentDN,
			Direct: cur.depth == 0,
		})
		s.adj[cur.key] = append(s.adj[cur.key], parentKey)
		if _, seen := s.queued[parentKey]; !seen {
			s.queued[parentKey] = struct{}{}
			s.queue = append(s.queue, walkNode{dn: parentDN, key: parentKey, depth: cur.depth + 1})
		}
	}
	return nil
}

func validateWalkInputs(ctx context.Context, q Querier, opts WalkOptions) (*adldap.DN, int, int, error) {
	if ctx == nil || q == nil {
		return nil, 0, 0, fmt.Errorf("walk memberOf: %w: context and querier required", ErrMalformed)
	}
	if opts.MaxGroups < 0 || opts.MaxLinks < 0 {
		return nil, 0, 0, fmt.Errorf("walk memberOf: %w: limits must be non-negative", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("start walk memberOf: %w", err)
	}
	var domainDN *adldap.DN
	if opts.DomainBaseDN != "" {
		if err := validateDirectoryDN(opts.DomainBaseDN); err != nil {
			return nil, 0, 0, fmt.Errorf("walk memberOf domain base: %w", err)
		}
		parsed, err := adldap.ParseDN(opts.DomainBaseDN)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("parse walk memberOf domain base: %w", err)
		}
		domainDN = parsed
	}
	maxGroups := opts.MaxGroups
	if maxGroups == 0 {
		maxGroups = defaultWalkMaxGroups
	}
	maxLinks := opts.MaxLinks
	if maxLinks == 0 {
		maxLinks = defaultWalkMaxLinks
	}
	return domainDN, maxGroups, maxLinks, nil
}

func seedWalkQueue(start []string, domainDN *adldap.DN) ([]walkNode, map[string]struct{}, error) {
	queue := make([]walkNode, 0, len(start))
	queued := make(map[string]struct{}, len(start))
	for _, raw := range start {
		dn := strings.TrimSpace(raw)
		if err := validateDirectoryDN(dn); err != nil {
			return nil, nil, fmt.Errorf("walk memberOf start dn: %w", err)
		}
		key, ok := filterWalkDN(dn, domainDN)
		if !ok {
			continue
		}
		if _, exists := queued[key]; exists {
			continue
		}
		queued[key] = struct{}{}
		queue = append(queue, walkNode{dn: dn, key: key, depth: 0})
	}
	return queue, queued, nil
}

func filterWalkDN(dn string, domainDN *adldap.DN) (string, bool) {
	parsed, err := adldap.ParseDN(dn)
	if err != nil {
		return "", false
	}
	if domainDN != nil && !domainDN.EqualOrAncestorOf(parsed) {
		return "", false
	}
	return strings.ToLower(dn), true
}

func readNodeMemberOf(
	ctx context.Context,
	q Querier,
	searcher Searcher,
	dn string,
	rangedOpts RangedOptions,
) ([]string, error) {
	req := adldap.SearchRequest{
		BaseDN:       dn,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       "(objectClass=*)",
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrMemberOf},
	}
	entries, err := q.Query(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("walk memberOf query %q: %w", dn, ctxErr)
		}
		if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return nil, nil
		}
		return nil, fmt.Errorf("walk memberOf query %q: %w", dn, err)
	}
	if len(entries) == 0 {
		return nil, nil
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("walk memberOf %q expected 1 entry, got %d: %w", dn, len(entries), ErrMalformed)
	}
	return ReadRangedValues(ctx, searcher, &entries[0], schema.AttrMemberOf, rangedOpts)
}

func buildMemberOfGraph(
	visited map[string]string,
	adj map[string][]string,
	edges []MemberOfEdge,
) MemberOfGraph {
	nodes := make([]string, 0, len(visited))
	for _, dn := range visited {
		nodes = append(nodes, dn)
	}
	slices.SortFunc(nodes, func(a, b string) int {
		return cmp.Compare(strings.ToLower(a), strings.ToLower(b))
	})

	slices.SortFunc(edges, compareMemberOfEdges)
	var direct, indirect []MemberOfEdge
	for _, e := range edges {
		if e.Direct {
			direct = append(direct, e)
		} else {
			indirect = append(indirect, e)
		}
	}

	return MemberOfGraph{
		Visited:       nodes,
		DirectEdges:   direct,
		IndirectEdges: indirect,
		Edges:         edges,
		HasCycles:     detectGraphCycle(adj),
	}
}

func compareMemberOfEdges(a, b MemberOfEdge) int {
	if d := cmp.Compare(strings.ToLower(a.FromDN), strings.ToLower(b.FromDN)); d != 0 {
		return d
	}
	if d := cmp.Compare(strings.ToLower(a.ToDN), strings.ToLower(b.ToDN)); d != 0 {
		return d
	}
	if a.Direct == b.Direct {
		return 0
	}
	if a.Direct {
		return -1
	}
	return 1
}

func detectGraphCycle(adj map[string][]string) bool {
	const (
		colorWhite uint8 = 0
		colorGray  uint8 = 1
		colorBlack uint8 = 2
	)
	color := make(map[string]uint8, len(adj))
	var dfs func(node string) bool
	dfs = func(node string) bool {
		color[node] = colorGray
		for _, next := range adj[node] {
			switch color[next] {
			case colorGray:
				return true
			case colorWhite:
				if dfs(next) {
					return true
				}
			}
		}
		color[node] = colorBlack
		return false
	}
	for node := range adj {
		if color[node] == colorWhite && dfs(node) {
			return true
		}
	}
	return false
}
