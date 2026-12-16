// Package dfs lists, decodes, and modifies Active Directory Distributed File
// System (DFS-N) namespaces, links, and targets stored under
// CN=Dfs-Configuration,CN=System,<domainBase>.
//
// LDAP operations accept [directory.Querier] and [directory.Mutator] so they
// work directly with *adclient.Client, *adclient.RaceClient, and *adldap.Client.
// Pure decoding/encoding helpers ([DecodeTargetList], [DecodeTargetPaths],
// [EncodeTargetList], [SplitPath], [SplitUNC]) operate without network I/O.
package dfs

import "errors"

// ErrMalformed indicates invalid or incomplete DFS LDAP or target-list data.
var ErrMalformed = errors.New("malformed DFS data")
