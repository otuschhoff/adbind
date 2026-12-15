package main

import (
	"context"

	"github.com/otuschhoff/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

var (
	_ func(context.Context, ldapclient.Config) (*ldapclient.ADClient, error) = ldapclient.NewADClientContext
	_ func() *dcrouter.Router                                                = dcrouter.NewRouter
	_ func(krb5.ClientCacheOptions) (krb5.ClientCache, error)                = krb5.NewMemoryClientCacheWithOptions
	_ func(*ldapclient.ADClient) *ldap.Conn                                  = (*ldapclient.ADClient).LDAPConn
)

func main() {}
