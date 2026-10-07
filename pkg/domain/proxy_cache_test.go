package domain

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func TestProxyCacheGenerationFencesPoolTopologyAndStop(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	initial := d.ProxyReadCacheGeneration()
	d.dcClients["dc.test"] = &ldapclient.ADClient{}
	added := d.ProxyReadCacheGeneration()
	if added == initial {
		t.Fatal("new authenticated pool was not fenced")
	}
	d.dcClients["dc.test"] = &ldapclient.ADClient{}
	replaced := d.ProxyReadCacheGeneration()
	if replaced == added {
		t.Fatal("connection replacement was not fenced")
	}
	d.ldapTopologyGeneration++
	if d.ProxyReadCacheGeneration() == replaced {
		t.Fatal("policy/topology generation was not fenced")
	}
	beforeStop := d.ProxyReadCacheGeneration()
	close(d.stopCh)
	if d.ProxyReadCacheGeneration() == beforeStop {
		t.Fatal("stopped domain reused cache generation")
	}
}
