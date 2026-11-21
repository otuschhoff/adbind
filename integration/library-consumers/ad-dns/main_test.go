package main

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestFirstIPv4Answer(t *testing.T) {
	t.Parallel()
	want := [4]byte{198, 51, 100, 1}
	for _, tt := range []struct {
		name    string
		answers []dnsmessage.Resource
		wantErr bool
	}{
		{name: "missing", wantErr: true},
		{name: "wrong type", answers: []dnsmessage.Resource{{Body: &dnsmessage.AAAAResource{}}}, wantErr: true},
		{name: "typed nil", answers: []dnsmessage.Resource{{Body: (*dnsmessage.AResource)(nil)}}, wantErr: true},
		{name: "IPv4", answers: []dnsmessage.Resource{{Body: &dnsmessage.AResource{A: want}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := firstIPv4Answer(tt.answers)
			if (err != nil) != tt.wantErr || (!tt.wantErr && got != want) {
				t.Fatalf("firstIPv4Answer = %v, %v; want error: %v", got, err, tt.wantErr)
			}
		})
	}
}
