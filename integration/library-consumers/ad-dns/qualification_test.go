package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestQualificationFailurePreservesCauseAndText(t *testing.T) {
	t.Parallel()
	const detail = "closed owner admitted work:"
	withCause := qualificationFailure(detail, context.Canceled)
	if !errors.Is(withCause, context.Canceled) || withCause.Error() != detail+" context canceled" {
		t.Fatalf("unexpected failure with cause: %v", withCause)
	}
	if withoutCause := qualificationFailure(detail, nil); withoutCause.Error() != detail+" <nil>" {
		t.Fatalf("unexpected failure without cause: %v", withoutCause)
	}
}

func TestNativeDNSQualificationMatrix(t *testing.T) {
	report, err := runDNSQualification()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{
		"core.cold", "core.warm", "core.negative", "core.racing", "core.failover",
		"facade.cold", "facade.warm", "facade.refresh", "facade.reload",
		"facade.retire_positive", "facade.retire_negative", "facade.nonrecursive", "facade.admission_shutdown",
	}
	if len(report.Measurements) != len(names) || report.Packets != 418 || report.SetupPackets != 6 ||
		report.Dials != 418 || report.FinalConnections != 0 || report.AdmissionDataSlots != 3 {
		t.Fatalf("incomplete native matrix: %+v", report)
	}
	samples, queries, expectedErrors := 0, 0, 0
	for i, measurement := range report.Measurements {
		if measurement.Name != names[i] {
			t.Fatalf("measurement %d = %q, want %q", i, measurement.Name, names[i])
		}
		if measurement.Passed != measurement.Samples || measurement.UnexpectedFailures != 0 ||
			measurement.PeakAttempts > 4 || measurement.PeakOperations > 4 {
			t.Fatalf("failed/bounds-exceeding measurement: %+v", measurement)
		}
		samples += measurement.Samples
		queries += measurement.SuccessfulQueries
		expectedErrors += measurement.ExpectedErrors
		if measurement.Name == "facade.admission_shutdown" &&
			(measurement.DrainSamples != 8 || measurement.DrainMinNS <= 0 ||
				measurement.PeakAttempts != 3 || measurement.PeakOperations != 3) {
			t.Fatalf("shutdown did not measure the admitted work: %+v", measurement)
		}
	}
	if samples != 108 || queries != 76 || expectedErrors != 60 {
		t.Fatal("wrong exact scenario outcomes", samples, queries, expectedErrors)
	}
}

func TestQualificationTransportRejectsAmbientEndpoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	fixture, err := newQualificationFixture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := fixture.close(); err != nil {
			t.Error(err)
		}
	}()
	for _, check := range []struct{ transport, address string }{
		{"udp", "8.8.8.8:53"}, {"tcp", qualificationServers()[0].String()},
	} {
		conn, err := fixture.dial(ctx, check.transport, check.address)
		if err == nil || conn != nil {
			t.Fatal("fixture permitted ambient endpoint or transport", check, err)
		}
	}
	if counts := fixture.snapshot(); counts.Dials != 0 || counts.Packets != 0 || counts.ActiveConnections != 0 {
		t.Fatal("invalid configuration performed I/O", counts)
	}
}
