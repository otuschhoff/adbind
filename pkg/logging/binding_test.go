package logging

import "testing"

func TestDefaultBindingRestoresOwnersExactlyOnce(t *testing.T) {
	if _, err := BindDefault(nil); err == nil {
		t.Fatal("nil logger bound")
	}
	first, err := NewLoggerWithOptions(Options{DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewLoggerWithOptions(Options{DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	restoreFirst, err := BindDefault(first)
	if err != nil {
		t.Fatal(err)
	}
	defer restoreFirst()
	restoreSecond, err := BindDefault(second)
	if err != nil {
		t.Fatal(err)
	}
	defer restoreSecond()
	if Default() != second {
		t.Fatal("legacy diagnostics did not reach the bound logger")
	}
	if err := restoreSecond(); err != nil || Default() != first {
		t.Fatal("previous logger not restored", err)
	}
	if err := restoreSecond(); err != nil || Default() != first {
		t.Fatal("duplicate restoration changed the logger", err)
	}
	if err := restoreFirst(); err != nil {
		t.Fatal(err)
	}
}
