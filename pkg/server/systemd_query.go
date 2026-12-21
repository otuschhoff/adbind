//go:build !windows

package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// QueryActivation describes one named systemd query-listener descriptor and whether it is required.
type QueryActivation struct {
	Path     string
	Required bool
}

const (
	maxQueryActivationDescriptors = 256
	systemdListenFDStart          = 3
	envListenPID                  = "LISTEN_PID"
	envListenFDS                  = "LISTEN_FDS"
	envListenFDNames              = "LISTEN_FDNAMES"
)

// SystemdQueryListeners consumes this process's named activation set. The
// single unnamed descriptor exception is only for the historical listener.
func SystemdQueryListeners(expected map[string]QueryActivation, allowLegacyUnnamed bool) (map[string]net.Listener, error) {
	return SystemdQueryListenersWithGuard(expected, allowLegacyUnnamed, nil)
}

// SystemdQueryListenersWithGuard validates inherited FD presence before the
// ownership guard opens files. Listener conversion occurs only after the guard.
func SystemdQueryListenersWithGuard(expected map[string]QueryActivation, allowLegacyUnnamed bool, guard func() error) (map[string]net.Listener, error) {
	pidText, countText := os.Getenv(envListenPID), os.Getenv(envListenFDS)
	if pidText == "" && countText == "" {
		return queryListenersWithoutActivation(expected, guard)
	}
	pid, parseErr := strconv.Atoi(pidText)
	if parseErr != nil || pid < 1 {
		return nil, errors.New("invalid systemd LISTEN_PID")
	}
	if pid != os.Getpid() {
		return queryListenersWithoutActivation(expected, guard)
	}
	count, parseErr := strconv.Atoi(countText)
	if parseErr != nil || count < 1 || count > maxQueryActivationDescriptors {
		return nil, errors.New("invalid systemd LISTEN_FDS (requires 1 through 256)")
	}
	listeners := make(map[string]net.Listener, count)
	if err := consumeQueryActivation(count, expected, allowLegacyUnnamed, guard, listeners); err != nil {
		return nil, err
	}
	return listeners, nil
}

func queryListenersWithoutActivation(expected map[string]QueryActivation, guard func() error) (map[string]net.Listener, error) {
	if err := acquireActivationGuard(guard); err != nil {
		return nil, err
	}
	listeners := make(map[string]net.Listener)
	return listeners, checkRequiredActivation(expected, listeners)
}

func checkRequiredActivation(expected map[string]QueryActivation, listeners map[string]net.Listener) error {
	for name, activation := range expected {
		if activation.Required && listeners[name] == nil {
			return fmt.Errorf("missing required query activation descriptor %q", name)
		}
	}
	return nil
}

func consumeQueryActivation(
	count int,
	expected map[string]QueryActivation,
	allowLegacyUnnamed bool,
	guard func() error,
	listeners map[string]net.Listener,
) (err error) {
	files := make([]*os.File, count)
	for index := range files {
		files[index] = os.NewFile(uintptr(systemdListenFDStart+index), "query-activation")
	}
	defer func() {
		err = closeActivationFiles(files, err)
		if err != nil {
			for _, listener := range listeners {
				err = errors.Join(err, listener.Close())
			}
		}
	}()
	if validateErr := validateActivationFiles(files); validateErr != nil {
		return validateErr
	}
	if guardErr := acquireActivationGuard(guard); guardErr != nil {
		return guardErr
	}
	names, namesErr := queryActivationNames(count, expected, allowLegacyUnnamed)
	if namesErr != nil {
		return namesErr
	}
	if adoptErr := adoptActivatedListeners(files, names, expected, listeners); adoptErr != nil {
		return adoptErr
	}
	return checkRequiredActivation(expected, listeners)
}

func validateActivationFiles(files []*os.File) error {
	for _, file := range files {
		if file == nil {
			return errors.New("invalid systemd query descriptor")
		}
		if _, err := file.Stat(); err != nil {
			return fmt.Errorf("stat systemd query descriptor: %w", err)
		}
	}
	return nil
}

func queryActivationNames(count int, expected map[string]QueryActivation, allowLegacyUnnamed bool) ([]string, error) {
	names := strings.Split(os.Getenv(envListenFDNames), ":")
	if len(names) == 1 && names[0] == "" && allowLegacyUnnamed && count == 1 && len(expected) == 1 {
		for name := range expected {
			names[0] = name
		}
	}
	if len(names) != count {
		return nil, errors.New("systemd query descriptor/name count mismatch")
	}
	return names, nil
}

func unsetSystemdListenEnv() error {
	var err error
	for _, name := range []string{envListenPID, envListenFDS, envListenFDNames} {
		err = errors.Join(err, os.Unsetenv(name))
	}
	return err
}

func closeActivationFiles(files []*os.File, err error) error {
	for _, file := range files {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	return errors.Join(err, unsetSystemdListenEnv())
}

func adoptActivatedListeners(files []*os.File, names []string, expected map[string]QueryActivation, listeners map[string]net.Listener) error {
	seen := make(map[string]bool, len(names))
	descriptorInfo := make([]os.FileInfo, 0, len(names))
	for index, name := range names {
		activation, ok := expected[name]
		if name == "" || !ok || seen[name] {
			return fmt.Errorf("unmatched or duplicate systemd query descriptor %q", name)
		}
		seen[name] = true
		if files[index] == nil {
			return errors.New("invalid systemd query descriptor")
		}
		info, err := files[index].Stat()
		if err != nil {
			return fmt.Errorf("stat systemd query descriptor %q: %w", name, err)
		}
		if sameActivationSocket(descriptorInfo, info) {
			return errors.New("duplicate systemd query socket descriptor")
		}
		descriptorInfo = append(descriptorInfo, info)
		if err := adoptActivatedListener(files[index], name, activation.Path, listeners); err != nil {
			return err
		}
	}
	return nil
}

func adoptActivatedListener(file *os.File, name, path string, listeners map[string]net.Listener) error {
	if err := validateActivatedStream(int(file.Fd())); err != nil {
		return err
	}
	listener, err := net.FileListener(file)
	if err != nil {
		return fmt.Errorf("open systemd query listener %q: %w", name, err)
	}
	listeners[name] = listener
	unix, ok := listener.(*net.UnixListener)
	addr := listener.Addr()
	if !ok || addr == nil || addr.Network() != "unix" || addr.String() != path {
		return fmt.Errorf("systemd query descriptor %q type/address mismatch", name)
	}
	unix.SetUnlinkOnClose(false)
	return nil
}

func acquireActivationGuard(guard func() error) error {
	if guard == nil {
		return nil
	}
	return guard()
}

func sameActivationSocket(previous []os.FileInfo, info os.FileInfo) bool {
	for _, socket := range previous {
		if os.SameFile(socket, info) {
			return true
		}
	}
	return false
}
