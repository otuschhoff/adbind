//go:build !windows

package adctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	ctrlC              = 3
	ctrlD              = 4
	asciiBackspace     = 8
	asciiDelete        = 127
	maxJoinInputBytes  = 4096
	joinPollIntervalMS = 50
)

func isJoinTerminal(input io.Reader) bool {
	_, _, ok := joinTerminal(input)
	return ok
}

func joinTerminal(input io.Reader) (*os.File, int32, bool) {
	file, ok := input.(*os.File)
	if !ok || file == nil {
		return nil, 0, false
	}
	fd := file.Fd()
	if fd > math.MaxInt32 || !term.IsTerminal(int(fd)) {
		return nil, 0, false
	}
	return file, int32(fd), true
}

func readJoinInputLine(ctx context.Context, input io.Reader) (string, error) {
	file, fd, ok := joinTerminal(input)
	if !ok {
		return "", errors.New("join input requires an interactive terminal")
	}
	var data []byte
	defer func() { clear(data) }()
	for {
		if err := waitJoinInput(ctx, fd); err != nil {
			return "", err
		}
		unit, err := readJoinInputByte(file)
		if err != nil {
			return "", err
		}
		switch unit {
		case '\n', '\r':
			return string(data), nil
		case ctrlC:
			return "", context.Canceled
		case ctrlD:
			return "", io.EOF
		case asciiBackspace, asciiDelete:
			if len(data) > 0 {
				data[len(data)-1] = 0
				data = data[:len(data)-1]
			}
		default:
			if len(data) == maxJoinInputBytes {
				return "", fmt.Errorf("join input exceeds %d bytes", maxJoinInputBytes)
			}
			data = append(data, unit)
		}
	}
}

func readJoinInputByte(file *os.File) (byte, error) {
	var unit [1]byte
	n, err := file.Read(unit[:])
	if err != nil {
		return 0, fmt.Errorf("read join terminal byte: %w", err)
	}
	if n != 1 {
		return 0, io.EOF
	}
	return unit[0], nil
}

func waitJoinInput(ctx context.Context, fd int32) error {
	if ctx == nil {
		ctx = context.Background()
	}
	poll := [1]unix.PollFd{{Fd: fd, Events: unix.POLLIN}}
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("read join terminal input: %w", err)
		}
		n, err := unix.Poll(poll[:], joinPollIntervalMS)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll join terminal: %w", err)
		}
		if n != 0 {
			return nil
		}
	}
}

func readJoinPassword(ctx context.Context, input io.Reader) (_ string, err error) {
	file, fd, ok := joinTerminal(input)
	if !ok {
		return "", errors.New("password input requires an interactive terminal")
	}
	state, err := term.MakeRaw(int(fd))
	if err != nil {
		return "", fmt.Errorf("disable password echo: %w", err)
	}
	defer func() {
		if restoreErr := term.Restore(int(fd), state); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore join terminal: %w", restoreErr))
		}
	}()
	return readJoinInputLine(ctx, file)
}
