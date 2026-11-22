package diagoutput

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

type nativePipe struct{ *os.File }

func (p nativePipe) writeAvailable(text string) error {
	raw, err := p.SyscallConn()
	if err != nil {
		return fmt.Errorf("access diagnostic pipe: %w", err)
	}
	var writeErr error
	// Bypass os.File.Write's poll wait on EAGAIN. This descriptor already
	// has O_NONBLOCK and is private to the current write.
	if err := raw.Control(func(fd uintptr) {
		n, err := unix.Write(int(fd), []byte(text))
		writeErr = err
		if err == nil && n != len(text) {
			writeErr = io.ErrShortWrite
		}
	}); err != nil {
		return fmt.Errorf("access diagnostic pipe: %w", err)
	}
	return writeErr
}

//nolint:ireturn // Share the pipe lifecycle contract with the platform stub.
func openPipe(out io.Writer) (diagnosticPipe, error) {
	f, ok := out.(*os.File)
	if !ok {
		return nil, errUnsupportedPipe
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("access inherited diagnostic descriptor: %w", err)
	}
	var pipe *os.File
	var openErr error
	if err := raw.Control(func(fd uintptr) { pipe, openErr = reopenPipe(int(fd)) }); err != nil {
		return nil, fmt.Errorf("inspect inherited diagnostic descriptor: %w", err)
	}
	if pipe == nil {
		return nil, openErr
	}
	return nativePipe{File: pipe}, nil
}

func reopenPipe(fd int) (*os.File, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return nil, fmt.Errorf("inspect diagnostic output filesystem: %w", err)
	}
	if fs.Type != unix.PIPEFS_MAGIC {
		return nil, errUnsupportedPipe
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, fmt.Errorf("inspect diagnostic pipe flags: %w", err)
	}
	if flags&unix.O_ACCMODE != unix.O_WRONLY || flags&unix.O_DIRECT != 0 {
		return nil, errUnsupportedPipe
	}
	return openPrivatePipe(fd)
}

func openPrivatePipe(fd int) (*os.File, error) {
	// A dup shares O_NONBLOCK with the inherited description. Reopening via
	// procfs creates a separate description without changing the original.
	path := "/proc/self/fd/" + strconv.Itoa(fd)
	// O_PATH pins the procfs target without opening a device or FIFO for I/O.
	pinned, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("pin diagnostic pipe: %w", err)
	}
	if verifyPipeErr := verifyPipe(fd, pinned); verifyPipeErr != nil {
		return nil, errors.Join(verifyPipeErr, unix.Close(pinned))
	}
	pinnedPath := "/proc/self/fd/" + strconv.Itoa(pinned)
	private, err := unix.Open(pinnedPath, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	err = errors.Join(err, unix.Close(pinned))
	if err != nil {
		if private >= 0 {
			err = errors.Join(err, unix.Close(private))
		}
		return nil, fmt.Errorf("reopen diagnostic pipe: %w", err)
	}
	return pollablePipe(fd, private)
}

func verifyPipe(fd, other int) error {
	var original, reopened unix.Stat_t
	if err := errors.Join(unix.Fstat(fd, &original), unix.Fstat(other, &reopened)); err != nil {
		return fmt.Errorf("verify diagnostic pipe: %w", err)
	}
	if original.Dev != reopened.Dev || original.Ino != reopened.Ino || reopened.Mode&unix.S_IFMT != unix.S_IFIFO {
		return errors.New("reopened diagnostic output is not the original pipe")
	}
	return nil
}

func pollablePipe(fd, private int) (*os.File, error) {
	if err := verifyPipe(fd, private); err != nil {
		return nil, errors.Join(err, unix.Close(private))
	}
	const firstNonStandardFD = 3
	if private < firstNonStandardFD {
		// os.File treats EPIPE on descriptors 1 and 2 as a process signal.
		high, err := unix.FcntlInt(uintptr(private), unix.F_DUPFD_CLOEXEC, firstNonStandardFD)
		if joinErr := errors.Join(err, unix.Close(private)); joinErr != nil {
			if high >= 0 {
				joinErr = errors.Join(joinErr, unix.Close(high))
			}
			return nil, fmt.Errorf("move diagnostic pipe above standard descriptors: %w", joinErr)
		}
		private = high
	}
	f := os.NewFile(uintptr(private), "diagnostic report pipe")
	if err := f.SetWriteDeadline(time.Time{}); err != nil {
		return nil, errors.Join(fmt.Errorf("enable diagnostic pipe cancellation: %w", err), f.Close())
	}
	return f, nil
}
