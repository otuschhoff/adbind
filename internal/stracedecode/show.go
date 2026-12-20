package stracedecode

import (
	"iter"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

type showSelection struct {
	packets           rangeFilter[int]
	commands          map[uint32]bool
	waitForFirstWrite bool
	filterText        bool
}

type showPacket struct {
	stracePacket
	number      int
	cmd         uint32
	cmdName     string
	expectedLen int // Nonzero only for an incomplete-write warning.
}

func (p showPacket) isWarning() bool { return p.expectedLen != 0 }

type showCursor struct {
	foundWrite   bool
	lastWriteELF bool
	cmd          uint32
	cmdName      string
	number       int
}

// scan can be repeated to count and then render without buffering the report.
func (s showSelection) scan(
	meta traceMetadata,
	packets []stracePacket,
	render bool,
) iter.Seq[showPacket] {
	return func(yield func(showPacket) bool) { s.walk(meta, packets, render, yield) }
}

func (s showSelection) walk(meta traceMetadata, packets []stracePacket, render bool, yield func(showPacket) bool) {
	var cursor showCursor
	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		if s.skipEarlyRead(pkt) {
			continue
		}
		data, last, expected := showFrame(packets, i)
		if expected != 0 {
			if render && !yieldShowWarning(yield, pkt, i+1, expected, data) {
				return
			}
			// Do not consume the following fragments on failed write assembly.
			continue
		}
		i = last
		pkt.data = data
		if !cursor.accept(meta, packets, &i, &pkt, s.waitForFirstWrite, render) || !s.selectPacket(&cursor) {
			continue
		}
		if !yield(showPacket{
			stracePacket: pkt, number: cursor.number, cmd: cursor.cmd, cmdName: cursor.cmdName,
		}) {
			return
		}
	}
}

func yieldShowWarning(yield func(showPacket) bool, pkt stracePacket, number, expected int, data []byte) bool {
	if isTextLikeData(pkt.data) {
		return true
	}
	pkt.data = data
	return yield(showPacket{stracePacket: pkt, number: number, expectedLen: expected})
}

func (s showSelection) skipEarlyRead(pkt stracePacket) bool {
	if pkt.op != dirRead {
		return false
	}
	return isELFMagic(pkt.data) || (s.filterText && isTextLikeData(pkt.data) && !isValidWinbindResponse(pkt.data))
}

func (s showSelection) selectPacket(c *showCursor) bool {
	if len(s.commands) > 0 && !s.commands[c.cmd] {
		return false
	}
	// Number packets after command filtering, but before packet filtering.
	c.number++
	return s.packets.allows(c.number)
}

// showFrame returns the frame bytes, last fragment index and incomplete write length (or zero).
func showFrame(packets []stracePacket, i int) ([]byte, int, int) {
	pkt := packets[i]
	declared, ok := packetDeclaredLength(pkt.data)
	if !ok || int(declared) <= len(pkt.data) {
		return pkt.data, i, 0
	}
	data, last := appendFollowingPackets(packets, i, int(declared))
	if pkt.op == dirWrite && len(data) != int(declared) {
		return data, i, int(declared)
	}
	return data, last, 0
}

func (c *showCursor) accept(
	meta traceMetadata,
	packets []stracePacket,
	i *int,
	pkt *stracePacket,
	waitForFirstWrite bool,
	render bool,
) bool {
	if pkt.op != dirWrite {
		if c.lastWriteELF {
			c.lastWriteELF = false
			return false
		}
		return (!waitForFirstWrite || c.foundWrite) && !isEmptyRead(pkt.data)
	}
	c.foundWrite = true
	c.lastWriteELF = isELFMagic(pkt.data)
	if c.lastWriteELF {
		return false
	}
	req, err := protocol.ParseRequest(pkt.data)
	if err != nil {
		return false
	}
	if data, last := appendRequestSideband(meta, packets, *i, pkt.data, req); last > *i {
		pkt.data = data
		*i = last
	}
	c.cmd = req.Cmd
	if render {
		c.cmdName = commandNameForRequest(meta, req, pkt.data)
	}
	return true
}
