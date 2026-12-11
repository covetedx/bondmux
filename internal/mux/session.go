package mux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/covetedx/bondmux/internal/proto"
)

const (
	MaxStreamWindow     = 32 * 1024 * 1024
	InitialPipeWin      = 512 * 1024
	MinPipeWin          = 256 * 1024
	MaxPipeWin          = 4 * 1024 * 1024
	DefaultPingInterval = 4 * time.Second
	DefaultReadTimeout  = 20 * time.Second
	DefaultOpenTimeout  = 25 * time.Second
)

type CloseWriter interface {
	CloseWrite() error
}

type SessionConfig struct {
	PingInterval time.Duration
	ReadTimeout  time.Duration
}

type outFrame struct {
	fType    uint8
	streamID uint32
	body     []byte
}

type chunkKey struct {
	streamID uint32
	seq      uint64
}

type pendingChunk struct {
	streamID uint32
	seq      uint64
	payload  []byte
	sentAt   time.Time
}

type LegStats struct {
	LegName     string  `json:"leg_name"`
	ActivePipes int     `json:"active_pipes"`
	AvgRttMs    float64 `json:"avg_rtt_ms"`
	MinRttMs    float64 `json:"min_rtt_ms"`
	TxBytes     uint64  `json:"tx_bytes"`
	RxBytes     uint64  `json:"rx_bytes"`
}

type legCounter struct {
	txBytes atomic.Uint64
	rxBytes atomic.Uint64
}

type Pipe struct {
	id        uint64
	legName   string
	label     string
	conn      net.Conn
	sess      *Session
	ctrlMu    sync.Mutex
	ctrlCh    chan outFrame
	dataCh    chan outFrame
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}

	inFlightBytes atomic.Int64
	maxInFlight   atomic.Int64
	srttNs        atomic.Int64
	minRttNs      atomic.Int64
	minRttAtNs    atomic.Int64
	rateBits      atomic.Uint64

	pendMu      sync.Mutex
	pending     map[chunkKey]*pendingChunk
	winAckBytes int64
	winBusySec  float64
	busySince   time.Time
	lastAckAt   time.Time
}

func (p *Pipe) getRate() float64 {
	return math.Float64frombits(p.rateBits.Load())
}

func (p *Pipe) setRate(r float64) {
	p.rateBits.Store(math.Float64bits(r))
}

type OpenDialFunc func(targetAddr string) (net.Conn, error)

type Session struct {
	id           [16]byte
	isClient     bool
	dialTarget   OpenDialFunc
	pingInterval time.Duration
	readTimeout  time.Duration

	pipesMu   sync.RWMutex
	pipes     map[uint64]*Pipe
	nextPipe  atomic.Uint64
	schedMu   sync.Mutex
	schedCond *sync.Cond

	streamsMu    sync.RWMutex
	streams      map[uint32]*Stream
	opening      map[uint32]struct{}
	nextStreamID atomic.Uint32

	pipeEventMu sync.Mutex
	pipeEventCh chan struct{}

	legsMu   sync.RWMutex
	legStats map[string]*legCounter

	lastActiveNs atomic.Int64
	closed       atomic.Bool
	closeCh      chan struct{}
}

type Stream struct {
	id       uint32
	sess     *Session
	conn     net.Conn
	isClient bool

	openCh   chan error
	openOnce sync.Once

	sendSeq   uint64
	winMu     sync.Mutex
	winCond   *sync.Cond
	sendAvail int64

	delivMu     sync.Mutex
	delivCond   *sync.Cond
	reorderBuf  map[uint64][]byte
	nextDeliver uint64
	hasFin      bool
	finTotal    uint64

	localFin      atomic.Bool
	finTotalSent  atomic.Uint64
	remoteFin     atomic.Bool
	unackedChunks atomic.Int64
	closed        atomic.Bool
	closeOnce     sync.Once
}

func NewSession(id [16]byte, isClient bool, dialTarget OpenDialFunc) *Session {
	return NewSessionWithConfig(id, isClient, dialTarget, SessionConfig{})
}

func NewSessionWithConfig(id [16]byte, isClient bool, dialTarget OpenDialFunc, cfg SessionConfig) *Session {
	pingInt := cfg.PingInterval
	if pingInt <= 0 {
		pingInt = DefaultPingInterval
	}
	readTo := cfg.ReadTimeout
	if readTo <= 0 {
		readTo = DefaultReadTimeout
	}

	s := &Session{
		id:           id,
		isClient:     isClient,
		dialTarget:   dialTarget,
		pingInterval: pingInt,
		readTimeout:  readTo,
		pipes:        make(map[uint64]*Pipe),
		streams:      make(map[uint32]*Stream),
		opening:      make(map[uint32]struct{}),
		pipeEventCh:  make(chan struct{}),
		legStats:     make(map[string]*legCounter),
		closeCh:      make(chan struct{}),
	}
	s.schedCond = sync.NewCond(&s.schedMu)
	s.lastActiveNs.Store(time.Now().UnixNano())

	go func() {
		t := time.NewTicker(15 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-s.closeCh:
				return
			case <-t.C:
				s.schedCond.Broadcast()
			}
		}
	}()
	return s
}

func (s *Session) notifyPipeEvent() {
	s.pipeEventMu.Lock()
	close(s.pipeEventCh)
	s.pipeEventCh = make(chan struct{})
	s.pipeEventMu.Unlock()
}

func (s *Session) waitPipeEventCh() <-chan struct{} {
	s.pipeEventMu.Lock()
	ch := s.pipeEventCh
	s.pipeEventMu.Unlock()
	return ch
}

func (s *Session) Close() {
	if s.closed.Swap(true) {
		return
	}
	close(s.closeCh)
	s.schedCond.Broadcast()

	s.pipesMu.RLock()
	var plist []*Pipe
	for _, p := range s.pipes {
		plist = append(plist, p)
	}
	s.pipesMu.RUnlock()
	for _, p := range plist {
		p.Close()
	}

	s.streamsMu.RLock()
	var slist []*Stream
	for _, st := range s.streams {
		slist = append(slist, st)
	}
	s.streamsMu.RUnlock()
	for _, st := range slist {
		st.closeLocal(false)
	}
}

func (s *Session) LastActive() time.Time {
	return time.Unix(0, s.lastActiveNs.Load())
}

func (s *Session) getLegCounter(leg string) *legCounter {
	s.legsMu.RLock()
	lc := s.legStats[leg]
	s.legsMu.RUnlock()
	if lc != nil {
		return lc
	}
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	if lc = s.legStats[leg]; lc == nil {
		lc = &legCounter{}
		s.legStats[leg] = lc
	}
	return lc
}

func (s *Session) SnapshotStats() []LegStats {
	s.pipesMu.RLock()
	type agg struct {
		count     int
		rttSum    float64
		minRttSum float64
	}
	byLeg := make(map[string]*agg)
	for _, p := range s.pipes {
		if p.closed.Load() {
			continue
		}
		a := byLeg[p.legName]
		if a == nil {
			a = &agg{}
			byLeg[p.legName] = a
		}
		a.count++
		a.rttSum += float64(p.srttNs.Load()) / 1e6
		a.minRttSum += float64(p.getMinRttNs()) / 1e6
	}
	s.pipesMu.RUnlock()

	s.legsMu.RLock()
	out := make([]LegStats, 0, len(s.legStats))
	for leg, lc := range s.legStats {
		a := byLeg[leg]
		cnt := 0
		avgRtt := 0.0
		minRtt := 0.0
		if a != nil && a.count > 0 {
			cnt = a.count
			avgRtt = a.rttSum / float64(a.count)
			minRtt = a.minRttSum / float64(a.count)
		}
		out = append(out, LegStats{
			LegName:     leg,
			ActivePipes: cnt,
			AvgRttMs:    avgRtt,
			MinRttMs:    minRtt,
			TxBytes:     lc.txBytes.Load(),
			RxBytes:     lc.rxBytes.Load(),
		})
	}
	s.legsMu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].LegName < out[j].LegName
	})
	return out
}

func (s *Session) ActivePipeCount() int {
	s.pipesMu.RLock()
	defer s.pipesMu.RUnlock()
	return len(s.pipes)
}

func (s *Session) ActiveStreamCount() int {
	s.streamsMu.RLock()
	defer s.streamsMu.RUnlock()
	return len(s.streams)
}

func (s *Session) AddPipe(conn net.Conn, legName, label string) *Pipe {
	if s.closed.Load() {
		conn.Close()
		return nil
	}
	pid := s.nextPipe.Add(1)
	p := &Pipe{
		id:        pid,
		legName:   legName,
		label:     label,
		conn:      conn,
		sess:      s,
		ctrlCh:    make(chan outFrame, 1024),
		dataCh:    make(chan outFrame, 64),
		closeCh:   make(chan struct{}),
		pending:   make(map[chunkKey]*pendingChunk),
		lastAckAt: time.Now(),
	}
	p.maxInFlight.Store(InitialPipeWin)
	p.srttNs.Store(int64(50 * time.Millisecond))
	p.minRttNs.Store(0)
	p.setRate(6 * 1024 * 1024)
	_ = s.getLegCounter(legName)

	s.pipesMu.Lock()
	s.pipes[pid] = p
	s.pipesMu.Unlock()

	s.lastActiveNs.Store(time.Now().UnixNano())
	s.schedCond.Broadcast()
	s.notifyPipeEvent()

	go p.writeLoop()
	go p.readLoop()
	go p.pingLoop()
	return p
}

func (p *Pipe) WaitClosed() {
	<-p.closeCh
}

func (p *Pipe) Close() {
	p.closeOnce.Do(func() {

		p.pendMu.Lock()
		p.closed.Store(true)
		close(p.closeCh)
		var lost []*pendingChunk
		for k, pc := range p.pending {
			lost = append(lost, pc)
			delete(p.pending, k)
		}
		p.pendMu.Unlock()

		_ = p.conn.Close()

		p.sess.pipesMu.Lock()
		delete(p.sess.pipes, p.id)
		p.sess.pipesMu.Unlock()

		p.inFlightBytes.Store(0)
		p.sess.schedCond.Broadcast()
		p.sess.notifyPipeEvent()

		var rescuedCtrl []outFrame
		p.ctrlMu.Lock()
		for {
			select {
			case cf := <-p.ctrlCh:
				switch cf.fType {
				case proto.FrameFin, proto.FrameWinUpdate, proto.FrameRst,
					proto.FrameOpen, proto.FrameOpenOK, proto.FrameOpenErr:
					rescuedCtrl = append(rescuedCtrl, cf)
				}
			default:
				goto doneDrainCtrl
			}
		}
	doneDrainCtrl:
		p.ctrlMu.Unlock()

		p.sess.streamsMu.RLock()
		for _, st := range p.sess.streams {
			if st.localFin.Load() && !st.closed.Load() {
				var fb [8]byte
				binary.BigEndian.PutUint64(fb[:], st.finTotalSent.Load())
				rescuedCtrl = append(rescuedCtrl, outFrame{fType: proto.FrameFin, streamID: st.id, body: fb[:]})
			}
		}
		p.sess.streamsMu.RUnlock()

		if !p.sess.closed.Load() && (len(lost) > 0 || len(rescuedCtrl) > 0) {
			go func(items []*pendingChunk, ctrls []outFrame) {
				for _, pc := range items {
					st := p.sess.getStream(pc.streamID)
					if st == nil || st.closed.Load() {
						continue
					}
					if err := p.sess.dispatchChunk(pc.streamID, pc.seq, pc.payload); err != nil {
						st.closeLocal(true)
					}
				}
				for _, cf := range ctrls {
					if err := p.sess.sendCtrlAny(cf); err != nil && cf.streamID != 0 {
						if st := p.sess.getStream(cf.streamID); st != nil {
							st.closeLocal(false)
						}
					}
				}
			}(lost, rescuedCtrl)
		}
	})
}

func (p *Pipe) enqueueCtrl(f outFrame) bool {
	p.ctrlMu.Lock()
	if p.closed.Load() {
		p.ctrlMu.Unlock()
		return false
	}
	select {
	case p.ctrlCh <- f:
		p.ctrlMu.Unlock()
		return true
	default:
		p.ctrlMu.Unlock()
	}

	select {
	case <-p.closeCh:
		return false
	case p.ctrlCh <- f:
		if p.closed.Load() {
			return false
		}
		return true
	}
}

func (p *Pipe) writeLoop() {
	defer p.Close()
	lc := p.sess.getLegCounter(p.legName)
	lastDl := time.Time{}
	setDl := func() {
		now := time.Now()
		if now.Sub(lastDl) >= 2*time.Second {
			_ = p.conn.SetWriteDeadline(now.Add(25 * time.Second))
			lastDl = now
		}
	}
	for {

		select {
		case <-p.closeCh:
			return
		case cf := <-p.ctrlCh:
			setDl()
			if err := proto.WriteFrame(p.conn, cf.fType, cf.streamID, cf.body); err != nil {
				return
			}
			continue
		default:
		}

		select {
		case <-p.closeCh:
			return
		case cf := <-p.ctrlCh:
			setDl()
			if err := proto.WriteFrame(p.conn, cf.fType, cf.streamID, cf.body); err != nil {
				return
			}
		case df := <-p.dataCh:
			setDl()
			if err := proto.WriteFrame(p.conn, df.fType, df.streamID, df.body); err != nil {
				return
			}
			if len(df.body) > 8 {
				lc.txBytes.Add(uint64(len(df.body) - 8))
			}
		}
	}
}

func (p *Pipe) pingLoop() {
	t := time.NewTicker(p.sess.pingInterval)
	defer t.Stop()
	for {
		select {
		case <-p.closeCh:
			return
		case <-t.C:
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
			p.enqueueCtrl(outFrame{fType: proto.FramePing, streamID: 0, body: b[:]})
		}
	}
}

func (p *Pipe) updateRtt(sampleNs int64) {
	if sampleNs <= 0 || sampleNs > int64(15*time.Second) {
		return
	}
	old := p.srttNs.Load()
	if old <= 0 {
		p.srttNs.Store(sampleNs)
	} else {
		p.srttNs.Store((old*7 + sampleNs) / 8)
	}

	nowNs := time.Now().UnixNano()
	curMin := p.minRttNs.Load()
	minAt := p.minRttAtNs.Load()
	if curMin <= 0 || sampleNs < curMin || (nowNs-minAt) > int64(30*time.Second) {
		p.minRttNs.Store(sampleNs)
		p.minRttAtNs.Store(nowNs)
	}
}

func (p *Pipe) getMinRttNs() int64 {
	m := p.minRttNs.Load()
	if m <= 0 {
		return p.srttNs.Load()
	}
	return m
}

func (p *Pipe) onAckReceived(streamID uint32, seq uint64, ackedLen uint32) {
	now := time.Now()
	p.pendMu.Lock()
	key := chunkKey{streamID: streamID, seq: seq}
	pc, existed := p.pending[key]
	if existed {
		delete(p.pending, key)
		p.updateRtt(now.Sub(pc.sentAt).Nanoseconds())
	}

	if !p.busySince.IsZero() {
		p.winBusySec += now.Sub(p.busySince).Seconds()
		if len(p.pending) == 0 {
			p.busySince = time.Time{}
		} else {
			p.busySince = now
		}
	}
	p.lastAckAt = now
	p.winAckBytes += int64(ackedLen)

	if p.winBusySec >= 0.20 || (p.winAckBytes >= 256*1024 && p.winBusySec >= 0.05) {
		busySec := p.winBusySec
		if busySec < 0.01 {
			busySec = 0.01
		}
		instRate := float64(p.winAckBytes) / busySec
		curRate := p.getRate()
		newRate := curRate*0.55 + instRate*0.45
		if newRate < 512*1024 {
			newRate = 512 * 1024
		}
		p.setRate(newRate)
		p.winAckBytes = 0
		p.winBusySec = 0

		minRttSec := float64(p.getMinRttNs()) / 1e9
		if minRttSec < 0.015 {
			minRttSec = 0.015
		} else if minRttSec > 0.500 {
			minRttSec = 0.500
		}
		srttSec := float64(p.srttNs.Load()) / 1e9

		gain := 2.8
		cushion := int64(192 * 1024)
		bloated := srttSec > minRttSec*1.9+0.045
		if srttSec > minRttSec*2.6+0.090 {
			gain = 1.2
			cushion = 0
		} else if bloated {
			gain = 1.7
			cushion = 64 * 1024
		}

		effRate := newRate
		if !bloated && instRate > effRate {
			capInst := effRate * 1.6
			if instRate < capInst {
				effRate = instRate
			} else {
				effRate = capInst
			}
		}

		targetWin := int64(effRate*minRttSec*gain) + cushion
		if targetWin < MinPipeWin {
			targetWin = MinPipeWin
		} else if targetWin > MaxPipeWin {
			targetWin = MaxPipeWin
		}
		p.maxInFlight.Store(targetWin)
	}
	p.pendMu.Unlock()

	if existed {
		newInFlight := p.inFlightBytes.Add(-int64(len(pc.payload)))
		if newInFlight < 0 {
			p.inFlightBytes.Store(0)
		}
		if st := p.sess.getStream(streamID); st != nil {
			if st.unackedChunks.Add(-1) <= 0 {
				st.maybeCloseIfBothFin()
			}
		}
	}
	p.sess.schedCond.Broadcast()
}

func (p *Pipe) readLoop() {
	defer p.Close()
	lc := p.sess.getLegCounter(p.legName)
	for {

		_ = p.conn.SetReadDeadline(time.Now().Add(p.sess.readTimeout))
		fType, streamID, body, err := proto.ReadFrame(p.conn)
		if err != nil {
			return
		}
		p.sess.lastActiveNs.Store(time.Now().UnixNano())

		switch fType {
		case proto.FramePing:
			p.enqueueCtrl(outFrame{fType: proto.FramePong, streamID: 0, body: body})

		case proto.FramePong:
			if len(body) >= 8 {
				sentNs := int64(binary.BigEndian.Uint64(body[:8]))
				p.updateRtt(time.Now().UnixNano() - sentNs)
			}

		case proto.FrameAck:
			if len(body) >= 12 {
				seq := binary.BigEndian.Uint64(body[0:8])
				clen := binary.BigEndian.Uint32(body[8:12])
				p.onAckReceived(streamID, seq, clen)
			}

		case proto.FrameData:
			if len(body) < 8 {
				continue
			}
			seq := binary.BigEndian.Uint64(body[0:8])
			payload := body[8:]
			lc.rxBytes.Add(uint64(len(payload)))

			var ackBody [12]byte
			binary.BigEndian.PutUint64(ackBody[0:8], seq)
			binary.BigEndian.PutUint32(ackBody[8:12], uint32(len(payload)))
			p.enqueueCtrl(outFrame{fType: proto.FrameAck, streamID: streamID, body: ackBody[:]})

			if st := p.sess.getStream(streamID); st != nil {
				st.onDataChunk(seq, payload)
			}

		case proto.FrameWinUpdate:
			if len(body) >= 4 {
				delta := binary.BigEndian.Uint32(body[0:4])
				if st := p.sess.getStream(streamID); st != nil {
					st.onWinUpdate(int64(delta))
				}
			}

		case proto.FrameFin:
			if len(body) >= 8 {
				total := binary.BigEndian.Uint64(body[0:8])
				if st := p.sess.getStream(streamID); st != nil {
					st.onFin(total)
				}
			}

		case proto.FrameRst:
			if st := p.sess.getStream(streamID); st != nil {
				st.closeLocal(false)
			}

		case proto.FrameOpen:
			if !p.sess.isClient && p.sess.dialTarget != nil {
				target := string(body)
				go p.sess.handleServerOpen(streamID, target)
			}

		case proto.FrameOpenOK:
			if st := p.sess.getStream(streamID); st != nil {
				st.signalOpen(nil)
			}

		case proto.FrameOpenErr:
			if st := p.sess.getStream(streamID); st != nil {
				st.signalOpen(errors.New(string(body)))
			}
		}
	}
}

func (s *Session) pickBestCtrlPipe() *Pipe {
	s.pipesMu.RLock()
	defer s.pipesMu.RUnlock()
	var best *Pipe
	bestRtt := int64(math.MaxInt64)
	for _, p := range s.pipes {
		if p.closed.Load() {
			continue
		}
		r := p.srttNs.Load()
		if r < bestRtt {
			bestRtt = r
			best = p
		}
	}
	return best
}

func (s *Session) sendCtrlAny(f outFrame) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		if s.closed.Load() {
			return errors.New("session closed")
		}
		p := s.pickBestCtrlPipe()
		if p != nil {
			if p.enqueueCtrl(f) {
				return nil
			}
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("no active pipes available")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *Session) dispatchChunk(streamID uint32, seq uint64, payload []byte) error {
	frameBody := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint64(frameBody[0:8], seq)
	copy(frameBody[8:], payload)

	waitDeadline := time.Now().Add(25 * time.Second)

	s.schedMu.Lock()
	for {
		if s.closed.Load() {
			s.schedMu.Unlock()
			return errors.New("session closed")
		}
		if st := s.getStream(streamID); st == nil || st.closed.Load() {
			s.schedMu.Unlock()
			return errors.New("stream closed")
		}

		var chosen *Pipe
		bestScore := math.MaxFloat64
		aliveCount := 0

		s.pipesMu.RLock()
		for _, p := range s.pipes {
			if p.closed.Load() {
				continue
			}
			aliveCount++
			inf := p.inFlightBytes.Load()
			maxInf := p.maxInFlight.Load()
			if inf >= maxInf || len(p.dataCh) >= cap(p.dataCh)-2 {
				continue
			}
			rate := p.getRate()
			if rate < 512*1024 {
				rate = 512 * 1024
			}
			minRttSec := float64(p.getMinRttNs()) / 1e9
			srttSec := float64(p.srttNs.Load()) / 1e9

			var estArrival float64
			if inf == 0 && srttSec <= minRttSec*2.2+0.060 {
				estArrival = minRttSec * 0.5
			} else {
				qDrain := float64(inf+int64(len(payload))) / rate
				extraQueue := (srttSec - minRttSec) - qDrain
				if extraQueue < 0 {
					extraQueue = 0
				}
				estArrival = qDrain + (minRttSec * 0.5) + (extraQueue * 0.5)
			}
			if estArrival < bestScore {
				bestScore = estArrival
				chosen = p
			}
		}
		s.pipesMu.RUnlock()

		if chosen != nil {
			now := time.Now()
			chosen.pendMu.Lock()
			if chosen.closed.Load() {
				chosen.pendMu.Unlock()
				continue
			}
			if chosen.busySince.IsZero() {
				chosen.busySince = now
			}
			chosen.pending[chunkKey{streamID: streamID, seq: seq}] = &pendingChunk{
				streamID: streamID,
				seq:      seq,
				payload:  payload,
				sentAt:   now,
			}
			chosen.inFlightBytes.Add(int64(len(payload)))
			chosen.pendMu.Unlock()
			s.schedMu.Unlock()

			select {
			case <-chosen.closeCh:
				return nil
			default:
			}
			select {
			case chosen.dataCh <- outFrame{fType: proto.FrameData, streamID: streamID, body: frameBody}:
				return nil
			case <-chosen.closeCh:
				return nil
			}
		}

		if aliveCount == 0 && time.Now().After(waitDeadline) {
			s.schedMu.Unlock()
			return errors.New("all bonding pipes offline")
		}
		s.schedCond.Wait()
	}
}

func (s *Session) getStream(id uint32) *Stream {
	s.streamsMu.RLock()
	st := s.streams[id]
	s.streamsMu.RUnlock()
	return st
}

func (s *Session) newStreamObj(id uint32, conn net.Conn) *Stream {
	st := &Stream{
		id:         id,
		sess:       s,
		conn:       conn,
		isClient:   s.isClient,
		openCh:     make(chan error, 1),
		sendAvail:  MaxStreamWindow,
		reorderBuf: make(map[uint64][]byte),
	}
	st.winCond = sync.NewCond(&st.winMu)
	st.delivCond = sync.NewCond(&st.delivMu)
	return st
}

func (s *Session) OpenClientStream(localConn net.Conn, targetAddr string) error {
	if err := s.OpenClientStreamWithHook(localConn, targetAddr, nil); err != nil {
		if localConn != nil {
			_ = localConn.Close()
		}
		return err
	}
	return nil
}

func (s *Session) OpenClientStreamWithHook(localConn net.Conn, targetAddr string, onOpen func() error) error {
	sid := s.nextStreamID.Add(1)
	st := s.newStreamObj(sid, localConn)

	s.streamsMu.Lock()
	s.streams[sid] = st
	s.streamsMu.Unlock()

	openFrame := outFrame{fType: proto.FrameOpen, streamID: sid, body: []byte(targetAddr)}
	if err := s.sendCtrlAny(openFrame); err != nil {
		st.closeLocalWithConn(false, false)
		return err
	}

	openTimeout := DefaultOpenTimeout
	if minRequired := s.readTimeout + 5*time.Second; minRequired > openTimeout {
		openTimeout = minRequired
	}
	overallTimeout := time.NewTimer(openTimeout)
	defer overallTimeout.Stop()

	retryInterval := 4 * time.Second
	if half := s.readTimeout / 2; half > 0 && half < retryInterval {
		retryInterval = half
	}
	retryTick := time.NewTicker(retryInterval)
	defer retryTick.Stop()

waitLoop:
	for {
		pipeEv := s.waitPipeEventCh()
		select {
		case err := <-st.openCh:
			if err != nil {
				st.closeLocalWithConn(false, false)
				return err
			}
			break waitLoop
		case <-pipeEv:

			_ = s.sendCtrlAny(openFrame)
		case <-retryTick.C:
			_ = s.sendCtrlAny(openFrame)
		case <-overallTimeout.C:
			st.closeLocalWithConn(true, false)
			return fmt.Errorf("timeout opening stream to %s", targetAddr)
		case <-s.closeCh:
			st.closeLocalWithConn(false, false)
			return errors.New("session closed")
		}
	}

	if onOpen != nil {
		if err := onOpen(); err != nil {
			st.closeLocalWithConn(true, false)
			return err
		}
	}

	st.startPumps()
	return nil
}

func (s *Session) handleServerOpen(streamID uint32, targetAddr string) {
	s.streamsMu.Lock()
	if _, exists := s.streams[streamID]; exists {
		s.streamsMu.Unlock()
		_ = s.sendCtrlAny(outFrame{fType: proto.FrameOpenOK, streamID: streamID, body: nil})
		return
	}
	if _, inProgress := s.opening[streamID]; inProgress {
		s.streamsMu.Unlock()
		return
	}
	s.opening[streamID] = struct{}{}
	s.streamsMu.Unlock()

	defer func() {
		s.streamsMu.Lock()
		delete(s.opening, streamID)
		s.streamsMu.Unlock()
	}()

	targetConn, err := s.dialTarget(targetAddr)
	if err != nil {
		_ = s.sendCtrlAny(outFrame{fType: proto.FrameOpenErr, streamID: streamID, body: []byte(err.Error())})
		return
	}
	if tc, ok := targetConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	st := s.newStreamObj(streamID, targetConn)
	s.streamsMu.Lock()
	s.streams[streamID] = st
	s.streamsMu.Unlock()

	if err := s.sendCtrlAny(outFrame{fType: proto.FrameOpenOK, streamID: streamID, body: nil}); err != nil {
		st.closeLocal(false)
		return
	}
	st.startPumps()
}

func (st *Stream) signalOpen(err error) {
	st.openOnce.Do(func() {
		st.openCh <- err
	})
}

func (st *Stream) startPumps() {
	go st.deliverLoop()
	go st.readSocketLoop()
}

func (st *Stream) maybeCloseIfBothFin() {
	if st.localFin.Load() && st.remoteFin.Load() && st.unackedChunks.Load() <= 0 {
		st.closeLocal(false)
	}
}

func (st *Stream) closeLocal(sendRst bool) {
	st.closeLocalWithConn(sendRst, true)
}

func (st *Stream) closeLocalWithConn(sendRst bool, closeConn bool) {
	st.closeOnce.Do(func() {
		st.closed.Store(true)
		st.sess.streamsMu.Lock()
		delete(st.sess.streams, st.id)
		st.sess.streamsMu.Unlock()

		if closeConn && st.conn != nil {
			_ = st.conn.Close()
		}
		st.winCond.Broadcast()
		st.delivCond.Broadcast()
		st.sess.schedCond.Broadcast()

		if sendRst {
			_ = st.sess.sendCtrlAny(outFrame{fType: proto.FrameRst, streamID: st.id, body: nil})
		}
	})
}

func (st *Stream) onWinUpdate(delta int64) {
	st.winMu.Lock()
	st.sendAvail += delta
	st.winMu.Unlock()
	st.winCond.Broadcast()
}

func (st *Stream) onDataChunk(seq uint64, payload []byte) {
	if st.closed.Load() {
		return
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)

	st.delivMu.Lock()
	if seq >= st.nextDeliver {
		if _, dup := st.reorderBuf[seq]; !dup {
			st.reorderBuf[seq] = cp
		}
	}
	st.delivMu.Unlock()
	st.delivCond.Signal()
}

func (st *Stream) onFin(totalChunks uint64) {
	st.delivMu.Lock()
	st.hasFin = true
	st.finTotal = totalChunks
	st.delivMu.Unlock()
	st.delivCond.Signal()
}

func (st *Stream) deliverLoop() {
	var unackedWin uint32
	for {
		st.delivMu.Lock()
		for !st.closed.Load() {
			if _, ok := st.reorderBuf[st.nextDeliver]; ok {
				break
			}
			if st.hasFin && st.nextDeliver >= st.finTotal {
				break
			}
			st.delivCond.Wait()
		}

		if st.closed.Load() {
			st.delivMu.Unlock()
			return
		}

		chunk, hasChunk := st.reorderBuf[st.nextDeliver]
		if hasChunk {
			delete(st.reorderBuf, st.nextDeliver)
			st.nextDeliver++
			st.delivMu.Unlock()

			if _, err := st.conn.Write(chunk); err != nil {
				st.closeLocal(true)
				return
			}

			unackedWin += uint32(len(chunk))
			if unackedWin >= 256*1024 {
				var wb [4]byte
				binary.BigEndian.PutUint32(wb[:], unackedWin)
				if err := st.sess.sendCtrlAny(outFrame{fType: proto.FrameWinUpdate, streamID: st.id, body: wb[:]}); err == nil {
					unackedWin = 0
				}
			}
			continue
		}

		if st.hasFin && st.nextDeliver >= st.finTotal {
			st.delivMu.Unlock()
			st.remoteFin.Store(true)
			if cw, ok := st.conn.(CloseWriter); ok {
				_ = cw.CloseWrite()
				st.maybeCloseIfBothFin()
			} else {
				st.closeLocal(false)
			}
			return
		}
		st.delivMu.Unlock()
	}
}

func (st *Stream) readSocketLoop() {
	buf := make([]byte, proto.ChunkSize)
	for {
		n, err := st.conn.Read(buf)
		if n > 0 {
			st.winMu.Lock()
			for !st.closed.Load() && st.sendAvail < int64(n) {
				st.winCond.Wait()
			}
			if st.closed.Load() {
				st.winMu.Unlock()
				return
			}
			st.sendAvail -= int64(n)
			st.winMu.Unlock()

			payload := make([]byte, n)
			copy(payload, buf[:n])
			seq := st.sendSeq
			st.sendSeq++
			st.unackedChunks.Add(1)

			if derr := st.sess.dispatchChunk(st.id, seq, payload); derr != nil {
				st.closeLocal(true)
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				var fb [8]byte
				binary.BigEndian.PutUint64(fb[:], st.sendSeq)
				st.finTotalSent.Store(st.sendSeq)
				st.localFin.Store(true)
				_ = st.sess.sendCtrlAny(outFrame{fType: proto.FrameFin, streamID: st.id, body: fb[:]})
				st.maybeCloseIfBothFin()
			} else if !st.closed.Load() {
				st.closeLocal(true)
			}
			return
		}
	}
}
