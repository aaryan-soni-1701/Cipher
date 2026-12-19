package transfer

import (
	"math/rand/v2"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// faultProxy relays UDP between one QUIC client and a server, and can drop,
// delay, or blackhole packets to simulate a bad Wi-Fi link or a drop-out.
// Point the client at proxy.Addr() instead of the server.
type faultProxy struct {
	front     *net.UDPConn // the client talks to this
	back      *net.UDPConn // connected to the server
	client    atomic.Pointer[net.UDPAddr]
	dropRate  float64       // 0..1, per packet, each direction
	delay     time.Duration // added latency, each direction
	blackhole atomic.Bool   // drop everything (link died)
	dropped   atomic.Int64
	forwarded atomic.Int64
}

func newFaultProxy(t *testing.T, server net.Addr, dropRate float64, delay time.Duration) *faultProxy {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, server.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	p := &faultProxy{front: front, back: back, dropRate: dropRate, delay: delay}
	t.Cleanup(func() { front.Close(); back.Close() })

	go func() { // client → server
		buf := make([]byte, 65535)
		for {
			n, addr, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p.client.Store(addr)
			p.forward(buf[:n], func(b []byte) { back.Write(b) })
		}
	}()
	go func() { // server → client
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if c := p.client.Load(); c != nil {
				p.forward(buf[:n], func(b []byte) { front.WriteToUDP(b, c) })
			}
		}
	}()
	return p
}

func (p *faultProxy) Addr() net.Addr { return p.front.LocalAddr() }

func (p *faultProxy) forward(pkt []byte, send func([]byte)) {
	if p.blackhole.Load() || (p.dropRate > 0 && rand.Float64() < p.dropRate) {
		p.dropped.Add(1)
		return
	}
	p.forwarded.Add(1)
	if p.delay == 0 {
		send(pkt)
		return
	}
	cp := append([]byte(nil), pkt...)
	time.AfterFunc(p.delay, func() { send(cp) })
}
