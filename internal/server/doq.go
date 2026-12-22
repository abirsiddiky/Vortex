package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/netip"

	"github.com/quic-go/quic-go"
)

type doqListener struct {
	ln *quic.Listener
}

func (s *Server) startDoQ(ctx context.Context, listenAddr string, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*doqListener, error) {
	tlsConf := &tls.Config{
		GetCertificate: getCert,
		NextProtos:     []string{"doq"},
		MinVersion:     tls.VersionTLS13,
	}
	ln, err := quic.ListenAddr(listenAddr, tlsConf, &quic.Config{
		MaxIncomingStreams: 256,
	})
	if err != nil {
		return nil, err
	}

	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go s.handleDoQConn(ctx, conn)
		}
	}()

	return &doqListener{ln: ln}, nil
}

func (s *Server) handleDoQConn(ctx context.Context, conn quic.Connection) {
	defer conn.CloseWithError(0, "")
	clientIP := remoteAddrToIP(conn.RemoteAddr())
	clientID := ExtractSNIClientID(conn.ConnectionState().TLS.ServerName, s.cfg.ServerName)

	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleDoQStream(ctx, stream, clientIP, clientID)
	}
}

func (s *Server) handleDoQStream(ctx context.Context, stream quic.Stream, clientIP netip.Addr, clientID string) {
	defer stream.Close()

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return
	}
	msgLen := binary.BigEndian.Uint16(lenBuf[:])
	if msgLen < 12 {
		return
	}
	wire := make([]byte, msgLen)
	if _, err := io.ReadFull(stream, wire); err != nil {
		return
	}

	bufPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(bufPtr)

	packed, ok := s.pipeline.ProcessWireForClient(ctx, wire, clientIP, clientID, "doq", *bufPtr)
	if !ok || len(packed) < 12 {
		return
	}
	// RFC 9250 §4.2.1: response ID matches request ID (0 for DoQ).
	packed[0] = wire[0]
	packed[1] = wire[1]

	var outLen [2]byte
	binary.BigEndian.PutUint16(outLen[:], uint16(len(packed)))
	if _, err := stream.Write(outLen[:]); err != nil {
		return
	}
	_, _ = stream.Write(packed)
}
