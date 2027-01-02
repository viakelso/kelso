package browsers

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

const ViewerSocketPath = "/v1/browser-viewers/{viewer}/socket"

// ViewerHandler accepts a viewer's first-message secret, never a cookie or an Origin as authorization.
func (s *Service) ViewerHandler() http.Handler { return http.HandlerFunc(s.viewer) }

func (s *Service) viewer(w http.ResponseWriter, r *http.Request) {
	s.viewerHeaders(w, r.PathValue("viewer"))
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if ok, wait := s.requests.Allow(core.AddrGroup(core.ClientAddr(r, s.cfg.Proxies)), s.now()); !ok {
		s.refuse(w, r, &kelso.Error{Code: problem.RateLimited, RetryAfter: wait})
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || slices.ContainsFunc(origins, func(origin string) bool { return origin != "null" && origin != s.cfg.Origin }) {
		s.refuse(w, r, kelso.New(problem.PolicyDenied, "another origin"))
		return
	}
	id := r.PathValue("viewer")
	if ids.Check(ids.PrefixBrowserViewer, id) != nil {
		s.refuse(w, r, errNoViewer)
		return
	}
	release, ok := s.attempts.Acquire(id)
	if !ok {
		s.refuse(w, r, kelso.New(problem.RateLimited, "too many viewer connections"))
		return
	}
	defer release()
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // the opaque sandbox's Origin is checked above
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(4096)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	typ, msg, err := conn.Read(ctx)
	cancel()
	var first struct {
		Secret string `json:"secret"`
	}
	if err != nil || typ != websocket.MessageText || json.Unmarshal(msg, &first) != nil || first.Secret == "" {
		_ = conn.Close(websocket.StatusPolicyViolation, "the viewer sent no admission secret")
		return
	}
	a, err := s.byViewer(r.Context(), id, first.Secret, true, nil, core.ClientAddr(r, s.cfg.Proxies))
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "the link no longer opens this viewer")
		return
	}
	first.Secret = ""
	defer s.viewerGone(id, a.con, a.host)
	st, err := s.line(a.host).open(r.Context(), &v1.Open{Kind: v1.Open_KIND_VIEW, Profile: &v1.Held{ProfileId: a.con, Number: uint64(a.number)}, ViewerId: id}) //nolint:gosec // a stored positive profile number
	if err != nil {
		_ = conn.Close(websocket.StatusTryAgainLater, "the browser is not ready; open the viewer again from the profile page")
		return
	}
	defer st.Close(v1.Closed_REASON_ENDED)
	if a, err = s.byViewer(r.Context(), id, "", false, func(p *profile) error { return p.stillAt(st) }); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "the viewer ended")
		return
	}
	if !s.drives(st) {
		_ = conn.Close(websocket.StatusServiceRestart, "the gateway restarts")
		return
	}
	defer s.driven(st)
	release()
	timer := time.AfterFunc(max(0, a.endsAt.Sub(s.now())), func() {
		st.Close(v1.Closed_REASON_ENDED)
		ctx, cancel := context.WithTimeout(context.Background(), s.lookLimit)
		defer cancel()
		if err := s.change(ctx, a.con, func(p *profile) error {
			if p.cur != nil && p.cur.ID == a.session && p.over(0) != "" {
				return p.end(p.cur, p.over(0))
			}
			return nil
		}); err != nil {
			s.cfg.Log.Error("a person session's expiry could not be recorded", "session", a.session)
		}
	})
	defer timer.Stop()
	info, _ := json.Marshal(map[string]any{"ends_at": a.endsAt, "control": a.control, "any_character": st.anyCharacter})
	if conn.Write(st.ctx, websocket.MessageText, info) != nil {
		return
	}
	s.passViewer(conn, st, id, a.control)
}

// viewerGone ends this viewer alone, including its lease and streams at the worker. The sign-in stays alive.
func (s *Service) viewerGone(id, con, host string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.change(ctx, con, func(p *profile) error {
		if err := p.q.BrowserViewerEnd(p.ctx, p.now, p.row.WorkspaceID, id); err != nil {
			return err
		}
		store.AfterCommit(p.ctx, func(context.Context) {
			s.line(host).send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EndView{EndView: &v1.EndView{ViewerId: id}}})
		})
		return nil
	}); err != nil {
		s.cfg.Log.Error("a viewer's end could not be recorded", "viewer", id)
	}
}

func (s *Service) passViewer(conn *websocket.Conn, st *Stream, id string, control bool) {
	go pings(conn, st, s.ping)
	var awaiting atomic.Uint64
	done := make(chan struct{}, 3)
	go func() { st.Close(fromViewer(conn, st, control, &awaiting)); done <- struct{}{} }()
	go func() { st.Close(toViewer(conn, st, &awaiting)); done <- struct{}{} }()
	go func() {
		defer func() { done <- struct{}{} }()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-st.ctx.Done():
				return
			case <-ticker.C:
				access, err := s.byViewer(st.ctx, id, "", false, func(p *profile) error { return p.stillAt(st) })
				if err != nil || access.control != control {
					st.Close(v1.Closed_REASON_CONTROL)
					return
				}
			}
		}
	}()
	<-st.ctx.Done()
	_ = conn.Close(websocket.StatusGoingAway, "the viewer ended; reopen it from the profile page while the session is running")
	<-done
	<-done
	<-done
}

// Only one picture may be waiting in the page. Pictures received before its acknowledgement are dropped.
func toViewer(conn *websocket.Conn, st *Stream, awaiting *atomic.Uint64) v1.Closed_Reason {
	for {
		f, err := st.Receive()
		if err != nil {
			return v1.Closed_REASON_ENDED
		}
		if l := f.GetLeftOut(); l != nil {
			n := l.Keysym
			if n >= 0x01000000 { // how a keysym names a character beyond Latin-1
				n -= 0x01000000
			}
			if n > utf8.MaxRune || !utf8.ValidRune(rune(n)) {
				return v1.Closed_REASON_FAULT
			}
			said, _ := json.Marshal(map[string]string{"left_out": string(rune(n))})
			if conn.Write(st.ctx, websocket.MessageText, said) != nil {
				return v1.Closed_REASON_ENDED
			}
			continue
		}
		p := f.GetPicture()
		if p == nil || p.Counter == 0 || p.Width == 0 || p.Height == 0 || p.Width > 4096 || p.Height > 4096 || uint64(p.Width)*uint64(p.Height) > 4096*2160 {
			return v1.Closed_REASON_FAULT
		}
		if !awaiting.CompareAndSwap(0, p.Counter) {
			continue
		}
		frame := make([]byte, 16+len(p.Jpeg))
		binary.BigEndian.PutUint32(frame[:4], p.Width)
		binary.BigEndian.PutUint32(frame[4:8], p.Height)
		binary.BigEndian.PutUint64(frame[8:16], p.Counter)
		copy(frame[16:], p.Jpeg)
		if conn.Write(st.ctx, websocket.MessageBinary, frame) != nil {
			return v1.Closed_REASON_ENDED
		}
	}
}

// Full authority is checked every second and before opening this stream. Ending or replacing a session closes it;
// the worker checks the viewer and wanted-state number for each input too.
func fromViewer(conn *websocket.Conn, st *Stream, control bool, awaiting *atomic.Uint64) v1.Closed_Reason {
	var pending *v1.Input
	var moved time.Time
	flushMove := func(force bool) bool {
		if pending == nil || !force && time.Since(moved) < 50*time.Millisecond {
			return true
		}
		if st.Send(&v1.CarryDown{Frame: &v1.CarryDown_Input{Input: pending}}) != nil {
			return false
		}
		pending = nil
		moved = time.Now()
		return true
	}
	for {
		typ, msg, err := conn.Read(context.Background())
		if err != nil {
			return v1.Closed_REASON_ENDED
		}
		if typ != websocket.MessageText {
			return v1.Closed_REASON_FAULT
		}
		m, valid := viewerMessageOf(msg)
		if !valid {
			return v1.Closed_REASON_FAULT
		}
		if m.Ack != "" {
			n, err := strconv.ParseUint(m.Ack, 10, 64)
			if err != nil || n == 0 || !awaiting.CompareAndSwap(n, 0) {
				return v1.Closed_REASON_FAULT
			}
			if !flushMove(false) {
				return v1.Closed_REASON_ENDED
			}
			continue
		}
		input := &v1.Input{}
		if protojson.Unmarshal(m.Input, input) != nil || input.Event == nil {
			return v1.Closed_REASON_FAULT
		}
		if !control || st.ctx.Err() != nil {
			return v1.Closed_REASON_CONTROL
		}
		if point := input.GetPointer(); point != nil {
			if point.Button == 0 {
				pending = input
				if !flushMove(false) {
					return v1.Closed_REASON_ENDED
				}
				continue
			}
		}
		if !flushMove(true) {
			return v1.Closed_REASON_ENDED
		}
		if st.Send(&v1.CarryDown{Frame: &v1.CarryDown_Input{Input: input}}) != nil {
			return v1.Closed_REASON_ENDED
		}
	}
}

// viewerSocketURL is fixed by the gateway's configured public address, not the request's Host.
func (s *Service) viewerSocketURL(id string) string {
	return "ws" + strings.TrimPrefix(s.cfg.Origin, "http") + strings.Replace(ViewerSocketPath, "{viewer}", id, 1)
}

type viewerMessage struct {
	Ack   string          `json:"ack,omitempty"`
	Input json.RawMessage `json:"input,omitempty"`
}

func viewerMessageOf(msg []byte) (m viewerMessage, valid bool) {
	if len(msg) > 4096 {
		return m, false
	}
	d := json.NewDecoder(bytes.NewReader(msg))
	d.DisallowUnknownFields()
	var trailing any
	valid = d.Decode(&m) == nil && d.Decode(&trailing) == io.EOF && (m.Ack == "") != (len(m.Input) == 0)
	return m, valid
}
