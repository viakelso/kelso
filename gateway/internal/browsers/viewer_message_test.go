package browsers

import "testing"

// A viewer packet cannot hide another message or a second action behind an accepted acknowledgement.
func TestViewerMessageRejectsTrailingOrAmbiguousActions(t *testing.T) {
	for _, text := range []string{`{"ack":"1"}{"input":{"key":{"keysym":65}}}`, `{"ack":"1","input":{}}`, `{}`, `{"unknown":"1"}`, `null`, `{"ack":"1"} 0`} {
		if _, ok := viewerMessageOf([]byte(text)); ok {
			t.Errorf("accepted %s", text)
		}
	}
	for _, text := range []string{`{"ack":"1"}`, `{"input":{"key":{"keysym":65,"down":true}}}`} {
		if _, ok := viewerMessageOf([]byte(text)); !ok {
			t.Errorf("refused %s", text)
		}
	}
}

func FuzzViewerMessage(f *testing.F) {
	for _, text := range []string{`{"ack":"1"}`, `{"input":{"key":{"keysym":65,"down":true}}}`, `{}`, `null`, `{"ack":"1"}{}`} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, ok := viewerMessageOf(raw)
		if ok && (len(raw) > 4096 || (m.Ack == "") == (len(m.Input) == 0)) {
			t.Fatal("ambiguous or unbounded viewer action")
		}
	})
}
