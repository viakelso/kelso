package fakes

import (
	"encoding/json"
	"net/http"
)

func (g *GitHub) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, secret, basic := r.BasicAuth()
	g.oauth.mu.Lock()
	client, known := g.oauth.clients[id]
	g.oauth.mu.Unlock()
	if !basic || !known || id != r.PathValue("client") || client.Secret == "" || client.Secret != secret || client.Service != ServiceGitHub {
		http.Error(w, "invalid client", http.StatusUnauthorized)
		return
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.AccessToken == "" {
		http.Error(w, "bad token request", http.StatusBadRequest)
		return
	}
	g.tokens.mu.Lock()
	grant, known := g.tokens.m[body.AccessToken]
	if known && grant.Service == ServiceGitHub && grant.Client == id {
		delete(g.tokens.m, body.AccessToken)
	} else {
		known = false
	}
	g.tokens.mu.Unlock()
	if !known {
		http.Error(w, "token not found", http.StatusUnprocessableEntity)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
