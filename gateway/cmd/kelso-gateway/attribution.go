package main

import (
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// writeMarks is the write-mark log over the gateway's manifests (actor.via): the pipeline records executed writes in it
// and the intake reads it.
func writeMarks(srcs []catalog.Source, clock core.Clock) *attribution.Log {
	return attribution.NewLog(writeIndex(srcs), clock)
}

// writeIndex is the attribution index of the gateway's manifests, with each op's input aliases.
func writeIndex(srcs []catalog.Source) *attribution.Index {
	ms := make([]*manifest.Manifest, len(srcs))
	for i := range srcs {
		ms[i] = &srcs[i].Manifest
	}
	ix := attribution.NewIndex(ms...)
	for _, s := range srcs {
		for _, op := range s.Connector.Ops {
			if a, ok := op.(kit.InputCanonicalizer); ok {
				def := op.Definition()
				ix.WithAliases(s.Manifest.ID, def.ID, def.Version, a.InputAliases())
			}
		}
	}
	return ix
}
