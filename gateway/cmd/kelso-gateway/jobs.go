package main

import (
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/jobs"
)

// logJob names the job of the audit log.
const logJob = "audit log"

// logRounds is the audit log's job (12 Write path). An entry this process commits gets its number within the sequence
// interval, because it wakes the job; any other one within about logSearch.
func logRounds(l *audit.Log) jobs.Job {
	const logSearch = 5 * time.Second
	return jobs.Job{Name: logJob, Run: l.Round, Delay: audit.DefaultSequenceInterval, Find: l.Waiting, FindEvery: logSearch,
		Limit: 8, MaxPause: 10 * time.Second} // short: the log's readiness check fails after 30 s
}
