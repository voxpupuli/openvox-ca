// Copyright (C) 2026 Chris Boot
// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

package api

import (
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// readFaultWarnInterval is the least time between two Warn lines about failed
// storage reads on one route. Every agent in the estate polls these routes and
// two of them need no client certificate, so during an outage a Warn for each
// request would bury the rest of the log.
const readFaultWarnInterval = time.Minute

// readFaultLog bounds those lines per route, so that a fault confined to one
// kind of object cannot hide the first line about another. The zero value is
// ready to use.
type readFaultLog struct {
	mu      sync.Mutex
	byRoute map[string]*logThrottle
}

// due reports whether route may write a Warn now. route must be one of a fixed
// set, never anything taken from a request: each one keeps an entry for good.
func (l *readFaultLog) due(route string) bool {
	l.mu.Lock()
	t := l.byRoute[route]
	if t == nil {
		if l.byRoute == nil {
			l.byRoute = map[string]*logThrottle{}
		}
		t = &logThrottle{}
		l.byRoute[route] = t
	}
	l.mu.Unlock()
	return t.due(readFaultWarnInterval)
}

// answerUnreadable answers 503 for a GET whose object could not be read from
// storage. Only fs.ErrNotExist says the object is absent; any other error is a
// read vx-cadno could not complete, and answering 404 for it would make an
// outage look like certificates that were never issued. The cause goes to the
// log and not the body, because it can name storage paths.
//
// what names the object for the body and the log, and subject is empty for the
// CA's own objects. A request whose client has gone logs at Debug and does not
// count against the route's Warn: its error is the disconnection, which says
// nothing about storage.
func (s *Server) answerUnreadable(w http.ResponseWriter, r *http.Request, route, what, subject string, err error) {
	attrs := []any{"client", clientOf(r), "error", err}
	if subject != "" {
		attrs = append([]any{"subject", sanitiseForLog(subject)}, attrs...)
	}
	msg := route + ": could not read " + what
	if r.Context().Err() == nil && s.readFaults.due(route) {
		slog.Warn(msg+" (further failures on this route in the next minute log at Debug)", attrs...)
	} else {
		slog.Debug(msg, attrs...)
	}
	http.Error(w, "could not read "+what+"; see the vx-cadno log", http.StatusServiceUnavailable)
}
