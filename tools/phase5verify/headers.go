package main

import (
	"fmt"
	"regexp"

	"github.com/saadshabir/ZTAP/internal/measurement"
)

var revisionPattern = regexp.MustCompile("^[0-9a-f]{40}$")

func validateHeaders(commit string, headers ...*measurement.Header) (string, error) {
	if len(headers) != len(phase5JSONArtifactSpecs) {
		return "", fmt.Errorf("expected %d measurement records", len(phase5JSONArtifactSpecs))
	}
	for i, h := range headers {
		if (h == nil) != (headers[0] == nil) {
			return "", fmt.Errorf("%s: mixed legacy and current evidence", phase5JSONArtifactSpecs[i].mode)
		}
		if h == nil {
			continue
		}
		if commit == "" {
			commit = h.Revision
		}
		fixture := phase5JSONArtifactSpecs[i].fixture
		if h.Version != 1 || h.Mode != phase5JSONArtifactSpecs[i].mode || h.Fixture != fixture || !revisionPattern.MatchString(h.Revision) || h.Revision != commit {
			return "", fmt.Errorf("invalid measurement header for %s: %+v", phase5JSONArtifactSpecs[i].mode, h)
		}
	}
	if headers[0] == nil {
		return "", nil
	}
	return commit, nil
}
