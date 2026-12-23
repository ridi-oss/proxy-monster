package athena

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// sdkRESTRoutes are the REST-JSON routes of the operations the provider's own SDK client calls.
var sdkRESTRoutes = []struct{ method, path, operation string }{
	{"GET", "/data-catalogs", "ListDataCatalogs"},
	{"GET", "/data-catalogs/{CatalogName}/databases", "ListDatabases"},
	{"GET", "/data-catalogs/{CatalogName}/databases/{DatabaseName}/tables", "ListTableMetadata"},
	{"GET", "/data-catalogs/{CatalogName}/databases/{DatabaseName}/tables/{TableName}", "GetTableMetadata"},
	{"POST", "/query-executions", "StartQueryExecution"},
	{"GET", "/query-executions/{QueryExecutionId}", "GetQueryExecution"},
	{"GET", "/query-executions/{QueryExecutionId}/results", "GetQueryResults"},
	{"POST", "/query-executions/{QueryExecutionId}/stop", "StopQueryExecution"},
	{"GET", "/workgroups/{WorkGroup}", "GetWorkGroup"},
	{"GET", "/workgroups/{WorkGroup}/prepared-statements/{StatementName}", "GetPreparedStatement"},
}

// asJSON11 rewrites an SDK REST-JSON request into the JSON 1.1 form the fakes are written against: the
// operation in X-Amz-Target, and URI labels and query parameters as body members. JSON 1.1 passes unchanged.
func asJSON11(t *testing.T, request *http.Request) {
	if request.Header.Get("X-Amz-Target") != "" {
		return
	}
	segments := strings.Split(strings.Trim(request.URL.EscapedPath(), "/"), "/")
	for _, route := range sdkRESTRoutes {
		pattern := strings.Split(strings.Trim(route.path, "/"), "/")
		if route.method != request.Method || len(pattern) != len(segments) {
			continue
		}
		members := map[string]any{}
		matched := true
		for i, part := range pattern {
			label, isLabel := strings.CutPrefix(part, "{")
			if !isLabel {
				matched = part == segments[i]
				if !matched {
					break
				}
				continue
			}
			value, err := url.PathUnescape(segments[i])
			if err != nil {
				t.Errorf("label %s: %v", label, err)
				return
			}
			members[strings.TrimSuffix(label, "}")] = value
		}
		if !matched {
			continue
		}
		for name, values := range request.URL.Query() {
			switch {
			case len(values) > 1:
				members[name] = values
			case name == "MaxResults":
				n, err := strconv.Atoi(values[0])
				if err != nil {
					t.Errorf("MaxResults %q: %v", values[0], err)
					return
				}
				members[name] = n
			default:
				members[name] = values[0]
			}
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &members); err != nil {
				t.Errorf("%s body: %v", route.operation, err)
				return
			}
		}
		rewritten, _ := json.Marshal(members)
		request.Body = io.NopCloser(bytes.NewReader(rewritten))
		request.ContentLength = int64(len(rewritten))
		request.Header.Set("X-Amz-Target", "AmazonAthena."+route.operation)
		request.Header.Set("Content-Type", "application/x-amz-json-1.1")
		return
	}
	t.Errorf("no Athena operation for SDK request %s %s", request.Method, request.URL.EscapedPath())
}
