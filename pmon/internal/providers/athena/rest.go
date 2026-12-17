package athena

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
)

type queryKind int

const (
	queryString queryKind = iota
	queryInt
	queryBool
	queryList
)

type restRoute struct {
	method, path, operation string
	query                   map[string]queryKind
}

var errRestRequest = errors.New("pmon.athena.invalidRequest")

// restRoutes is Athena's rest-json binding (botocore athena 2017-05-18), which current AWS CLIs and SDKs
// send instead of the JSON 1.1 X-Amz-Target form. GetQueryResultStream is absent: it binds headers and a raw
// payload, which have no JSON 1.1 form.
var restRoutes = []restRoute{
	{"GET", "/application-dpu-sizes", "ListApplicationDPUSizes", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"POST", "/batch-get-named-queries", "BatchGetNamedQuery", nil},
	{"POST", "/batch-get-query-executions", "BatchGetQueryExecution", nil},
	{"GET", "/calculations/{CalculationExecutionId}", "GetCalculationExecution", nil},
	{"GET", "/calculations/{CalculationExecutionId}/code", "GetCalculationExecutionCode", nil},
	{"GET", "/calculations/{CalculationExecutionId}/status", "GetCalculationExecutionStatus", nil},
	{"POST", "/calculations/{CalculationExecutionId}/stop", "StopCalculationExecution", nil},
	{"GET", "/capacity-reservations", "ListCapacityReservations", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"POST", "/capacity-reservations", "CreateCapacityReservation", nil},
	{"GET", "/capacity-reservations/{CapacityReservationName}/assignment-configuration", "GetCapacityAssignmentConfiguration", nil},
	{"PUT", "/capacity-reservations/{CapacityReservationName}/assignment-configuration", "PutCapacityAssignmentConfiguration", nil},
	{"DELETE", "/capacity-reservations/{Name}", "DeleteCapacityReservation", nil},
	{"GET", "/capacity-reservations/{Name}", "GetCapacityReservation", nil},
	{"PATCH", "/capacity-reservations/{Name}", "UpdateCapacityReservation", nil},
	{"POST", "/capacity-reservations/{Name}/cancel", "CancelCapacityReservation", nil},
	{"GET", "/data-catalogs", "ListDataCatalogs", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString, "WorkGroup": queryString}},
	{"POST", "/data-catalogs", "CreateDataCatalog", nil},
	{"GET", "/data-catalogs/{CatalogName}/databases", "ListDatabases", map[string]queryKind{"AttributesToGet": queryList, "MaxResults": queryInt, "NextToken": queryString, "WorkGroup": queryString}},
	{"GET", "/data-catalogs/{CatalogName}/databases/{DatabaseName}", "GetDatabase", map[string]queryKind{"WorkGroup": queryString}},
	{"GET", "/data-catalogs/{CatalogName}/databases/{DatabaseName}/tables", "ListTableMetadata", map[string]queryKind{"AttributesToGet": queryList, "Expression": queryString, "MaxResults": queryInt, "NextToken": queryString, "WorkGroup": queryString}},
	{"GET", "/data-catalogs/{CatalogName}/databases/{DatabaseName}/tables/{TableName}", "GetTableMetadata", map[string]queryKind{"WorkGroup": queryString}},
	{"DELETE", "/data-catalogs/{Name}", "DeleteDataCatalog", map[string]queryKind{"DeleteCatalogOnly": queryBool}},
	{"GET", "/data-catalogs/{Name}", "GetDataCatalog", map[string]queryKind{"WorkGroup": queryString}},
	{"PATCH", "/data-catalogs/{Name}", "UpdateDataCatalog", nil},
	{"GET", "/engine-versions", "ListEngineVersions", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"GET", "/named-queries", "ListNamedQueries", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString, "WorkGroup": queryString}},
	{"POST", "/named-queries", "CreateNamedQuery", nil},
	{"DELETE", "/named-queries/{NamedQueryId}", "DeleteNamedQuery", nil},
	{"GET", "/named-queries/{NamedQueryId}", "GetNamedQuery", nil},
	{"PATCH", "/named-queries/{NamedQueryId}", "UpdateNamedQuery", nil},
	{"DELETE", "/notebooks/{NotebookId}", "DeleteNotebook", nil},
	{"PATCH", "/notebooks/{NotebookId}", "UpdateNotebook", nil},
	{"GET", "/notebooks/{NotebookId}/export", "ExportNotebook", nil},
	{"GET", "/notebooks/{NotebookId}/metadata", "GetNotebookMetadata", nil},
	{"PATCH", "/notebooks/{NotebookId}/metadata", "UpdateNotebookMetadata", nil},
	{"GET", "/notebooks/{NotebookId}/sessions", "ListNotebookSessions", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"GET", "/query-executions", "ListQueryExecutions", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString, "WorkGroup": queryString}},
	{"POST", "/query-executions", "StartQueryExecution", nil},
	{"GET", "/query-executions/{QueryExecutionId}", "GetQueryExecution", nil},
	{"GET", "/query-executions/{QueryExecutionId}/results", "GetQueryResults", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString, "QueryResultType": queryString}},
	{"GET", "/query-executions/{QueryExecutionId}/runtime-statistics", "GetQueryRuntimeStatistics", nil},
	{"POST", "/query-executions/{QueryExecutionId}/stop", "StopQueryExecution", nil},
	{"GET", "/resource-dashboard/{ResourceARN}", "GetResourceDashboard", nil},
	{"GET", "/sessions/{SessionId}", "GetSession", nil},
	{"GET", "/sessions/{SessionId}/calculations", "ListCalculationExecutions", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString, "StateFilter": queryString}},
	{"POST", "/sessions/{SessionId}/calculations", "StartCalculationExecution", nil},
	{"GET", "/sessions/{SessionId}/endpoint", "GetSessionEndpoint", nil},
	{"GET", "/sessions/{SessionId}/executors", "ListExecutors", map[string]queryKind{"ExecutorStateFilter": queryString, "MaxResults": queryInt, "NextToken": queryString}},
	{"POST", "/sessions/{SessionId}/presigned-notebook-url", "CreatePresignedNotebookUrl", nil},
	{"GET", "/sessions/{SessionId}/status", "GetSessionStatus", nil},
	{"POST", "/sessions/{SessionId}/terminate", "TerminateSession", nil},
	{"POST", "/system-tables/configurations", "CreateSystemTableConfiguration", nil},
	{"DELETE", "/system-tables/configurations/{TableName}", "DeleteSystemTableConfiguration", nil},
	{"GET", "/system-tables/configurations/{TableName}", "GetSystemTableConfiguration", nil},
	{"PATCH", "/system-tables/configurations/{TableName}", "UpdateSystemTableConfiguration", nil},
	{"GET", "/system-tables/statuses", "ListSystemTableStatuses", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"DELETE", "/tags/{ResourceARN}", "UntagResource", map[string]queryKind{"TagKeys": queryList}},
	{"GET", "/tags/{ResourceARN}", "ListTagsForResource", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"POST", "/tags/{ResourceARN}", "TagResource", nil},
	{"GET", "/workgroups", "ListWorkGroups", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"POST", "/workgroups", "CreateWorkGroup", nil},
	{"DELETE", "/workgroups/{WorkGroup}", "DeleteWorkGroup", map[string]queryKind{"RecursiveDeleteOption": queryBool}},
	{"GET", "/workgroups/{WorkGroup}", "GetWorkGroup", nil},
	{"PATCH", "/workgroups/{WorkGroup}", "UpdateWorkGroup", nil},
	{"POST", "/workgroups/{WorkGroup}/batch-get-prepared-statements", "BatchGetPreparedStatement", nil},
	{"POST", "/workgroups/{WorkGroup}/notebooks", "CreateNotebook", nil},
	{"POST", "/workgroups/{WorkGroup}/notebooks/import", "ImportNotebook", nil},
	{"POST", "/workgroups/{WorkGroup}/notebooks/list", "ListNotebookMetadata", nil},
	{"GET", "/workgroups/{WorkGroup}/prepared-statements", "ListPreparedStatements", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString}},
	{"POST", "/workgroups/{WorkGroup}/prepared-statements", "CreatePreparedStatement", nil},
	{"DELETE", "/workgroups/{WorkGroup}/prepared-statements/{StatementName}", "DeletePreparedStatement", nil},
	{"GET", "/workgroups/{WorkGroup}/prepared-statements/{StatementName}", "GetPreparedStatement", nil},
	{"PATCH", "/workgroups/{WorkGroup}/prepared-statements/{StatementName}", "UpdatePreparedStatement", nil},
	{"GET", "/workgroups/{WorkGroup}/sessions", "ListSessions", map[string]queryKind{"MaxResults": queryInt, "NextToken": queryString, "StateFilter": queryString}},
	{"POST", "/workgroups/{WorkGroup}/sessions", "StartSession", nil},
}

// restToJSON rewrites a rest-json request as its JSON 1.1 operation and body: each URI label and query
// parameter becomes the body member of the same name. A route that matches nothing, an unknown or repeated
// query parameter, or a member given twice is rejected.
func restToJSON(method, escapedPath, rawQuery string, body []byte) (string, []byte, error) {
	segments := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	var route *restRoute
	var labels map[string]string
	for i := range restRoutes {
		if values, ok := matchRoute(restRoutes[i], method, segments); ok {
			if route != nil {
				return "", nil, errRestRequest
			}
			route, labels = &restRoutes[i], values
		}
	}
	if route == nil {
		return "", nil, errRestRequest
	}
	members, err := bodyMembers(method, body)
	if err != nil {
		return "", nil, err
	}
	set := func(name string, value any) error {
		if _, taken := members[name]; taken {
			return errRestRequest
		}
		members[name] = value
		return nil
	}
	for name, value := range labels {
		if err := set(name, value); err != nil {
			return "", nil, err
		}
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", nil, errRestRequest
	}
	for name, values := range query {
		kind, known := route.query[name]
		if !known || (kind != queryList && len(values) != 1) {
			return "", nil, errRestRequest
		}
		var value any = values[0]
		switch kind {
		case queryInt:
			n, err := strconv.ParseInt(values[0], 10, 32)
			if err != nil {
				return "", nil, errRestRequest
			}
			value = n
		case queryBool:
			b, err := strconv.ParseBool(values[0])
			if err != nil || (values[0] != "true" && values[0] != "false") {
				return "", nil, errRestRequest
			}
			value = b
		case queryList:
			value = values
		}
		if err := set(name, value); err != nil {
			return "", nil, err
		}
	}
	rewritten, err := json.Marshal(members)
	if err != nil {
		return "", nil, errRestRequest
	}
	return route.operation, rewritten, nil
}

func matchRoute(route restRoute, method string, segments []string) (map[string]string, bool) {
	if route.method != method {
		return nil, false
	}
	pattern := strings.Split(strings.TrimPrefix(route.path, "/"), "/")
	if len(pattern) != len(segments) {
		return nil, false
	}
	labels := map[string]string{}
	for i, part := range pattern {
		if name, ok := strings.CutPrefix(part, "{"); ok {
			value, err := url.PathUnescape(segments[i])
			if err != nil || value == "" {
				return nil, false
			}
			labels[strings.TrimSuffix(name, "}")] = value
		} else if part != segments[i] {
			return nil, false
		}
	}
	return labels, true
}

// bodyMembers splits a JSON object body into its members, keeping each value's bytes. GET and DELETE
// routes bind nothing to the body, so they take none.
func bodyMembers(method string, body []byte) (map[string]any, error) {
	members := map[string]any{}
	if len(bytes.TrimSpace(body)) == 0 {
		return members, nil
	}
	if method == "GET" || method == "DELETE" {
		return nil, errRestRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errRestRequest
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || decoder.Decode(&value) != nil {
			return nil, errRestRequest
		}
		if _, duplicate := members[name]; duplicate {
			return nil, errRestRequest
		}
		members[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errRestRequest
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errRestRequest
	}
	return members, nil
}
