package athena

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/ridi-oss/proxy-monster/pmon/driver"
)

func TestRestRoutesMatchOnlyThemselves(t *testing.T) {
	for _, route := range restRoutes {
		path := route.path
		for strings.Contains(path, "{") {
			start := strings.Index(path, "{")
			path = path[:start] + "x" + path[strings.Index(path, "}")+1:]
		}
		operation, _, err := restToJSON(route.method, path, "", nil)
		if err != nil || operation != route.operation {
			t.Errorf("%s %s = %q, %v; want %s", route.method, path, operation, err, route.operation)
		}
	}
}

func TestRestToJSON(t *testing.T) {
	for _, test := range []struct {
		method, path, query, body, operation, want string
	}{
		{"POST", "/query-executions", "", `{"QueryString":"SELECT 1","WorkGroup":"analytics"}`,
			"StartQueryExecution", `{"QueryString":"SELECT 1","WorkGroup":"analytics"}`},
		{"GET", "/query-executions/q%2D1/results", "MaxResults=10&NextToken=a%2Bb", "",
			"GetQueryResults", `{"MaxResults":10,"NextToken":"a+b","QueryExecutionId":"q-1"}`},
		{"GET", "/data-catalogs/AwsDataCatalog/databases/sales/tables/orders", "", "",
			"GetTableMetadata", `{"CatalogName":"AwsDataCatalog","DatabaseName":"sales","TableName":"orders"}`},
		{"GET", "/tags/arn%3Aaws%3Aathena%3Aus-east-1%3A1%3Aworkgroup%2Fprimary", "", "",
			"ListTagsForResource", `{"ResourceARN":"arn:aws:athena:us-east-1:1:workgroup/primary"}`},
		{"DELETE", "/tags/arn", "TagKeys=a&TagKeys=b", "",
			"UntagResource", `{"ResourceARN":"arn","TagKeys":["a","b"]}`},
		{"DELETE", "/data-catalogs/c", "DeleteCatalogOnly=true", "",
			"DeleteDataCatalog", `{"DeleteCatalogOnly":true,"Name":"c"}`},
		{"POST", "/batch-get-query-executions", "", `{"QueryExecutionIds":["a"],"Big":12345678901234567890}`,
			"BatchGetQueryExecution", `{"Big":12345678901234567890,"QueryExecutionIds":["a"]}`},
	} {
		operation, body, err := restToJSON(test.method, test.path, test.query, []byte(test.body))
		if err != nil || operation != test.operation || string(body) != test.want {
			t.Errorf("%s %s?%s = %s %s, %v; want %s %s", test.method, test.path, test.query, operation, body, err, test.operation, test.want)
		}
	}
}

func TestRestToJSONRejects(t *testing.T) {
	for name, test := range map[string]struct{ method, path, query, body string }{
		"unknown path":           {"GET", "/other", "", ""},
		"wrong method":           {"PUT", "/query-executions", "", ""},
		"empty label":            {"GET", "/query-executions/", "", ""},
		"unknown query":          {"GET", "/query-executions", "Forged=1", ""},
		"repeated scalar query":  {"GET", "/query-executions", "MaxResults=1&MaxResults=2", ""},
		"non-integer":            {"GET", "/query-executions", "MaxResults=ten", ""},
		"non-boolean":            {"DELETE", "/data-catalogs/c", "DeleteCatalogOnly=1", ""},
		"label also in body":     {"GET", "/query-executions/q1", "", `{"QueryExecutionId":"q2"}`},
		"query also in body":     {"GET", "/query-executions", "WorkGroup=a", `{"WorkGroup":"b"}`},
		"non-object body":        {"POST", "/query-executions", "", `["SELECT 1"]`},
		"null body":              {"POST", "/query-executions", "", `null`},
		"trailing body document": {"POST", "/query-executions", "", `{} {}`},
		"trailing brace":         {"POST", "/query-executions", "", `{"QueryString":"a"}}`},
		"trailing bracket":       {"POST", "/query-executions", "", `{"QueryString":"a"}]`},
		"duplicate body member":  {"POST", "/query-executions", "", `{"QueryString":"a","QueryString":"b"}`},
		"body on a GET":          {"GET", "/query-executions/q1/results", "", `{"MaxResults":"5"}`},
		"body on a DELETE":       {"DELETE", "/workgroups/w", "", `{"RecursiveDeleteOption":true}`},
		"unsupported stream":     {"GET", "/query-executions/q1/result-stream", "", ""},
	} {
		if operation, body, err := restToJSON(test.method, test.path, test.query, []byte(test.body)); err == nil {
			t.Errorf("%s: accepted as %s %s", name, operation, body)
		}
	}
}

// A current AWS CLI sends rest-json; the datasource proxy still receives the JSON 1.1 operation.
func TestNativeForwardsRestJSONAsJSON11(t *testing.T) {
	type seen struct {
		method, path, query, target, contentType string
		body                                     map[string]any
	}
	got := make(chan seen, 1)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		got <- seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("X-Amz-Target"), r.Header.Get("Content-Type"), body}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = io.WriteString(w, `{"ResultSet":{}}`)
	}))
	defer upstream.Close()
	endpoint := testEndpoint(upstream)
	credentials := driver.Credentials{Principal: "alice", Token: "pm-token", LocalPassword: "local-password"}
	local := serveBroker(t, func() (driver.Endpoint, driver.Credentials, bool) { return endpoint, credentials, true })

	signer := localCredentials(credentials.Principal, endpoint.Name, credentials.LocalPassword)
	for _, test := range []struct {
		method, path, body, target string
		want                       map[string]any
	}{
		{"GET", "/query-executions/q1/results?MaxResults=5", "", "GetQueryResults",
			map[string]any{"QueryExecutionId": "q1", "MaxResults": float64(5)}},
		{"GET", "/tags/" + url.PathEscape("arn:aws:athena:us-east-1:1:workgroup/primary"), "", "ListTagsForResource",
			map[string]any{"ResourceARN": "arn:aws:athena:us-east-1:1:workgroup/primary"}},
		{"POST", "/query-executions", `{"QueryString":"SELECT 1"}`, "StartQueryExecution",
			map[string]any{"QueryString": "SELECT 1"}},
	} {
		request, err := http.NewRequest(test.method, local+test.path, strings.NewReader(test.body))
		if err != nil {
			t.Fatal(err)
		}
		if test.body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		hash := sha256.Sum256([]byte(test.body))
		if err := v4.NewSigner().SignHTTP(request.Context(), signer, request, hex.EncodeToString(hash[:]), "athena", "us-east-1", time.Now()); err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("ResultSet")) {
			t.Fatalf("%s %s: status %d: %s", test.method, test.path, response.StatusCode, body)
		}
		want := seen{"POST", "/", "", "AmazonAthena." + test.target, "application/x-amz-json-1.1", test.want}
		if forwarded := <-got; !reflect.DeepEqual(forwarded, want) {
			t.Errorf("%s %s forwarded %+v, want %+v", test.method, test.path, forwarded, want)
		}
	}
}

func TestNativeRejectsChangedRestJSONRequests(t *testing.T) {
	var received atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1) }))
	defer upstream.Close()
	endpoint := testEndpoint(upstream)
	credentials := driver.Credentials{Principal: "alice", Token: "pm-token", LocalPassword: "local-password"}
	local := serveBroker(t, func() (driver.Endpoint, driver.Credentials, bool) { return endpoint, credentials, true })
	signer := localCredentials(credentials.Principal, endpoint.Name, credentials.LocalPassword)
	for name, change := range map[string]func(*http.Request){
		"query":  func(r *http.Request) { r.URL.RawQuery = "MaxResults=6" },
		"label":  func(r *http.Request) { r.URL.Path = "/query-executions/q2/results" },
		"method": func(r *http.Request) { r.Method = http.MethodPost },
	} {
		request, err := http.NewRequest(http.MethodGet, local+"/query-executions/q1/results?MaxResults=5", nil)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(nil)
		if err := v4.NewSigner().SignHTTP(request.Context(), signer, request, hex.EncodeToString(hash[:]), "athena", "us-east-1", time.Now()); err != nil {
			t.Fatal(err)
		}
		change(request)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Errorf("%s changed after signing: status %d", name, response.StatusCode)
		}
	}
	if received.Load() != 0 {
		t.Fatal("a changed request reached upstream")
	}
}
