package athena

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/smithy-go/middleware"
	enginepb "github.com/ridi-oss/proxy-monster/analyzer/probe/pb"
)

func TestNullTableParametersDoNotBreakMetadataReads(t *testing.T) {
	target := testTarget(t, func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch request.Header.Get("X-Amz-Target") {
		case "AmazonAthena.ListTableMetadata":
			_, _ = io.WriteString(w, `{"TableMetadataList":[{"Name":"events","TableType":"EXTERNAL_TABLE","Parameters":{"inputformat":null,"comment":"kept"},"Columns":[{"Name":"email","Type":"string"}]}]}`)
		case "AmazonAthena.GetTableMetadata":
			_, _ = io.WriteString(w, `{"TableMetadata":{"Name":"events","TableType":"EXTERNAL_TABLE","Parameters":{"serde.serialization.lib":null,"comment":"kept"},"Columns":[{"Name":"email","Type":"string"}]}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	columns, err := target.readColumns(context.Background(), "AwsDataCatalog", "example")
	if err != nil || len(columns) != 1 {
		t.Fatalf("null parameter broke the listing: %v %v", columns, err)
	}
	detail, err := target.ReadTableDetail(context.Background(), &enginepb.ObjectRef{Schema: "example", Table: "events"})
	if err != nil || detail.Metadata.Comment == nil || *detail.Metadata.Comment != "kept" {
		t.Fatalf("null parameter broke the detail or dropped the comment: %+v %v", detail, err)
	}
}

type staticResponse string

func (body staticResponse) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
}

// A REST-JSON request names its operation only in the SDK's request context.
func TestMetadataTransportPicksOperationsFromTheSDKContext(t *testing.T) {
	const listing = `{"TableMetadataList":[{"Parameters":{"inputformat":null,"comment":"kept"}}]}`
	for operation, stripped := range map[string]bool{
		"ListTableMetadata": true, "GetTableMetadata": true, "ListDatabases": true, "GetDatabase": true, "GetQueryResults": false,
	} {
		ctx := middleware.WithOperationName(context.Background(), operation)
		request := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://athena.example/data-catalogs/c/databases/d/tables", nil)
		response, err := metadataTransport{next: staticResponse(listing)}.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		if got := !strings.Contains(string(body), `"inputformat"`); got != stripped {
			t.Errorf("%s: null parameter stripped = %v, want %v: %s", operation, got, stripped, body)
		}
	}
}
