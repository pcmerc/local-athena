package awscfg

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// FakeSTS answers AssumeRole with credentials of its own, and notes who
// asked: the key ID each call was signed with, and its form.
type FakeSTS struct {
	mu    sync.Mutex
	Calls []url.Values
	Keys  []string
}

func (f *FakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	signer, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="), "/")
	f.mu.Lock()
	f.Calls = append(f.Calls, r.PostForm)
	f.Keys = append(f.Keys, signer)
	f.mu.Unlock()
	if r.PostForm.Get("Action") != "AssumeRole" {
		http.Error(w, "<ErrorResponse><Error><Code>InvalidAction</Code></Error></ErrorResponse>", 400)
		return
	}
	w.Header().Set("Content-Type", "text/xml")
	fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>
<Credentials><AccessKeyId>ASIAROLEEXAMPLE</AccessKeyId><SecretAccessKey>rolesecret</SecretAccessKey><SessionToken>roletoken</SessionToken><Expiration>%s</Expiration></Credentials>
<AssumedRoleUser><Arn>arn:aws:sts::111111111111:assumed-role/LogReader/local-athena</Arn><AssumedRoleId>AROAEXAMPLE:local-athena</AssumedRoleId></AssumedRoleUser>
</AssumeRoleResult></AssumeRoleResponse>`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
}

func env(t *testing.T, sts string) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIABASEEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "basesecret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_ENDPOINT_URL_STS", sts)
}

func TestAssumeRole(t *testing.T) {
	fake := &FakeSTS{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	env(t, srv.URL)
	ctx := context.Background()

	cfg, err := Load(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := cfg.Credentials.Retrieve(ctx); err != nil || c.AccessKeyID != "AKIABASEEXAMPLE" {
		t.Fatalf("no role: %+v %v", c, err)
	}

	role := "arn:aws:iam::111111111111:role/logs/LogReader"
	cfg, err = Load(ctx, Options{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		c, err := cfg.Credentials.Retrieve(ctx)
		if err != nil || c.AccessKeyID != "ASIAROLEEXAMPLE" || c.SessionToken != "roletoken" {
			t.Fatalf("role: %+v %v", c, err)
		}
	}
	// Another client of the same role shares its credentials.
	cfg2, err := Load(ctx, Options{Role: role, Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := cfg2.Credentials.Retrieve(ctx); err != nil || c.AccessKeyID != "ASIAROLEEXAMPLE" || cfg2.Region != "eu-west-1" {
		t.Fatalf("second client: %+v %v %s", c, err, cfg2.Region)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("%d AssumeRole calls: the credentials are not kept until they run out", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Get("RoleArn") != role || call.Get("RoleSessionName") != SessionName || fake.Keys[0] != "AKIABASEEXAMPLE" {
		t.Errorf("call %v signed by %s", call, fake.Keys[0])
	}

	// A role that is not one is refused before anything is asked.
	for _, bad := range []string{
		"arn:aws:iam::1111:role/x",
		"arn:aws:iam::111111111111:user/bob",
		"arn:aws:sts::111111111111:assumed-role/x/y",
		"arn:aws:iam::111111111111:role/",
		"arn:aws:iam::111111111111:role/a//b",
		"arn:aws:iam::111111111111:role/a b",
		"arn:aws:iam::111111111111:role/a&b",
		"arn:evil:iam::111111111111:role/x",
		"LogReader",
	} {
		if _, err := Load(ctx, Options{Role: bad}); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	for _, good := range []string{"arn:aws-us-gov:iam::111111111111:role/x", "arn:aws-cn:iam::111111111111:role/a/b/Name+=,.@_-"} {
		if err := CheckRole(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	if len(fake.Calls) != 1 {
		t.Errorf("a refused role was asked for")
	}
}
