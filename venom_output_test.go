package venom

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCleanUpSecrets(t *testing.T) {
	v := New()
	ts := TestSuite{
		Name:    "HTTP Auth Test",
		Secrets: []string{"basic_auth_password"},
		Vars: H{
			"url":                 "http://127.0.0.1:8000",
			"basic_auth_user":     "testuser",
			"basic_auth_password": "my_secret",
		},
		TestCases: []TestCase{
			{
				TestCaseInput: TestCaseInput{
					Name: "GET with credentials",
					Vars: H{
						"basic_auth_password": "my_secret",
					},
				},
				TestStepResults: []TestStepResult{
					{
						Name: "GET-with-credentials",
						InputVars: map[string]string{
							"basic_auth_user":     "testuser",
							"basic_auth_password": "my_secret",
						},
						Raw: []byte(`type: http
basic_auth_password: "{{.basic_auth_password}}"
`),
						Interpolated: []byte(`type: http
basic_auth_password: my_secret
basic_auth_user: testuser
method: GET
`),
						Systemout: "Authorization: Basic dGVzdHVzZXI6bXlfc2VjcmV0",
					},
				},
			},
		},
	}

	cleaned := v.CleanUpSecrets(ts)

	assert.Equal(t, "__hidden__", cleaned.Vars["basic_auth_password"])
	assert.Equal(t, "testuser", cleaned.Vars["basic_auth_user"])

	result := cleaned.TestCases[0].TestStepResults[0]
	assert.Equal(t, "__hidden__", result.InputVars["basic_auth_password"])
	assert.NotContains(t, string(result.Raw.([]byte)), "my_secret")
	assert.NotContains(t, string(result.Interpolated.([]byte)), "my_secret")
	assert.NotContains(t, result.Systemout, "my_secret")
	assert.NotContains(t, result.Systemout, "dGVzdHVzZXI6bXlfc2VjcmV0")

	data, err := json.Marshal(cleaned)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "my_secret")
}

func TestHideSensitiveBytes(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKey("secrets"), []string{"my_secret"})

	redacted := hideSensitiveBytes(ctx, []byte("basic_auth_password: my_secret\n"))
	assert.Equal(t, "basic_auth_password: __hidden__\n", string(redacted))
}

func TestReplaceSecretsLongestFirst(t *testing.T) {
	secrets := []string{"foo", "foobar"}
	assert.Equal(t, "__hidden__", replaceSecrets("foobar", secrets))
}

func TestAppendDerivedSecretsBasicAuth(t *testing.T) {
	v := New()
	ts := TestSuite{
		Secrets: []string{"basic_auth_password"},
		Vars: H{
			"basic_auth_user":     "testuser",
			"basic_auth_password": "my_secret",
		},
	}
	ctx := v.processSecrets(context.Background(), &ts, nil)
	secrets := ctx.Value(ContextKey("secrets")).([]string)

	token := base64.StdEncoding.EncodeToString([]byte("testuser:my_secret"))
	found := false
	for _, s := range secrets {
		if s == token {
			found = true
			break
		}
	}
	assert.True(t, found, "basic auth token should be registered as a derived secret")
	assert.Equal(t, "__hidden__", HideSensitive(ctx, token))
}

func TestAppendDerivedSecretsFromTestCaseVars(t *testing.T) {
	v := New()
	ts := TestSuite{
		Secrets: []string{"basic_auth_password"},
		Vars:    H{},
		TestCases: []TestCase{
			{
				TestCaseInput: TestCaseInput{
					Vars: H{
						"basic_auth_user":     "testuser",
						"basic_auth_password": "my_secret",
					},
				},
			},
		},
	}
	ctx := v.processSecrets(context.Background(), &ts, &ts.TestCases[0])

	token := base64.StdEncoding.EncodeToString([]byte("testuser:my_secret"))
	assert.Equal(t, "__hidden__", HideSensitive(ctx, token))
	assert.Equal(t, "__hidden__", HideSensitive(ctx, base64.StdEncoding.EncodeToString([]byte("my_secret"))))
	assert.NotContains(t, HideSensitive(ctx, "Authorization: Basic "+token), token)
}

func TestHideSensitiveBasicAuthHeaderInCleanupContext(t *testing.T) {
	v := New()
	ts := TestSuite{
		Secrets: []string{"basic_auth_password"},
		Vars: H{
			"basic_auth_user":     "testuser",
			"basic_auth_password": "my_secret",
		},
		TestCases: []TestCase{
			{TestCaseInput: TestCaseInput{Vars: H{"basic_auth_password": "my_secret"}}},
		},
	}
	ctx := v.processSecrets(context.Background(), &ts, &ts.TestCases[0])
	out := HideSensitive(ctx, "Authorization: Basic dGVzdHVzZXI6bXlfc2VjcmV0")
	assert.NotContains(t, out, "dGVzdHVzZXI6bXlfc2VjcmV0")
}

func TestProcessSecretsUsesTestSuiteVars(t *testing.T) {
	v := New()
	ts := TestSuite{
		Secrets: []string{"token"},
		Vars: H{
			"token": "secret-value",
		},
	}

	ctx := v.processSecrets(context.Background(), &ts, nil)
	assert.Equal(t, "__hidden__", HideSensitive(ctx, "secret-value"))
}

func TestOutputUsesOriginalTestCaseName(t *testing.T) {
	tc := TestCase{TestCaseInput: TestCaseInput{Name: "Zhuang-Tai"}, originalName: "状態 check"}
	tests := Tests{TestSuites: []TestSuite{{Name: "suite", TestCases: []TestCase{tc}}}}

	xmlData, err := outputXMLFormat(tests, 0)
	require.NoError(t, err)
	assert.Contains(t, string(xmlData), `name="状態 check"`)
	assert.NotContains(t, string(xmlData), "Zhuang-Tai")

	tapData, err := outputTapFormat(tests)
	require.NoError(t, err)
	assert.Contains(t, string(tapData), "suite / 状態 check")

	// "#" would start a TAP directive and a newline would end the line.
	tricky := TestCase{TestCaseInput: TestCaseInput{Name: "x"}, originalName: "retry # SKIP flaky\nnot ok 9"}
	tapData, err = outputTapFormat(Tests{TestSuites: []TestSuite{{Name: `a\b`, TestCases: []TestCase{tricky}}}})
	require.NoError(t, err)
	assert.Contains(t, string(tapData), `ok 1 - a\\b / retry \# SKIP flaky not ok 9`+"\n")
	assert.NotContains(t, string(tapData), "\nnot ok 9")

	// TestCase built without parsing has no originalName: fall back to Name.
	assert.Equal(t, "plain", TestCase{TestCaseInput: TestCaseInput{Name: "plain"}}.displayName())
}

func TestOutputResultUsesOriginalTestCaseNameInAllFormats(t *testing.T) {
	for _, format := range []string{"json", "yaml", "xml", "tap"} {
		t.Run(format, func(t *testing.T) {
			v := New()
			v.PrintFunc = func(string, ...interface{}) (int, error) { return 0, nil }
			v.OutputDir = t.TempDir()
			v.OutputFormat = format
			v.Tests.TestSuites = []TestSuite{{
				Name:     "suite",
				Filepath: "state.yml",
				TestCases: []TestCase{{
					TestCaseInput: TestCaseInput{Name: "Zhuang-Tai"},
					originalName:  "状態 check",
					IsEvaluated:   true,
				}},
			}}

			require.NoError(t, v.OutputResult())

			data, err := os.ReadFile(filepath.Join(v.OutputDir, "test_results_state."+format))
			require.NoError(t, err)
			assert.Contains(t, string(data), "状態 check")
			assert.NotContains(t, string(data), "Zhuang-Tai")
			// The slug is still needed internally (variable prefixes), so v.Tests must keep it.
			assert.Equal(t, "Zhuang-Tai", v.Tests.TestSuites[0].TestCases[0].Name)
		})
	}
}

func TestWithDisplayNamesDoesNotModifyInput(t *testing.T) {
	in := []TestCase{{TestCaseInput: TestCaseInput{Name: "a-b"}, originalName: "a b"}}
	out := withDisplayNames(in)
	assert.Equal(t, "a b", out[0].Name)
	assert.Equal(t, "a-b", in[0].Name)
}
