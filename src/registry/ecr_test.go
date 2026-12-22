package registry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/smithy-go"
	"github.com/hexops/autogold/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryInfoFromURLSucceeds(t *testing.T) {
	cases := []struct {
		test     string
		url      string
		expected autogold.Value
	}{
		{
			test: "Url with label",
			url:  "123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo:latest",
			expected: autogold.Expect(ImageReference{
				RegistryID: "123456789012", Region: "us-west-2",
				Name: "test-repo",
				Tag:  "latest",
			}),
		},
		{
			test: "Url with digest",
			url:  "123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo@sha256:hash",
			expected: autogold.Expect(ImageReference{
				RegistryID: "123456789012", Region: "us-west-2",
				Name:   "test-repo",
				Digest: "sha256:hash",
			}),
		},
		{
			test: "Url with tag and digest",
			url:  "123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo:tagged@sha256:hash",
			expected: autogold.Expect(ImageReference{
				RegistryID: "123456789012", Region: "us-west-2",
				Name:   "test-repo",
				Digest: "sha256:hash",
				Tag:    "tagged",
			}),
		},
		{
			test: "Url without label",
			url:  "123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo",
			expected: autogold.Expect(ImageReference{
				RegistryID: "123456789012", Region: "us-west-2",
				Name: "test-repo",
			}),
		},
	}

	for _, c := range cases {
		t.Run(c.test, func(t *testing.T) {
			info, err := ParseReferenceFromURL(c.url)
			require.NoError(t, err)
			c.expected.Equal(t, info)
		})
	}
}

func TestRegistryInfoFromURLFails(t *testing.T) {
	url := "123456789012.dkr.ecr.us-west-2.amazonaws.com"

	info, err := ParseReferenceFromURL(url)
	require.ErrorContains(t, err, "invalid registry URL")

	assert.Equal(t, ImageReference{}, info)
}

// describeImagesServer starts a fake ECR endpoint that records the image
// identifiers sent to DescribeImages and responds with the given digest.
func describeImagesServer(t *testing.T, digest string) (*RegistryScan, *[]map[string]string) {
	t.Helper()

	var requested []map[string]string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			ImageIDs []map[string]string `json:"imageIds"`
		}

		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Errorf("could not decode DescribeImages request: %v", err)
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		requested = append(requested, input.ImageIDs...)

		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = io.WriteString(w, `{"imageDetails":[{"imageDigest":"`+digest+`"}]}`)
	}))
	t.Cleanup(server.Close)

	client := ecr.New(ecr.Options{
		Region:       "us-west-2",
		BaseEndpoint: aws.String(server.URL),
		Credentials:  aws.AnonymousCredentials{},
	})

	return &RegistryScan{Client: client}, &requested
}

func TestGetLabelDigest(t *testing.T) {
	t.Run("Looks up a tagged image by its tag", func(t *testing.T) {
		scan, requested := describeImagesServer(t, "sha256:resolved")

		ref, err := ParseReferenceFromURL("123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo:latest")
		require.NoError(t, err)

		digestRef, err := scan.GetLabelDigest(t.Context(), ref)
		require.NoError(t, err)

		assert.Equal(t, []map[string]string{{"imageTag": "latest"}}, *requested)
		assert.Equal(t, "sha256:resolved", digestRef.Digest)
		assert.Empty(t, digestRef.Tag)
	})

	t.Run("Looks up an image pinned by digest by its digest", func(t *testing.T) {
		scan, requested := describeImagesServer(t, "sha256:pinned")

		ref, err := ParseReferenceFromURL("123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo@sha256:pinned")
		require.NoError(t, err)

		digestRef, err := scan.GetLabelDigest(t.Context(), ref)
		require.NoError(t, err)

		assert.Equal(t, []map[string]string{{"imageDigest": "sha256:pinned"}}, *requested)
		assert.Equal(t, "sha256:pinned", digestRef.Digest)
	})

	t.Run("Looks up an image with tag and digest by its digest", func(t *testing.T) {
		scan, requested := describeImagesServer(t, "sha256:pinned")

		ref, err := ParseReferenceFromURL("123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo:latest@sha256:pinned")
		require.NoError(t, err)

		digestRef, err := scan.GetLabelDigest(t.Context(), ref)
		require.NoError(t, err)

		assert.Equal(t, []map[string]string{{"imageDigest": "sha256:pinned"}}, *requested)
		assert.Equal(t, "sha256:pinned", digestRef.Digest)
	})
}

func setupRetryTest(wrappedReturnValue bool, wrappedError error, retryPolicyFunc ...func(wrapped RetryPolicyFunc) RetryPolicyFunc) (func(*testing.T, bool), RetryPolicyFunc) {
	wrappedCalled := false
	opts := ecr.ImageScanCompleteWaiterOptions{}
	opts.Retryable = func(_ context.Context, _ *ecr.DescribeImageScanFindingsInput, _ *ecr.DescribeImageScanFindingsOutput, _ error) (bool, error) {
		wrappedCalled = true
		return wrappedReturnValue, wrappedError
	}
	withRetryPolicy(retryPolicyFunc...)(&opts)

	return func(t *testing.T, expected bool) {
		t.Helper()
		assert.Equal(t, expected, wrappedCalled, "Calling wrapped function: expected %t but was %t", expected, wrappedCalled)
	}, opts.Retryable
}

func TestRetryOnScanNotFound(t *testing.T) {
	t.Run("Returns true for ScanNotFoundException", func(t *testing.T) {
		assertCalled, retry := setupRetryTest(false, nil, retryOnScanNotFound)

		scanNotFoundErr := &smithy.GenericAPIError{
			Code:    "ScanNotFoundException",
			Message: "Scan not found",
		}

		shouldRetry, err := retry(t.Context(), nil, nil, scanNotFoundErr)

		assert.True(t, shouldRetry, "Should retry on ScanNotFoundException")
		require.NoError(t, err, "Should not return an error")
		assertCalled(t, false)
	})

	t.Run("Delegates to wrapped function for other API errors", func(t *testing.T) {
		assertWrapped, retry := setupRetryTest(true, errors.New("wrapped error"), retryOnScanNotFound)

		otherErr := &smithy.GenericAPIError{
			Code:    "OtherError",
			Message: "Some other error",
		}

		shouldRetry, err := retry(t.Context(), nil, nil, otherErr)

		assert.True(t, shouldRetry, "Should return wrapped function's retry decision")
		require.EqualError(t, err, "wrapped error", "Should return wrapped function's error")
		assertWrapped(t, true)
	})

	t.Run("Delegates to wrapped function for non-API errors", func(t *testing.T) {
		assertWrapped, retry := setupRetryTest(false, nil, retryOnScanNotFound)

		nonAPIErr := errors.New("non-API error")

		shouldRetry, err := retry(t.Context(), nil, nil, nonAPIErr)

		assert.False(t, shouldRetry, "Should return wrapped function's retry decision")
		require.NoError(t, err, "Should return wrapped function's error")
		assertWrapped(t, true)
	})

	t.Run("Works well with others: ScanNotFoundException retries even when fastFailOnAccessDenied is in the chain", func(t *testing.T) {
		assertWrapped, retry := setupRetryTest(false, nil, fastFailOnAccessDenied, retryOnScanNotFound)

		scanNotFoundErr := &smithy.GenericAPIError{
			Code:    "ScanNotFoundException",
			Message: "Scan not found",
		}

		shouldRetry, err := retry(t.Context(), nil, nil, scanNotFoundErr)

		assert.True(t, shouldRetry, "Should retry on ScanNotFoundException")
		require.NoError(t, err, "Should not return an error")
		assertWrapped(t, false) // retryOnScanNotFound short-circuits before reaching wrapped
	})
}

func TestWithRetryPolicy(t *testing.T) {
	t.Run("Policies execute in listed order: first policy sees errors first", func(t *testing.T) {
		// fastFailOnAccessDenied is listed first, so it must execute first and
		// short-circuit before retryOnScanNotFound is reached.
		opts := ecr.ImageScanCompleteWaiterOptions{}
		opts.Retryable = func(_ context.Context, _ *ecr.DescribeImageScanFindingsInput, _ *ecr.DescribeImageScanFindingsOutput, _ error) (bool, error) {
			return true, nil
		}

		withRetryPolicy(fastFailOnAccessDenied, retryOnScanNotFound)(&opts)

		accessDeniedErr := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "Access denied"}
		shouldRetry, err := opts.Retryable(t.Context(), nil, nil, accessDeniedErr)

		assert.False(t, shouldRetry, "fastFailOnAccessDenied should short-circuit before retryOnScanNotFound")
		require.EqualError(t, err, "api error AccessDeniedException: Access denied")
	})
}

func TestFastFailOnAccessDenied(t *testing.T) {
	t.Run("Returns false for AccessDeniedException", func(t *testing.T) {
		assertCalled, retry := setupRetryTest(false, nil, fastFailOnAccessDenied)

		accessDeniedErr := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "Access denied"}

		shouldRetry, err := retry(t.Context(), nil, nil, accessDeniedErr)

		assert.False(t, shouldRetry, "Should not retry on AccessDeniedException")
		require.EqualError(t, err, "api error AccessDeniedException: Access denied", "Should return the AccessDeniedException error")
		assertCalled(t, false)
	})

	t.Run("Delegates to wrapped function for other API errors", func(t *testing.T) {
		assertWrapped, retry := setupRetryTest(true, errors.New("wrapped error"), fastFailOnAccessDenied)

		otherErr := &smithy.GenericAPIError{
			Code:    "OtherError",
			Message: "Some other error",
		}

		shouldRetry, err := retry(t.Context(), nil, nil, otherErr)

		assert.True(t, shouldRetry, "Should return wrapped function's retry decision")
		require.EqualError(t, err, "wrapped error", "Should return wrapped function's error")
		assertWrapped(t, true)
	})

	t.Run("Delegates to wrapped function for non-API errors", func(t *testing.T) {
		assertWrapped, retry := setupRetryTest(false, nil, fastFailOnAccessDenied)

		nonAPIErr := errors.New("non-API error")

		shouldRetry, err := retry(t.Context(), nil, nil, nonAPIErr)

		assert.False(t, shouldRetry, "Should return wrapped function's retry decision")
		require.NoError(t, err, "Should return wrapped function's error")
		assertWrapped(t, true)
	})
}
