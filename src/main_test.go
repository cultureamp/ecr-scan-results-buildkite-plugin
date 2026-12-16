package main

import (
	"testing"
	"time"

	"github.com/kelseyhightower/envconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigParsing(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		setRequiredEnv(t)

		var c Config
		require.NoError(t, envconfig.Process("", &c))

		assert.False(t, c.FailBuildOnPluginFailure)
		assert.Equal(t, 3*time.Minute, c.MaxWaitTime)
	})

	t.Run("reads Buildkite-prefixed plugin configuration", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("BUILDKITE_PLUGIN_ECR_SCAN_RESULTS_FAIL_BUILD_ON_PLUGIN_FAILURE", "true")
		t.Setenv("BUILDKITE_PLUGIN_ECR_SCAN_RESULTS_MAX_WAIT_TIME", "5m")

		var c Config
		require.NoError(t, envconfig.Process("", &c))

		assert.True(t, c.FailBuildOnPluginFailure)
		assert.Equal(t, 5*time.Minute, c.MaxWaitTime)
	})
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name      string
		criticals int32
		highs     int32
		wait      time.Duration
		wantError string
	}{
		{name: "zero thresholds", wait: time.Second},
		{name: "positive thresholds", criticals: 1, highs: 2, wait: time.Second},
		{name: "negative critical threshold", criticals: -1, wait: time.Second, wantError: "max-criticals must be greater than or equal to 0"},
		{name: "negative high threshold", highs: -1, wait: time.Second, wantError: "max-highs must be greater than or equal to 0"},
		{name: "zero wait", wantError: "max-wait-time must be a positive duration"},
		{name: "negative wait", wait: -time.Second, wantError: "max-wait-time must be a positive duration"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Config{
				CriticalSeverityThreshold: tt.criticals,
				HighSeverityThreshold:     tt.highs,
				MaxWaitTime:               tt.wait,
			}

			err := c.validate()
			if tt.wantError == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.wantError)
			}
		})
	}
}

func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BUILDKITE_JOB_ID", "job-id")
	t.Setenv("BUILDKITE_PLUGIN_ECR_SCAN_RESULTS_IMAGE_NAME", "123456789012.dkr.ecr.us-west-2.amazonaws.com/test-repo:latest")
}
