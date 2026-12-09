// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package meshinit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/hashicorp/consul-ecs/awsutil"
	"github.com/hashicorp/consul-ecs/config"
	"github.com/hashicorp/consul-ecs/internal/dataplane"
	"github.com/hashicorp/consul-ecs/testutil"
	"github.com/hashicorp/consul/api"
	"github.com/hashicorp/consul/sdk/nftables"
	"github.com/hashicorp/consul/sdk/testutil/retry"
	"github.com/hashicorp/go-hclog"
	"github.com/mitchellh/cli"
	"github.com/stretchr/testify/require"
)

type fileMeta struct {
	name string
	path string
	mode int
}

func TestNoCLIFlagsSupported(t *testing.T) {
	ui := cli.NewMockUi()
	cmd := Command{UI: ui}
	code := cmd.Run([]string{"some-arg"})
	require.Equal(t, 1, code)
	require.Equal(t, "unexpected argument: some-arg\n", ui.ErrorWriter.String())
}

func TestConfigValidation(t *testing.T) {
	t.Run("CONSUL_ECS_CONFIG_JSON unset", func(t *testing.T) {
		ui := cli.NewMockUi()
		cmd := Command{UI: ui}
		code := cmd.Run(nil)
		require.Equal(t, code, 1)
		require.Contains(t, ui.ErrorWriter.String(),
			fmt.Sprintf(`invalid config: "%s" isn't populated`, config.ConfigEnvironmentVariable))

	})
	t.Run("CONSUL_ECS_CONFIG_JSON is empty json", func(t *testing.T) {
		testutil.SetECSConfigEnvVar(t, map[string]interface{}{})
		ui := cli.NewMockUi()
		cmd := Command{UI: ui}
		code := cmd.Run(nil)
		require.Equal(t, code, 1)
		require.Contains(t, ui.ErrorWriter.String(), "invalid config: 2 errors occurred:")
	})
}

// TestInjectECSStatsTags verifies exactly one ecs_task_id is appended, configured or proxy-defaults tags are kept, and nil input is safe.
func TestInjectECSStatsTags(t *testing.T) {
	taskMeta := awsutil.ECSTaskMeta{TaskARN: "arn:aws:ecs:us-east-1:123456789:task/test/abcdef"}
	tests := []struct {
		name        string
		config      map[string]interface{}
		centralTags []string
		expected    []string
	}{
		{
			name:     "nil config",
			expected: []string{"ecs_task_id=abcdef"},
		},
		{
			name: "string tags",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: []string{"existing=tag"},
			},
			expected: []string{"existing=tag", "ecs_task_id=abcdef"},
		},
		{
			name: "interface tags",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: []interface{}{"existing=tag", 123},
			},
			expected: []string{"existing=tag", "ecs_task_id=abcdef"},
		},
		{
			// Consul lowercases tag names, so any case or padding of ecs_task_id is a duplicate; ecs_task_id_suffix is not.
			name: "replaces configured ecs_task_id tags",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: []string{"ecs_task_id=stale", "existing=tag", "ECS_Task_ID=upper", " ecs_task_id =spaced", "ecs_task_id_suffix=keep"},
			},
			expected: []string{"existing=tag", "ecs_task_id_suffix=keep", "ecs_task_id=abcdef"},
		},
		{
			// A bare "ecs_task_id" (Envoy gives it the value "1") collides by name too.
			name: "replaces configured ecs_task_id interface tags",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: []interface{}{"Ecs_Task_Id=stale", "existing=tag", "ecs_task_id"},
			},
			expected: []string{"existing=tag", "ecs_task_id=abcdef"},
		},
		{
			// proxy-defaults may itself carry an ecs_task_id; the task's own ID must still win.
			name:        "inherits central tags when config has none",
			centralTags: []string{"env=prod", "ecs_task_id=central"},
			expected:    []string{"env=prod", "ecs_task_id=abcdef"},
		},
		{
			// Consul's config decoding returns a one-element list as a plain string.
			name: "single tag stored as a scalar string",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: "env=prod",
			},
			expected: []string{"env=prod", "ecs_task_id=abcdef"},
		},
		{
			// Matches Consul's merge: a key set on the registration hides the proxy-defaults value.
			name: "configured tags take precedence over central tags",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: []string{"team=a"},
			},
			centralTags: []string{"env=prod"},
			expected:    []string{"team=a", "ecs_task_id=abcdef"},
		},
		{
			// An explicit empty list is a deliberate opt-out of proxy-defaults tags, as in Consul's merge.
			name: "explicitly empty configured tags ignore central tags",
			config: map[string]interface{}{
				envoyStatsTagsConfigKey: []interface{}{},
			},
			centralTags: []string{"env=prod"},
			expected:    []string{"ecs_task_id=abcdef"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proxy := &api.AgentServiceConnectProxyConfig{Config: test.config}
			injectECSStatsTags(proxy, taskMeta, test.centralTags)
			require.Equal(t, test.expected, proxy.Config[envoyStatsTagsConfigKey])
		})
	}

	t.Run("nil proxy", func(t *testing.T) {
		require.NotPanics(t, func() {
			injectECSStatsTags(nil, taskMeta, nil)
		})
	})

	t.Run("uses current task ID", func(t *testing.T) {
		proxy := &api.AgentServiceConnectProxyConfig{}
		newTaskMeta := awsutil.ECSTaskMeta{TaskARN: "arn:aws:ecs:us-east-1:123456789:task/test/new-task-id"}
		injectECSStatsTags(proxy, newTaskMeta, nil)
		require.Equal(t, []string{"ecs_task_id=new-task-id"}, proxy.Config[envoyStatsTagsConfigKey])
	})

	t.Run("keeps registrations isolated from the source config", func(t *testing.T) {
		sourceConfig := map[string]interface{}{
			envoyStatsTagsConfigKey: []string{"existing=tag"},
		}
		firstProxy := &api.AgentServiceConnectProxyConfig{Config: sourceConfig}
		injectECSStatsTags(firstProxy, taskMeta, nil)

		secondProxy := &api.AgentServiceConnectProxyConfig{Config: sourceConfig}
		secondTaskMeta := awsutil.ECSTaskMeta{TaskARN: "arn:aws:ecs:us-east-1:123456789:task/test/second-task"}
		injectECSStatsTags(secondProxy, secondTaskMeta, nil)

		require.Equal(t, []string{"existing=tag", "ecs_task_id=abcdef"}, firstProxy.Config[envoyStatsTagsConfigKey])
		require.Equal(t, []string{"existing=tag", "ecs_task_id=second-task"}, secondProxy.Config[envoyStatsTagsConfigKey])
		require.Equal(t, []string{"existing=tag"}, sourceConfig[envoyStatsTagsConfigKey])
	})
}

// TestConstructProxyRegistrationCopiesServiceMetaAndTags verifies proxy mutations do not alter the service registration.
func TestConstructProxyRegistrationCopiesServiceMetaAndTags(t *testing.T) {
	serviceMeta := map[string]string{"owner": "team-a"}
	serviceTags := []string{"app", "production"}
	serviceRegistration := &api.CatalogRegistration{
		Service: &api.AgentService{
			ID:      "service-id",
			Service: "service-name",
			Meta:    serviceMeta,
			Tags:    serviceTags,
		},
	}
	cmd := Command{config: &config.Config{
		Proxy: &config.AgentServiceConnectProxyConfig{},
	}}

	proxyRegistration := cmd.constructProxyRegistration(
		serviceRegistration,
		awsutil.ECSTaskMeta{TaskARN: "arn:aws:ecs:us-east-1:123456789:task/test/abcdef"},
		"cluster-arn",
		nil,
	)
	proxyRegistration.Service.Meta["owner"] = "team-b"
	proxyRegistration.Service.Tags[0] = "changed"

	require.Equal(t, map[string]string{"owner": "team-a"}, serviceRegistration.Service.Meta)
	require.Equal(t, []string{"app", "production"}, serviceRegistration.Service.Tags)
}

// TestConstructProxyRegistrationWithNilProxyConfig verifies a missing proxy config gets safe defaults and the task tag.
func TestConstructProxyRegistrationWithNilProxyConfig(t *testing.T) {
	cmd := Command{config: &config.Config{}}
	serviceRegistration := &api.CatalogRegistration{
		Service: &api.AgentService{
			ID:      "service-id",
			Service: "service-name",
		},
	}

	proxyRegistration := cmd.constructProxyRegistration(
		serviceRegistration,
		awsutil.ECSTaskMeta{TaskARN: "arn:aws:ecs:us-east-1:123456789:task/test/abcdef"},
		"cluster-arn",
		nil,
	)

	require.NotNil(t, cmd.config.Proxy)
	require.Equal(t, config.DefaultPublicListenerPort, cmd.config.Proxy.GetPublicListenerPort())
	require.NotNil(t, proxyRegistration.Service.Proxy)
	require.Equal(t, config.DefaultPublicListenerPort, proxyRegistration.Service.Port)
	require.Equal(t, "ecs_task_id=abcdef", proxyRegistration.Service.Proxy.Config[envoyStatsTagsConfigKey].([]string)[0])
}

// TestFetchCentralStatsTags verifies proxy-defaults lookup, local precedence, and that failures never block registration.
func TestFetchCentralStatsTags(t *testing.T) {
	_, cfg := testutil.ConsulServer(t, nil)
	consulClient, err := api.NewClient(cfg)
	require.NoError(t, err)

	newCmd := func(proxyConfig map[string]interface{}) *Command {
		return &Command{
			log:    hclog.NewNullLogger(),
			config: &config.Config{Proxy: &config.AgentServiceConnectProxyConfig{Config: proxyConfig}},
		}
	}

	t.Run("no proxy-defaults entry", func(t *testing.T) {
		require.Nil(t, newCmd(nil).fetchCentralStatsTags(consulClient))
	})

	_, _, err = consulClient.ConfigEntries().Set(&api.ProxyConfigEntry{
		Kind:   api.ProxyDefaults,
		Name:   api.ProxyConfigGlobal,
		Config: map[string]interface{}{envoyStatsTagsConfigKey: []string{"env=prod", "region=us"}},
	}, nil)
	require.NoError(t, err)

	t.Run("proxy-defaults tags", func(t *testing.T) {
		require.Equal(t, []string{"env=prod", "region=us"}, newCmd(nil).fetchCentralStatsTags(consulClient))
	})

	// Consul stores a one-element list as a scalar; it must still come back as a tag list.
	t.Run("single proxy-defaults tag", func(t *testing.T) {
		_, _, err := consulClient.ConfigEntries().Set(&api.ProxyConfigEntry{
			Kind:   api.ProxyDefaults,
			Name:   api.ProxyConfigGlobal,
			Config: map[string]interface{}{envoyStatsTagsConfigKey: []string{"env=prod"}},
		}, nil)
		require.NoError(t, err)
		require.Equal(t, []string{"env=prod"}, newCmd(nil).fetchCentralStatsTags(consulClient))
	})

	// The lookup is skipped entirely, since Consul would ignore proxy-defaults tags here anyway.
	t.Run("task config sets its own tags", func(t *testing.T) {
		cmd := newCmd(map[string]interface{}{envoyStatsTagsConfigKey: []string{"team=a"}})
		require.Nil(t, cmd.fetchCentralStatsTags(consulClient))
	})

	// A failed lookup degrades to ecs_task_id only and must not block registration.
	t.Run("consul unreachable", func(t *testing.T) {
		unreachable, err := api.NewClient(&api.Config{Address: "127.0.0.1:1"})
		require.NoError(t, err)
		require.Nil(t, newCmd(nil).fetchCentralStatsTags(unreachable))
	})
}

// TestFetchCentralStatsTagsQueryScope verifies which partition and namespace the proxy-defaults lookup asks for,
// without needing Consul Enterprise: a stub server records the request it receives.
//
// cfg/env set the namespace and partition the *task* lives in (e.g. team-a/part-1). proxy-defaults/global exists
// once per partition and only in the default namespace, so the request must keep the task's partition but always
// ask for ns=default, never the task's namespace. That is why expNamespace is "default" even when the task is in team-a.
func TestFetchCentralStatsTagsQueryScope(t *testing.T) {
	cases := map[string]struct {
		cfg           *config.Config
		env           map[string]string
		expNamespace  string
		expPartition  string
		expHasNSParam bool
	}{
		// Consul CE rejects any ns parameter, so none may be sent.
		"CE: no namespace or partition": {
			cfg: &config.Config{},
		},
		// Without the override the lookup would search team-a, find nothing, and drop the central tags.
		"service in a non-default namespace and partition": {
			cfg: &config.Config{Service: config.ServiceRegistration{
				Namespace: "team-a",
				Partition: "part-1",
			}},
			expNamespace:  "default",
			expPartition:  "part-1",
			expHasNSParam: true,
		},
		// The partition must come from the task, not fall back to the default partition's proxy-defaults.
		"service in the default namespace of a non-default partition": {
			cfg: &config.Config{Service: config.ServiceRegistration{
				Namespace: "default",
				Partition: "part-1",
			}},
			expNamespace:  "default",
			expPartition:  "part-1",
			expHasNSParam: true,
		},
		// Gateways take namespace/partition from the gateway config rather than the service config.
		"gateway in a non-default namespace and partition": {
			cfg: &config.Config{Gateway: &config.GatewayRegistration{
				Kind:      api.ServiceKindMeshGateway,
				Namespace: "team-a",
				Partition: "part-1",
			}},
			expNamespace:  "default",
			expPartition:  "part-1",
			expHasNSParam: true,
		},
		// Only env vars set: api.NewClient falls back to CONSUL_NAMESPACE/CONSUL_PARTITION when the config is empty.
		"namespace and partition only from environment": {
			cfg: &config.Config{},
			env: map[string]string{
				api.HTTPNamespaceEnvName: "team-a",
				api.HTTPPartitionEnvName: "part-1",
			},
			expNamespace:  "default",
			expPartition:  "part-1",
			expHasNSParam: true,
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			var gotPath string
			var gotQuery url.Values
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotQuery = r.URL.Path, r.URL.Query()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"Kind":"proxy-defaults","Name":"global","Config":{"envoy_stats_tags":["env=prod"]}}`))
			}))
			t.Cleanup(srv.Close)

			// Built like setupConsulAPIClient, so the client's default partition/namespace are the task's.
			clientCfg := c.cfg.ClientConfig()
			clientCfg.Address = strings.TrimPrefix(srv.URL, "http://")
			consulClient, err := api.NewClient(clientCfg)
			require.NoError(t, err)

			cmd := &Command{log: hclog.NewNullLogger(), config: c.cfg}
			require.Equal(t, []string{"env=prod"}, cmd.fetchCentralStatsTags(consulClient))

			require.Equal(t, "/v1/config/proxy-defaults/global", gotPath)
			require.Equal(t, c.expHasNSParam, gotQuery.Has("ns"))
			require.Equal(t, c.expNamespace, gotQuery.Get("ns"))
			require.Equal(t, c.expPartition, gotQuery.Get("partition"))
		})
	}
}

// TestFetchCentralStatsTagsStalledServer verifies a Consul server that never answers cannot block mesh-init:
// the lookup gives up after proxyDefaultsLookupTimeout and registration continues without central tags.
func TestFetchCentralStatsTagsStalledServer(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	orig := proxyDefaultsLookupTimeout
	proxyDefaultsLookupTimeout = 200 * time.Millisecond
	t.Cleanup(func() { proxyDefaultsLookupTimeout = orig })

	consulClient, err := api.NewClient(&api.Config{Address: strings.TrimPrefix(srv.URL, "http://")})
	require.NoError(t, err)
	cmd := &Command{log: hclog.NewNullLogger(), config: &config.Config{}}

	start := time.Now()
	require.Nil(t, cmd.fetchCentralStatsTags(consulClient))
	require.Less(t, time.Since(start), 5*time.Second)
}

// Note: this test cannot currently run in parallel with other tests
// because it sets environment variables (e.g. ECS metadata URI and Consul's HTTP addr)
// that could not be shared if another test were to run in parallel.
func TestRun(t *testing.T) {
	family := "family-SERVICE-name"
	serviceName := "service-name"
	testRegion := "us-west-2"
	testZone := "us-west-2b"

	cases := map[string]struct {
		servicePort                 int
		upstreams                   []config.Upstream
		expUpstreams                []api.Upstream
		tags                        []string
		expTags                     []string
		additionalMeta              map[string]string
		expAdditionalMeta           map[string]string
		serviceName                 string
		expServiceName              string
		proxyPort                   int
		proxyStatsTags              []string
		centralStatsTags            []string
		healthSyncContainers        []string
		expectedDataplaneConfigJSON string
		skipServerWatch             bool
		enableConsulDNS             bool
		enableTProxy                bool
		missingAWSRegion            bool

		consulLogin config.ConsulLogin
	}{
		"basic service": {
			skipServerWatch:  true,
			missingAWSRegion: true,
		},
		"service with port": {
			servicePort:     8080,
			proxyPort:       21000,
			skipServerWatch: true,
		},
		"service with upstreams": {
			skipServerWatch: true,
			upstreams: []config.Upstream{
				{
					DestinationName: "upstream1",
					LocalBindPort:   1234,
				},
				{
					DestinationName: "upstream2",
					LocalBindPort:   1235,
				},
			},
			expUpstreams: []api.Upstream{
				{
					DestinationType: "service",
					DestinationName: "upstream1",
					LocalBindPort:   1234,
				},
				{
					DestinationType: "service",
					DestinationName: "upstream2",
					LocalBindPort:   1235,
				},
			},
		},
		"service with one healthy healthSyncContainer": {
			skipServerWatch:      true,
			healthSyncContainers: []string{"container-1"},
		},
		"service with two healthy healthSyncContainers": {
			skipServerWatch:      true,
			healthSyncContainers: []string{"container-1", "container-2"},
		},
		"service with tags": {
			skipServerWatch: true,
			tags:            []string{"tag1", "tag2"},
			expTags:         []string{"tag1", "tag2"},
		},
		// The registered proxy should retain this configured tag and add its ECS task ID.
		"service with existing Envoy stats tags": {
			skipServerWatch: true,
			proxyStatsTags:  []string{"custom_tag=custom_value"},
		},
		// proxy-defaults tags would be lost once ecs_task_id is set on the registration, so mesh-init copies them in.
		"service inheriting Envoy stats tags from proxy-defaults": {
			skipServerWatch:  true,
			centralStatsTags: []string{"env=prod"},
		},
		// Task-level tags hide proxy-defaults ones, matching Consul's own merge; mesh-init skips the lookup.
		"service Envoy stats tags take precedence over proxy-defaults": {
			skipServerWatch:  true,
			proxyStatsTags:   []string{"custom_tag=custom_value"},
			centralStatsTags: []string{"env=prod"},
		},
		// proxy-defaults are readable by any token; this runs the lookup with the task's login token.
		"auth method enabled with proxy-defaults Envoy stats tags": {
			centralStatsTags: []string{"env=prod"},
			consulLogin: config.ConsulLogin{
				Datacenter:    "dc1",
				Enabled:       true,
				IncludeEntity: true,
			},
		},
		"service with additional metadata": {
			skipServerWatch:   true,
			additionalMeta:    map[string]string{"a": "1", "b": "2"},
			expAdditionalMeta: map[string]string{"a": "1", "b": "2"},
		},
		"service with service name": {
			skipServerWatch: true,
			serviceName:     serviceName,
			expServiceName:  serviceName,
		},
		"auth method enabled": {
			consulLogin: config.ConsulLogin{
				Datacenter:    "dc1",
				Enabled:       true,
				IncludeEntity: true,
				Meta: map[string]string{
					"unittest-tag": "12345",
				},
			},
		},
		"service with TProxy enabled": {
			skipServerWatch: true,
			enableTProxy:    true,
		},
		"service with TProxy and Consul DNS enabled": {
			skipServerWatch: true,
			enableTProxy:    true,
			enableConsulDNS: true,
		},
	}

	for name, c := range cases {
		c := c
		t.Run(name, func(t *testing.T) {
			var (
				taskARN          = "arn:aws:ecs:us-east-1:123456789:task/test/abcdef"
				expectedTaskMeta = map[string]string{
					"task-id":  "abcdef",
					"task-arn": taskARN,
					"source":   "consul-ecs",
				}
				expectedServiceName = strings.ToLower(family)
				expectedPartition   = ""
				expectedNamespace   = ""
			)

			if testutil.EnterpriseFlag() {
				expectedPartition = "default"
				expectedNamespace = "default"
			}

			for k, v := range c.expAdditionalMeta {
				expectedTaskMeta[k] = v
			}

			expectedTags := c.expTags
			if expectedTags == nil {
				expectedTags = []string{}
			}

			if c.expServiceName != "" {
				expectedServiceName = c.expServiceName
			}

			if c.proxyPort == 0 {
				c.proxyPort = config.DefaultPublicListenerPort
			}

			for i := range c.upstreams {
				c.upstreams[i].DestinationType = "service"
				c.upstreams[i].DestinationPartition = expectedPartition
				c.upstreams[i].DestinationNamespace = expectedNamespace
			}
			for i := range c.expUpstreams {
				c.expUpstreams[i].DestinationPartition = expectedPartition
				c.expUpstreams[i].DestinationNamespace = expectedNamespace
			}
			expectedStatsTags := make([]interface{}, 0, len(c.proxyStatsTags)+len(c.centralStatsTags)+1)
			sourceStatsTags := c.proxyStatsTags
			if sourceStatsTags == nil {
				sourceStatsTags = c.centralStatsTags
			}
			for _, tag := range sourceStatsTags {
				expectedStatsTags = append(expectedStatsTags, tag)
			}
			expectedStatsTags = append(expectedStatsTags, "ecs_task_id=abcdef")

			var srvConfig testutil.ServerConfigCallback
			if c.consulLogin.Enabled {
				// Enable ACLs to test with the auth method
				srvConfig = testutil.ConsulACLConfigFn
			}

			// Start a Consul server. This sets the CONSUL_HTTP_ADDR for `consul connect envoy -bootstrap`.
			server, cfg := testutil.ConsulServer(t, srvConfig)
			consulClient, err := api.NewClient(cfg)
			require.NoError(t, err)

			if c.centralStatsTags != nil {
				_, _, err := consulClient.ConfigEntries().Set(&api.ProxyConfigEntry{
					Kind:   api.ProxyDefaults,
					Name:   api.ProxyConfigGlobal,
					Config: map[string]interface{}{envoyStatsTagsConfigKey: c.centralStatsTags},
				}, nil)
				require.NoError(t, err)
			}

			// Set up ECS container metadata server. This sets ECS_CONTAINER_METADATA_URI_V4.
			taskMetadataResponse := &awsutil.ECSTaskMeta{
				Cluster:          "test",
				TaskARN:          taskARN,
				Family:           family,
				AvailabilityZone: testZone,
			}
			taskMetaRespStr, err := constructTaskMetaResponseString(taskMetadataResponse)
			require.NoError(t, err)

			var currentTaskMetaResp atomic.Value
			currentTaskMetaResp.Store(taskMetaRespStr)
			testutil.TaskMetaServer(t, testutil.TaskMetaHandlerFn(t,
				func() string {
					return currentTaskMetaResp.Load().(string)
				},
			))

			if c.consulLogin.Enabled {
				fakeAws := testutil.AuthMethodInit(t, consulClient, expectedServiceName, config.DefaultAuthMethodName, nil)

				// Use the fake local AWS server.
				c.consulLogin.STSEndpoint = fakeAws.URL + "/sts"

				registerNode(t, consulClient, *taskMetadataResponse, expectedPartition)
			}

			ui := cli.NewMockUi()
			cmd := Command{UI: ui}

			envoyBootstrapDir := testutil.TempDir(t)
			dataplaneConfigJSONFile := filepath.Join(envoyBootstrapDir, dataplaneConfigFileName)
			expectedFileMeta := []*fileMeta{
				{
					name: "consul-ecs",
					path: filepath.Join(envoyBootstrapDir, "consul-ecs"),
					mode: 0755,
				},
				{
					name: dataplaneConfigFileName,
					path: dataplaneConfigJSONFile,
					mode: 0444,
				},
			}

			_, serverGRPCPort := testutil.GetHostAndPortFromAddress(server.GRPCAddr)
			_, serverHTTPPort := testutil.GetHostAndPortFromAddress(server.HTTPAddr)

			var proxyStatsTagConfig map[string]interface{}
			if c.proxyStatsTags != nil {
				proxyStatsTagConfig = map[string]interface{}{
					envoyStatsTagsConfigKey: c.proxyStatsTags,
				}
			}

			consulEcsConfig := &config.Config{
				LogLevel:             "DEBUG",
				BootstrapDir:         envoyBootstrapDir,
				HealthSyncContainers: c.healthSyncContainers,
				ConsulLogin:          c.consulLogin,
				ConsulServers: config.ConsulServers{
					Hosts: "127.0.0.1",
					GRPC: config.GRPCSettings{
						Port: serverGRPCPort,
					},
					HTTP: config.HTTPSettings{
						Port: serverHTTPPort,
					},
					SkipServerWatch: c.skipServerWatch,
				},
				Proxy: &config.AgentServiceConnectProxyConfig{
					PublicListenerPort: c.proxyPort,
					Upstreams:          c.upstreams,
					Config:             proxyStatsTagConfig,
				},
				Service: config.ServiceRegistration{
					Name: c.serviceName,
					Port: c.servicePort,
					Tags: c.tags,
					Meta: c.additionalMeta,
				},
				TransparentProxy: config.TransparentProxyConfig{
					Enabled: c.enableTProxy,
					ConsulDNS: config.ConsulDNS{
						Enabled: c.enableConsulDNS,
					},
				},
			}

			var mockProvider *mockTrafficRedirectionProvider
			if c.enableTProxy {
				mockProvider = &mockTrafficRedirectionProvider{applyCalled: false}
				cmd.trafficRedirectionProvider = mockProvider

				if c.enableConsulDNS {
					etcResolvFile, err := os.CreateTemp("", "")
					require.NoError(t, err)
					t.Cleanup(func() {
						_ = os.Remove(etcResolvFile.Name())
					})

					cmd.etcResolvConfFile = etcResolvFile.Name()
				}
			}

			if testutil.EnterpriseFlag() {
				consulEcsConfig.Service.Namespace = expectedNamespace
				consulEcsConfig.Service.Partition = expectedPartition
			}
			testutil.SetECSConfigEnvVar(t, consulEcsConfig)

			if !c.missingAWSRegion {
				t.Setenv(awsutil.AWSRegionEnvVar, testRegion)
			}

			code := cmd.Run(nil)
			require.Equal(t, code, 0, ui.ErrorWriter.String())

			expServiceID := fmt.Sprintf("%s-abcdef", expectedServiceName)
			expSidecarServiceID := fmt.Sprintf("%s-abcdef-sidecar-proxy", expectedServiceName)

			expectedNodeName := "arn:aws:ecs:us-east-1:123456789:cluster/test"
			expectedAddress := "127.0.0.1"

			var localityParams *api.Locality
			if !c.missingAWSRegion {
				localityParams = &api.Locality{
					Region: testRegion,
					Zone:   testZone,
				}
			}

			expectedService := &api.CatalogService{
				Node:           expectedNodeName,
				NodeMeta:       getNodeMeta(),
				Address:        expectedAddress,
				ServiceID:      expServiceID,
				ServiceName:    expectedServiceName,
				ServicePort:    c.servicePort,
				ServiceMeta:    expectedTaskMeta,
				ServiceTags:    expectedTags,
				ServiceAddress: expectedAddress,
				Datacenter:     "dc1",
				ServiceWeights: api.Weights{
					Passing: 1,
					Warning: 1,
				},
				ServiceProxy:    &api.AgentServiceConnectProxyConfig{},
				Partition:       expectedPartition,
				Namespace:       expectedNamespace,
				ServiceLocality: localityParams,
			}

			expectedProxy := &api.CatalogService{
				Node:           expectedNodeName,
				NodeMeta:       getNodeMeta(),
				Address:        expectedAddress,
				ServiceID:      expSidecarServiceID,
				ServiceName:    fmt.Sprintf("%s-sidecar-proxy", expectedServiceName),
				ServicePort:    c.proxyPort,
				ServiceAddress: expectedAddress,
				ServiceProxy: &api.AgentServiceConnectProxyConfig{
					DestinationServiceName: expectedServiceName,
					DestinationServiceID:   expServiceID,
					LocalServicePort:       c.servicePort,
					Config: map[string]interface{}{
						envoyStatsTagsConfigKey: expectedStatsTags,
					},
					Upstreams: c.expUpstreams,
				},
				ServiceMeta: expectedTaskMeta,
				ServiceTags: expectedTags,
				Datacenter:  "dc1",
				ServiceWeights: api.Weights{
					Passing: 1,
					Warning: 1,
				},
				Partition:       expectedPartition,
				Namespace:       expectedNamespace,
				ServiceLocality: localityParams,
			}

			if c.enableTProxy {
				expectedProxy.ServiceProxy.Mode = api.ProxyModeTransparent
			}

			expectedServiceChecks := api.HealthChecks{
				{
					CheckID:     constructCheckID(expServiceID, config.ConsulDataplaneContainerName),
					Type:        consulECSCheckType,
					Namespace:   expectedNamespace,
					ServiceName: expectedServiceName,
					ServiceID:   expServiceID,
					Name:        consulDataplaneReadinessCheckName,
					Status:      api.HealthCritical,
				},
			}

			for _, name := range c.healthSyncContainers {
				expectedServiceChecks = append(expectedServiceChecks, &api.HealthCheck{
					CheckID:     constructCheckID(expServiceID, name),
					Type:        consulECSCheckType,
					Namespace:   expectedNamespace,
					ServiceName: expectedServiceName,
					ServiceID:   expServiceID,
					Name:        consulHealthSyncCheckName,
					Status:      api.HealthCritical,
				})
			}

			expectedProxyCheck := &api.HealthCheck{
				CheckID:     constructCheckID(expectedProxy.ServiceID, config.ConsulDataplaneContainerName),
				Type:        consulECSCheckType,
				Namespace:   expectedNamespace,
				ServiceName: expectedProxy.ServiceName,
				ServiceID:   expectedProxy.ServiceID,
				Name:        consulDataplaneReadinessCheckName,
				Status:      api.HealthCritical,
			}

			assertServiceAndProxyRegistrations(t, consulClient, expectedService, expectedProxy, expectedServiceName, expectedProxy.ServiceName, c.enableTProxy)
			assertCheckRegistration(t, consulClient, expectedServiceChecks, expectedProxyCheck)
			assertWrittenFiles(t, expectedFileMeta)
			assertDataplaneConfig(t, taskMetadataResponse, consulEcsConfig, c.skipServerWatch, serverGRPCPort, dataplaneConfigJSONFile, expectedProxy.ServiceID, expectedNamespace, expectedPartition, consulEcsConfig.LogLevel, c.enableConsulDNS)

			for _, expCheck := range expectedServiceChecks {
				expCheck.Status = api.HealthCritical
			}
			expectedProxyCheck.Status = api.HealthCritical

			// Verify with retries that the checks have reached the expected state
			assertHealthChecks(t, consulClient, expectedServiceChecks, expectedProxyCheck)
		})
	}
}

func TestGateway(t *testing.T) {
	var (
		taskARN          = "arn:aws:ecs:us-east-1:123456789:task/test/abcdef"
		taskIP           = "10.1.2.3"
		publicIP         = "255.1.2.3"
		taskDNSName      = "test-dns-name"
		expectedTaskMeta = map[string]string{
			"task-id":  "abcdef",
			"task-arn": taskARN,
			"source":   "consul-ecs",
		}
	)
	// Simulate mesh gateway registration:
	// Specify "gateway" and "service" configuration, and verify the details of the registered service.

	cases := map[string]struct {
		config *config.Config

		taskFamily         string
		expServiceID       string
		expServiceName     string
		expLanAddress      string
		expWanAddress      string
		expTaggedAddresses map[string]api.ServiceAddress
		expLanPort         int
	}{
		"mesh gateway default port": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindMeshGateway,
				},
			},
			taskFamily:     "family-name-mesh-gateway",
			expServiceID:   "family-name-mesh-gateway-abcdef",
			expServiceName: "family-name-mesh-gateway",
			expLanPort:     config.DefaultGatewayPort,
		},
		"mesh gateway with port": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindMeshGateway,
					LanAddress: &config.GatewayAddress{
						Port: 12345,
					},
				},
			},
			taskFamily:     "family-name-mesh-gateway",
			expServiceID:   "family-name-mesh-gateway-abcdef",
			expServiceName: "family-name-mesh-gateway",
			expLanPort:     12345,
		},
		"mesh gateway with service name": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindMeshGateway,
					LanAddress: &config.GatewayAddress{
						Port: 12345,
					},
					Name: "service-name-mesh-gateway",
				},
			},
			taskFamily:     "family-name-mesh-gateway",
			expServiceID:   "service-name-mesh-gateway-abcdef",
			expServiceName: "service-name-mesh-gateway",
			expLanPort:     12345,
		},
		"mesh gateway with lan address": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindMeshGateway,
					LanAddress: &config.GatewayAddress{
						Address: taskIP,
						Port:    12345,
					},
					Name: "service-name-mesh-gateway",
				},
			},
			taskFamily:     "family-name-mesh-gateway",
			expServiceID:   "service-name-mesh-gateway-abcdef",
			expServiceName: "service-name-mesh-gateway",
			expLanAddress:  taskIP,
			expLanPort:     12345,
			expTaggedAddresses: map[string]api.ServiceAddress{
				"lan": {
					Address: taskIP,
					Port:    12345,
				},
			},
		},
		"mesh gateway with wan address": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindMeshGateway,
					WanAddress: &config.GatewayAddress{
						Address: publicIP,
						Port:    12345,
					},
				},
				Service: config.ServiceRegistration{},
			},
			taskFamily:     "family-name-mesh-gateway",
			expServiceID:   "family-name-mesh-gateway-abcdef",
			expServiceName: "family-name-mesh-gateway",
			expLanPort:     config.DefaultGatewayPort,
			expLanAddress:  "",
			expTaggedAddresses: map[string]api.ServiceAddress{
				"wan": {
					Address: publicIP,
					Port:    12345,
				},
			},
		},
		"mesh gateway with auth method enabled": {
			config: &config.Config{
				ConsulLogin: config.ConsulLogin{
					Enabled:       true,
					IncludeEntity: true,
				},
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindMeshGateway,
				},
			},
			taskFamily:     "family-name-mesh-gateway",
			expServiceID:   "family-name-mesh-gateway-abcdef",
			expServiceName: "family-name-mesh-gateway",
			expLanPort:     config.DefaultGatewayPort,
		},
		"terminating gateway": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindTerminatingGateway,
				},
			},
			taskFamily:     "family-name-terminating-gateway",
			expServiceID:   "family-name-terminating-gateway-abcdef",
			expServiceName: "family-name-terminating-gateway",
		},
		"terminating gateway with auth method enabled": {
			config: &config.Config{
				ConsulLogin: config.ConsulLogin{
					Enabled:       true,
					IncludeEntity: true,
				},
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindTerminatingGateway,
				},
			},
			taskFamily:     "family-name-terminating-gateway",
			expServiceID:   "family-name-terminating-gateway-abcdef",
			expServiceName: "family-name-terminating-gateway",
		},
		"api gateway": {
			config: &config.Config{
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindAPIGateway,
				},
			},
			taskFamily:     "family-name-api-gateway",
			expServiceID:   "family-name-api-gateway-abcdef",
			expServiceName: "family-name-api-gateway",
		},
		"api gateway with auth method enabled": {
			config: &config.Config{
				ConsulLogin: config.ConsulLogin{
					Enabled:       true,
					IncludeEntity: true,
				},
				Gateway: &config.GatewayRegistration{
					Kind: api.ServiceKindAPIGateway,
				},
			},
			taskFamily:     "family-name-api-gateway",
			expServiceID:   "family-name-api-gateway-abcdef",
			expServiceName: "family-name-api-gateway",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var srvConfig testutil.ServerConfigCallback
			if c.config.ConsulLogin.Enabled {
				// Enable ACLs to test with the auth method
				srvConfig = testutil.ConsulACLConfigFn
			}

			taskMetadataResponse := &awsutil.ECSTaskMeta{
				Cluster: "test",
				TaskARN: taskARN,
				Family:  c.taskFamily,
				Containers: []awsutil.ECSTaskMetaContainer{
					{
						Networks: []awsutil.ECSTaskMetaNetwork{
							{
								IPv4Addresses:  []string{taskIP},
								PrivateDNSName: taskDNSName,
							},
						},
					},
				},
			}

			server, apiCfg := testutil.ConsulServer(t, srvConfig)
			taskMetadataRespStr, err := constructTaskMetaResponseString(taskMetadataResponse)
			require.NoError(t, err)

			var currentTaskMetaResp atomic.Value
			currentTaskMetaResp.Store(taskMetadataRespStr)
			testutil.TaskMetaServer(t, testutil.TaskMetaHandlerFn(t,
				func() string {
					return currentTaskMetaResp.Load().(string)
				},
			))

			consulClient, err := api.NewClient(apiCfg)
			require.NoError(t, err)

			_, serverGRPCPort := testutil.GetHostAndPortFromAddress(server.GRPCAddr)
			_, serverHTTPPort := testutil.GetHostAndPortFromAddress(server.HTTPAddr)
			c.config.ConsulServers = config.ConsulServers{
				Hosts: "127.0.0.1",
				GRPC: config.GRPCSettings{
					Port:      serverGRPCPort,
					EnableTLS: testutil.BoolPtr(false),
				},
				HTTP: config.HTTPSettings{
					Port:      serverHTTPPort,
					EnableTLS: testutil.BoolPtr(false),
				},
				SkipServerWatch: true,
			}

			c.config.BootstrapDir = testutil.TempDir(t)
			dataplaneConfigJSONFile := filepath.Join(c.config.BootstrapDir, dataplaneConfigFileName)
			expectedFileMeta := []*fileMeta{
				{
					name: dataplaneConfigFileName,
					path: dataplaneConfigJSONFile,
					mode: 0444,
				},
			}

			var partition, namespace string
			if testutil.EnterpriseFlag() {
				partition = "default"
				namespace = "default"
			}

			c.config.Gateway.Namespace = namespace
			c.config.Gateway.Partition = partition

			if c.config.ConsulLogin.Enabled {
				fakeAws := testutil.AuthMethodInit(t, consulClient, c.expServiceName, config.DefaultAuthMethodName, nil)
				// Use the fake local AWS server.
				c.config.ConsulLogin.STSEndpoint = fakeAws.URL + "/sts"

				registerNode(t, consulClient, *taskMetadataResponse, partition)
			}

			testutil.SetECSConfigEnvVar(t, c.config)

			ui := cli.NewMockUi()
			cmd := Command{UI: ui}

			code := cmd.Run(nil)
			require.Equal(t, code, 0, ui.ErrorWriter.String())

			expPort := config.DefaultGatewayPort
			if c.expLanPort != 0 {
				expPort = c.expLanPort
			}

			expectedService := &api.CatalogService{
				Node:                   "arn:aws:ecs:us-east-1:123456789:cluster/test",
				Address:                taskIP,
				NodeMeta:               getNodeMeta(),
				ServiceID:              c.expServiceID,
				ServiceName:            c.expServiceName,
				ServiceProxy:           &api.AgentServiceConnectProxyConfig{},
				ServiceAddress:         taskIP,
				ServicePort:            expPort,
				ServiceMeta:            expectedTaskMeta,
				ServiceTags:            []string{},
				Datacenter:             "dc1",
				ServiceTaggedAddresses: c.expTaggedAddresses,
				Partition:              partition,
				Namespace:              namespace,
				ServiceWeights: api.Weights{
					Passing: 1,
					Warning: 1,
				},
			}
			// Even gateways without a configured proxy receive the automatic task ID tag.
			expectedService.ServiceProxy.Config = map[string]interface{}{
				envoyStatsTagsConfigKey: []interface{}{"ecs_task_id=abcdef"},
			}

			if c.expLanAddress != "" {
				expectedService.Address = c.expLanAddress
			}

			expectedCheck := &api.HealthCheck{
				CheckID:     constructCheckID(expectedService.ServiceID, config.ConsulDataplaneContainerName),
				Type:        consulECSCheckType,
				Namespace:   expectedService.Namespace,
				ServiceName: expectedService.ServiceName,
				ServiceID:   expectedService.ServiceID,
				Name:        consulDataplaneReadinessCheckName,
				Status:      api.HealthCritical,
			}

			assertServiceAndProxyRegistrations(t, consulClient, nil, expectedService, "", c.expServiceName, false)
			assertCheckRegistration(t, consulClient, nil, expectedCheck)
			assertWrittenFiles(t, expectedFileMeta)
			assertDataplaneConfig(t, taskMetadataResponse, c.config, true, serverGRPCPort, dataplaneConfigJSONFile, expectedService.ServiceID, namespace, partition, "INFO", false)

			expectedCheck.Status = api.HealthCritical
			assertHealthChecks(t, consulClient, nil, expectedCheck)
		})
	}
}

func TestConstructServiceName(t *testing.T) {
	cmd := Command{config: &config.Config{}}
	family := "family"

	serviceName := cmd.constructServiceName(family)
	require.Equal(t, family, serviceName)

	serviceName = cmd.constructServiceName("FAMILY")
	require.Equal(t, family, serviceName)

	expectedServiceName := "service-name"

	cmd.config.Service.Name = expectedServiceName
	serviceName = cmd.constructServiceName(family)
	require.Equal(t, expectedServiceName, serviceName)

	cmd.config.Gateway = &config.GatewayRegistration{
		Name: "",
		Kind: api.ServiceKindMeshGateway,
	}
	serviceName = cmd.constructServiceName(family)
	require.Equal(t, family, serviceName)

	expectedGatewayServiceName := "service-name"

	cmd.config.Gateway = &config.GatewayRegistration{
		Name: expectedGatewayServiceName,
	}
	serviceName = cmd.constructServiceName(family)
	require.Equal(t, expectedGatewayServiceName, serviceName)
}

func TestMakeServiceID(t *testing.T) {
	expectedID := "test-service-12345"
	require.Equal(t, expectedID, makeServiceID("test-service", "12345"))
}

func TestGetLocalityParams(t *testing.T) {
	taskMeta := awsutil.ECSTaskMeta{AvailabilityZone: "us-west-2b"}
	params := getLocalityParams(taskMeta)
	require.Nil(t, params)

	t.Setenv(awsutil.AWSRegionEnvVar, "us-west-2")
	params = getLocalityParams(taskMeta)

	require.NotNil(t, params)
	require.Equal(t, "us-west-2", params.Region)
	require.Equal(t, "us-west-2b", params.Zone)
}

func TestMakeProxyServiceIDAndName(t *testing.T) {
	expectedID := "test-service-12345-sidecar-proxy"
	expectedName := "test-service-sidecar-proxy"

	actualID, actualName := makeProxySvcIDAndName("test-service-12345", "test-service")
	require.Equal(t, expectedID, actualID)
	require.Equal(t, expectedName, actualName)
}

func TestWriteCACertToVolume(t *testing.T) {
	cases := map[string]struct {
		serverConfig               config.ConsulServers
		expectedFileName           string
		caCertPemProvidedViaEnvVar bool
	}{
		"TLS disabled": {
			serverConfig: config.ConsulServers{
				Defaults: config.DefaultSettings{
					EnableTLS: false,
				},
			},
		},
		"TLS enabled and CA cert not provided via env variable": {
			serverConfig: config.ConsulServers{
				Defaults: config.DefaultSettings{
					EnableTLS:  true,
					CaCertFile: "consul-ca-cert.pem",
				},
			},
			expectedFileName: "consul-ca-cert.pem",
		},
		"TLS enabled and CA cert provided via env variable": {
			serverConfig: config.ConsulServers{
				Defaults: config.DefaultSettings{
					EnableTLS:  true,
					CaCertFile: "consul-ca-cert.pem",
				},
			},
			caCertPemProvidedViaEnvVar: true,
			expectedFileName:           caCertFileName,
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {

			ui := cli.NewMockUi()
			cmd := Command{UI: ui}

			cmd.config = &config.Config{
				BootstrapDir:  testutil.TempDir(t),
				ConsulServers: c.serverConfig,
			}

			if c.caCertPemProvidedViaEnvVar {
				t.Setenv(config.ConsulGRPCCACertPemEnvVar, "SAMPLE_CA_CERT_PEM")
			}

			caCertFilePath, err := cmd.writeRPCCACertToSharedVolume()
			require.NoError(t, err)
			require.Contains(t, caCertFilePath, c.expectedFileName)

			if c.caCertPemProvidedViaEnvVar {
				contents, err := os.ReadFile(caCertFilePath)
				require.NoError(t, err)
				require.Equal(t, string(contents), "SAMPLE_CA_CERT_PEM")
			}
		})
	}
}

func assertServiceAndProxyRegistrations(t *testing.T, consulClient *api.Client, expectedService, expectedProxy *api.CatalogService, serviceName, proxyName string, tproxyEnabled bool) {
	// Note: TaggedAddressees may be set, but it seems like a race.
	// We don't support tproxy in ECS, so I don't think we care about this?
	agentServiceIgnoreFields := cmpopts.IgnoreFields(api.CatalogService{},
		"ModifyIndex", "CreateIndex", "TaggedAddresses", "ServiceTaggedAddresses")

	if serviceName != "" {
		serviceInstances, _, err := consulClient.Catalog().Service(serviceName, "", nil)
		require.NoError(t, err)
		require.Equal(t, 1, len(serviceInstances))
		require.Empty(t, cmp.Diff(expectedService, serviceInstances[0], agentServiceIgnoreFields))

		if tproxyEnabled {
			require.Equal(t, serviceInstances[0].ServiceAddress, serviceInstances[0].ServiceTaggedAddresses["virtual"].Address)
			require.Equal(t, serviceInstances[0].ServicePort, serviceInstances[0].ServiceTaggedAddresses["virtual"].Port)
		}
	}

	proxyServiceInstances, _, err := consulClient.Catalog().Service(proxyName, "", nil)
	require.NoError(t, err)
	require.Equal(t, 1, len(proxyServiceInstances))
	require.Empty(t, cmp.Diff(expectedProxy, proxyServiceInstances[0], agentServiceIgnoreFields))
}

func assertCheckRegistration(t *testing.T, consulClient *api.Client, expectedServiceChecks api.HealthChecks, expectedProxyCheck *api.HealthCheck) {
	var ignoredChecksFields = []string{"Node", "Notes", "Definition", "Output", "Partition", "CreateIndex", "ModifyIndex", "ServiceTags"}
	// Check if checks are registered for services
	for _, expCheck := range expectedServiceChecks {
		filter := fmt.Sprintf("CheckID == `%s`", expCheck.CheckID)
		checks, _, err := consulClient.Health().Checks(expCheck.ServiceName, &api.QueryOptions{Filter: filter, Namespace: expCheck.Namespace})
		require.NoError(t, err)
		require.Equal(t, len(checks), 1)
		require.Empty(t, cmp.Diff(checks[0], expCheck, cmpopts.IgnoreFields(api.HealthCheck{}, ignoredChecksFields...)))
	}

	// Check if the proxy service has a registered check
	filter := fmt.Sprintf("CheckID == `%s`", expectedProxyCheck.CheckID)
	checks, _, err := consulClient.Health().Checks(expectedProxyCheck.ServiceName, &api.QueryOptions{Filter: filter, Namespace: expectedProxyCheck.Namespace})
	require.NoError(t, err)
	require.Equal(t, len(checks), 1)
	require.Empty(t, cmp.Diff(checks[0], expectedProxyCheck, cmpopts.IgnoreFields(api.HealthCheck{}, ignoredChecksFields...)))
}

func assertWrittenFiles(t *testing.T, expectedFiles []*fileMeta) {
	for _, expectedFile := range expectedFiles {
		f, err := os.Stat(expectedFile.path)
		require.NoError(t, err)
		require.Equal(t, expectedFile.name, f.Name())
		require.Equal(t, os.FileMode(expectedFile.mode), f.Mode())
	}
}

func assertDataplaneConfig(t *testing.T, ecsTaskMeta *awsutil.ECSTaskMeta, cfg *config.Config, skipServerWatch bool, grpcPort int, dataplaneConfigJSONFile, proxySvcID, namespace, partition, logLevel string, consulDNSEnabled bool) {
	clusterARN, err := ecsTaskMeta.ClusterARN()
	require.NoError(t, err)

	expectedCfg := &dataplane.DataplaneConfig{
		Consul: dataplane.ConsulConfig{
			Addresses:       "127.0.0.1",
			GRPCPort:        grpcPort,
			SkipServerWatch: skipServerWatch,
			TLS: &dataplane.TLSConfig{
				Disabled: true,
			},
		},
		Proxy: dataplane.ProxyConfig{
			NodeName:  clusterARN,
			ID:        proxySvcID,
			Partition: partition,
			Namespace: namespace,
		},
		XDSServer: dataplane.XDSServerConfig{
			Address: "127.0.0.1",
		},
		Envoy: dataplane.EnvoyConfig{
			ReadyBindAddr: "127.0.0.1",
			ReadyBindPort: 22000,
		},
		Logging: dataplane.LoggingConfig{
			LogLevel: logLevel,
		},
	}

	if cfg.ConsulLogin.Enabled {
		meta := make(map[string]string)

		for k, v := range cfg.ConsulLogin.Meta {
			meta[k] = v
		}
		meta[config.ConsulTokenTaskIDMeta] = ecsTaskMeta.TaskID()
		meta[config.ConsulTokenClusterIDMeta] = clusterARN

		// We intentionally ignore the bearer token from this config
		// because it gets generated in a random fashion.
		expectedCfg.Consul.Credentials = &dataplane.CredentialsConfig{
			CredentialType: "login",
			Login: dataplane.LoginCredentialsConfig{
				AuthMethod: config.DefaultAuthMethodName,
				Datacenter: cfg.ConsulLogin.Datacenter,
				Partition:  partition,
				Meta:       meta,
			},
		}
	}

	if consulDNSEnabled {
		expectedCfg.DNSServer = &dataplane.DNSServerConfig{
			BindAddress: "127.0.0.1",
			BindPort:    8600,
		}
	}

	actualDataplaneJSON, err := os.ReadFile(dataplaneConfigJSONFile)
	require.NoError(t, err)
	require.NotNil(t, actualDataplaneJSON)

	var actualDataplaneConfig *dataplane.DataplaneConfig
	err = json.Unmarshal(actualDataplaneJSON, &actualDataplaneConfig)
	require.NoError(t, err)

	ignoreFields := cmpopts.IgnoreFields(dataplane.DataplaneConfig{}, "Consul.Credentials.Login.BearerToken")
	require.Empty(t, cmp.Diff(expectedCfg, actualDataplaneConfig, ignoreFields))

	// Assert if the bearer token is present
	if cfg.ConsulLogin.Enabled {
		require.NotEmpty(t, actualDataplaneConfig.Consul.Credentials.Login.BearerToken)
	}
}

// In a ACL enabled cluster, we expect the node to be preregistered by the ecs-controller.
// This function makes sure to register the node with the bootstrap token before running the
// control plane command
func registerNode(t *testing.T, consulClient *api.Client, taskMeta awsutil.ECSTaskMeta, partition string) {
	clusterARN, err := taskMeta.ClusterARN()
	require.NoError(t, err)

	payload := &api.CatalogRegistration{
		Node:      clusterARN,
		NodeMeta:  getNodeMeta(),
		Address:   taskMeta.NodeIP(),
		Partition: partition,
	}

	_, err = consulClient.Catalog().Register(payload, nil)
	require.NoError(t, err)
}

func assertHealthChecks(t *testing.T, consulClient *api.Client, expectedServiceChecks api.HealthChecks, expectedProxyCheck *api.HealthCheck) {
	timer := &retry.Timer{Timeout: 5 * time.Second, Wait: 500 * time.Millisecond}
	retry.RunWith(timer, t, func(r *retry.R) {
		// Check if checks are in the expected state for services
		for _, expCheck := range expectedServiceChecks {
			filter := fmt.Sprintf("CheckID == `%s`", expCheck.CheckID)
			checks, _, err := consulClient.Health().Checks(expCheck.ServiceName, &api.QueryOptions{Filter: filter, Namespace: expCheck.Namespace})
			require.NoError(r, err)

			for _, check := range checks {
				require.Equal(r, expCheck.Status, check.Status)
			}
		}

		// Check if the check for proxy is in the expected state
		filter := fmt.Sprintf("CheckID == `%s`", expectedProxyCheck.CheckID)
		checks, _, err := consulClient.Health().Checks(expectedProxyCheck.ServiceName, &api.QueryOptions{Filter: filter, Namespace: expectedProxyCheck.Namespace})
		require.NoError(r, err)
		require.Equal(r, 1, len(checks))
		require.Equal(r, expectedProxyCheck.Status, checks[0].Status)
	})
}

func constructTaskMetaResponseString(resp *awsutil.ECSTaskMeta) (string, error) {
	byteStr, err := json.Marshal(resp)
	if err != nil {
		return "", err
	}

	return string(byteStr), nil
}

type mockTrafficRedirectionProvider struct {
	applyCalled bool
}

func (m *mockTrafficRedirectionProvider) Apply() error {
	m.applyCalled = true
	return nil
}

func (m *mockTrafficRedirectionProvider) Config() nftables.Config {
	return nftables.Config{}
}

// TestRegisterServiceDefaults tests the registerServiceDefaults method with various scenarios
func TestRegisterServiceDefaults(t *testing.T) {
	cases := map[string]struct {
		setupConsul                 func(t *testing.T, client *api.Client)
		expectError                 bool
		expectErrorMessage          string
		expectServiceName           string
		expectPassiveHealthCheckSet bool
		validatePassiveHealthCheck  func(t *testing.T, phc *api.PassiveHealthCheck)
	}{
		"creates new service defaults when not found": {
			setupConsul: func(t *testing.T, client *api.Client) {
				// No setup needed - service defaults should not exist initially
			},
			expectError:                 false,
			expectServiceName:           "test-service",
			expectPassiveHealthCheckSet: true,
			validatePassiveHealthCheck: func(t *testing.T, phc *api.PassiveHealthCheck) {
				// When PassiveHealthCheck is newly created, all fields must have their default values
				require.Equal(t, config.DefaultOutlierDetectionInterval, phc.Interval, "Interval must be set to default")
				require.Equal(t, config.DefaultOutlierDetectionMaxFailures, phc.MaxFailures, "MaxFailures must be set to default")

				// EnforcingConsecutiveGatewayFailure is always set (never nil) via normalization
				require.NotNil(t, phc.EnforcingConsecutiveGatewayFailure, "EnforcingConsecutiveGatewayFailure must never be nil in new PassiveHealthCheck")
				require.Equal(t, config.DefaultOutlierDetectionEnforcingGatewayFailure, *phc.EnforcingConsecutiveGatewayFailure, "EnforcingConsecutiveGatewayFailure must use default value")

				// MaxEjectionPercent is always set (never nil) via normalization
				require.NotNil(t, phc.MaxEjectionPercent, "MaxEjectionPercent must never be nil in new PassiveHealthCheck")
				require.Equal(t, config.DefaultOutlierDetectionMaxEjectionPercent, *phc.MaxEjectionPercent, "MaxEjectionPercent must use default value")
			},
		},
		"merges with existing service defaults without passive health check": {
			setupConsul: func(t *testing.T, client *api.Client) {
				// Pre-create service defaults without PassiveHealthCheck
				existing := &api.ServiceConfigEntry{
					Kind: api.ServiceDefaults,
					Name: "test-service-merge",
					UpstreamConfig: &api.UpstreamConfiguration{
						Defaults: &api.UpstreamConfig{
							// No PassiveHealthCheck - should be added
						},
					},
				}
				_, _, err := client.ConfigEntries().Set(existing, nil)
				require.NoError(t, err)
			},
			expectError:                 false,
			expectServiceName:           "test-service-merge",
			expectPassiveHealthCheckSet: true,
			validatePassiveHealthCheck: func(t *testing.T, phc *api.PassiveHealthCheck) {
				// When merging and adding PassiveHealthCheck, defaults are applied
				require.Equal(t, config.DefaultOutlierDetectionInterval, phc.Interval, "Interval must be set to default when adding to merged config")
				require.Equal(t, config.DefaultOutlierDetectionMaxFailures, phc.MaxFailures, "MaxFailures must be set to default when adding to merged config")

				// EnforcingConsecutiveGatewayFailure is always set via normalization
				require.NotNil(t, phc.EnforcingConsecutiveGatewayFailure, "EnforcingConsecutiveGatewayFailure must never be nil when adding PassiveHealthCheck")
				require.Equal(t, config.DefaultOutlierDetectionEnforcingGatewayFailure, *phc.EnforcingConsecutiveGatewayFailure, "EnforcingConsecutiveGatewayFailure must use default value")

				// MaxEjectionPercent is always set via normalization
				require.NotNil(t, phc.MaxEjectionPercent, "MaxEjectionPercent must never be nil when adding PassiveHealthCheck")
				require.Equal(t, config.DefaultOutlierDetectionMaxEjectionPercent, *phc.MaxEjectionPercent, "MaxEjectionPercent must use default value")
			},
		},
		"preserves existing passive health check config": {
			setupConsul: func(t *testing.T, client *api.Client) {
				// Pre-create service defaults WITH existing PassiveHealthCheck
				// This should be preserved and NOT overwritten
				enforcingVal := uint32(100)
				ejectVal := uint32(50)
				existing := &api.ServiceConfigEntry{
					Kind: api.ServiceDefaults,
					Name: "test-service-preserve",
					UpstreamConfig: &api.UpstreamConfiguration{
						Defaults: &api.UpstreamConfig{
							PassiveHealthCheck: &api.PassiveHealthCheck{
								Interval:                           30 * time.Second,
								MaxFailures:                        10,
								EnforcingConsecutiveGatewayFailure: &enforcingVal,
								ConsecutiveGatewayFailure:          &ejectVal,
								MaxEjectionPercent:                 &ejectVal,
							},
						},
					},
				}
				_, _, err := client.ConfigEntries().Set(existing, nil)
				require.NoError(t, err)
			},
			expectError:                 false,
			expectServiceName:           "test-service-preserve",
			expectPassiveHealthCheckSet: true,
			validatePassiveHealthCheck: func(t *testing.T, phc *api.PassiveHealthCheck) {
				// When PassiveHealthCheck already exists, it MUST be preserved as-is (NOT regenerated)
				// The registerServiceDefaults function should skip creation and keep the original
				require.Equal(t, 30*time.Second, phc.Interval, "Existing Interval must be preserved (30s), not overwritten with default (10s)")
				require.Equal(t, uint32(10), phc.MaxFailures, "Existing MaxFailures must be preserved (10), not overwritten with default (5)")

				// The existing EnforcingConsecutiveGatewayFailure value must be preserved
				require.NotNil(t, phc.EnforcingConsecutiveGatewayFailure, "EnforcingConsecutiveGatewayFailure must be preserved")
				require.Equal(t, uint32(100), *phc.EnforcingConsecutiveGatewayFailure, "Existing EnforcingConsecutiveGatewayFailure (100) must be preserved, not replaced with default")

				// The existing consecutiveGatewayFailure must be preserved
				require.NotNil(t, phc.ConsecutiveGatewayFailure, "ConsecutiveGatewayFailure must be preserved")
				require.Equal(t, uint32(50), *phc.ConsecutiveGatewayFailure, "Existing ConsecutiveGatewayFailure (50) must be preserved, not replaced with default")
				// The existing MaxEjectionPercent must be preserved
				require.NotNil(t, phc.MaxEjectionPercent, "MaxEjectionPercent must be preserved")
				require.Equal(t, uint32(50), *phc.MaxEjectionPercent, "Existing MaxEjectionPercent (50) must be preserved, not replaced with default")
			},
		},
		"preserves existing passive health check with EnforcingConsecutive5xx": {
			setupConsul: func(t *testing.T, client *api.Client) {
				// Pre-create service defaults WITH existing PassiveHealthCheck using the legacy EnforcingConsecutive5xx field
				// This should be preserved and NOT overwritten
				enforcingVal := uint32(85)
				ejectVal := uint32(45)
				existing := &api.ServiceConfigEntry{
					Kind: api.ServiceDefaults,
					Name: "test-service-preserve-5xx",
					UpstreamConfig: &api.UpstreamConfiguration{
						Defaults: &api.UpstreamConfig{
							PassiveHealthCheck: &api.PassiveHealthCheck{
								Interval:                25 * time.Second,
								MaxFailures:             9,
								EnforcingConsecutive5xx: &enforcingVal,
								MaxEjectionPercent:      &ejectVal,
							},
						},
					},
				}
				_, _, err := client.ConfigEntries().Set(existing, nil)
				require.NoError(t, err)
			},
			expectError:                 false,
			expectServiceName:           "test-service-preserve-5xx",
			expectPassiveHealthCheckSet: true,
			validatePassiveHealthCheck: func(t *testing.T, phc *api.PassiveHealthCheck) {
				// When PassiveHealthCheck with legacy EnforcingConsecutive5xx already exists, it MUST be preserved as-is
				// The registerServiceDefaults function should skip creation and keep the original 5xx field
				require.Equal(t, 25*time.Second, phc.Interval, "Existing Interval must be preserved (25s), not overwritten with default (10s)")
				require.Equal(t, uint32(9), phc.MaxFailures, "Existing MaxFailures must be preserved (9), not overwritten with default (5)")

				// The existing EnforcingConsecutive5xx (legacy field) must be preserved
				require.NotNil(t, phc.EnforcingConsecutive5xx, "Legacy EnforcingConsecutive5xx must be preserved when existing")
				require.Equal(t, uint32(85), *phc.EnforcingConsecutive5xx, "Existing EnforcingConsecutive5xx (85) must be preserved, not replaced")

				// The existing MaxEjectionPercent must be preserved
				require.NotNil(t, phc.MaxEjectionPercent, "MaxEjectionPercent must be preserved")
				require.Equal(t, uint32(45), *phc.MaxEjectionPercent, "Existing MaxEjectionPercent (45) must be preserved, not replaced with default (50)")
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// Start Consul server
			server, cfg := testutil.ConsulServer(t, nil)
			t.Cleanup(func() {
				_ = server.Stop()
			})

			consulClient, err := api.NewClient(cfg)
			require.NoError(t, err)

			// Skip if the Consul server doesn't yet support the
			// EnforcingConsecutiveGatewayFailure / ConsecutiveGatewayFailure
			// fields on PassiveHealthCheck (added in hashicorp/consul#23563,
			// not present in released Consul versions).
			skipIfGatewayFailureUnsupported(t, consulClient)

			// Setup test scenario
			tc.setupConsul(t, consulClient)

			// Create command with logger
			cmd := &Command{
				UI:  cli.NewMockUi(),
				log: hclog.NewNullLogger(),
			}

			// Create service and resilience config for testing
			service := &api.AgentService{
				Service: tc.expectServiceName,
			}

			resilienceConfig := &config.NetworkPartitionResilienceConfig{
				Enabled: true,
			}

			// Call registerServiceDefaults
			err = cmd.registerServiceDefaults(consulClient, service, resilienceConfig)

			if tc.expectError {
				require.Error(t, err)
				if tc.expectErrorMessage != "" {
					require.Contains(t, err.Error(), tc.expectErrorMessage)
				}
			} else {
				require.NoError(t, err)

				// Verify that service defaults were registered
				configEntry, _, err := consulClient.ConfigEntries().Get(api.ServiceDefaults, tc.expectServiceName, nil)
				require.NoError(t, err)
				require.NotNil(t, configEntry)

				svcDefaults, ok := configEntry.(*api.ServiceConfigEntry)
				require.True(t, ok)
				require.Equal(t, svcDefaults.Name, tc.expectServiceName)
				require.NotNil(t, svcDefaults.UpstreamConfig)
				require.NotNil(t, svcDefaults.UpstreamConfig.Defaults)

				// Verify PassiveHealthCheck is set
				if tc.expectPassiveHealthCheckSet {
					require.NotNil(t, svcDefaults.UpstreamConfig.Defaults.PassiveHealthCheck)
					// Run the comprehensive validation function for this test case
					tc.validatePassiveHealthCheck(t, svcDefaults.UpstreamConfig.Defaults.PassiveHealthCheck)
				}
			}
		})
	}
}

// skipIfGatewayFailureUnsupported probes the Consul server for support of the
// PassiveHealthCheck.EnforcingConsecutiveGatewayFailure field. This field was
// added in hashicorp/consul#23563 and is not yet available in released Consul
// versions, so older servers reject it with a 400 "invalid config key" error.
func skipIfGatewayFailureUnsupported(t *testing.T, client *api.Client) {
	t.Helper()
	enforcing := uint32(0)
	probe := &api.ServiceConfigEntry{
		Kind: api.ServiceDefaults,
		Name: "consul-ecs-gateway-failure-probe",
		UpstreamConfig: &api.UpstreamConfiguration{
			Defaults: &api.UpstreamConfig{
				PassiveHealthCheck: &api.PassiveHealthCheck{
					EnforcingConsecutiveGatewayFailure: &enforcing,
				},
			},
		},
	}
	_, _, err := client.ConfigEntries().Set(probe, nil)
	if err != nil && strings.Contains(err.Error(), "EnforcingConsecutiveGatewayFailure") {
		t.Skipf("Consul server does not support PassiveHealthCheck.EnforcingConsecutiveGatewayFailure (requires hashicorp/consul#23563): %v", err)
	}
	// Best-effort cleanup; ignore errors.
	_, _ = client.ConfigEntries().Delete(api.ServiceDefaults, probe.Name, nil)
}

// TestIsConfigEntryNotFoundErrorHelper tests the error detection helper function
func TestIsConfigEntryNotFoundErrorHelper(t *testing.T) {
	cases := map[string]struct {
		err    error
		expect bool
	}{
		"nil error": {
			err:    nil,
			expect: false,
		},
		"not found error with 'not found' string": {
			err:    fmt.Errorf("config entry not found"),
			expect: true,
		},
		"not found error with 'No such config entry' string": {
			err:    fmt.Errorf("No such config entry"),
			expect: true,
		},
		"not found error with uppercase NOT FOUND": {
			err:    fmt.Errorf("config entry NOT FOUND"),
			expect: true,
		},
		"not found error with uppercase NO SUCH CONFIG ENTRY": {
			err:    fmt.Errorf("NO SUCH CONFIG ENTRY"),
			expect: true,
		},
		"not found error with mixed case Not Found": {
			err:    fmt.Errorf("Service Not Found in catalog"),
			expect: true,
		},
		"ACL permission error": {
			err:    fmt.Errorf("403 Forbidden: ACL token has insufficient permissions"),
			expect: false,
		},
		"network error": {
			err:    fmt.Errorf("connection refused"),
			expect: false,
		},
		"permission denied wrapped": {
			err:    fmt.Errorf("failed to read: permission denied"),
			expect: false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			result := isConfigEntryNotFoundError(tc.err)
			require.Equal(t, tc.expect, result, "error: %v", tc.err)
		})
	}
}

// TestNormalizeOutlierDetectionConfig tests the normalization of outlier detection configuration
func TestNormalizeOutlierDetectionConfig(t *testing.T) {
	cases := map[string]struct {
		input                            *config.OutlierDetectionConfig
		expectNilEnforcingGatewayFailure bool
		expectNilMaxEjectionPercent      bool
		expectedEnforcingGatewayFailure  uint32
		expectedMaxEjectionPercent       uint32
	}{
		"nil config returns defaults": {
			input:                            nil,
			expectNilEnforcingGatewayFailure: false,
			expectNilMaxEjectionPercent:      false,
			expectedEnforcingGatewayFailure:  config.DefaultOutlierDetectionEnforcingGatewayFailure,
			expectedMaxEjectionPercent:       config.DefaultOutlierDetectionMaxEjectionPercent,
		},
		"config with nil pointer fields gets defaults applied": {
			input: &config.OutlierDetectionConfig{
				Interval:                           10 * time.Second,
				MaxFailures:                        5,
				EnforcingConsecutiveGatewayFailure: nil, // Should get default
				MaxEjectionPercent:                 nil, // Should get default
			},
			expectNilEnforcingGatewayFailure: false,
			expectNilMaxEjectionPercent:      false,
			expectedEnforcingGatewayFailure:  config.DefaultOutlierDetectionEnforcingGatewayFailure,
			expectedMaxEjectionPercent:       config.DefaultOutlierDetectionMaxEjectionPercent,
		},
		"config with set pointer fields is preserved": {
			input: func() *config.OutlierDetectionConfig {
				customEnforcing := uint32(80)
				customEjection := uint32(30)
				return &config.OutlierDetectionConfig{
					Interval:                           15 * time.Second,
					MaxFailures:                        8,
					EnforcingConsecutiveGatewayFailure: &customEnforcing,
					MaxEjectionPercent:                 &customEjection,
				}
			}(),
			expectNilEnforcingGatewayFailure: false,
			expectNilMaxEjectionPercent:      false,
			expectedEnforcingGatewayFailure:  80,
			expectedMaxEjectionPercent:       30,
		},
		"config with partial nil fields applies selective defaults": {
			input: func() *config.OutlierDetectionConfig {
				customEnforcing := uint32(90)
				return &config.OutlierDetectionConfig{
					Interval:                           12 * time.Second,
					MaxFailures:                        6,
					EnforcingConsecutiveGatewayFailure: &customEnforcing, // Has value
					MaxEjectionPercent:                 nil,              // Will get default
				}
			}(),
			expectNilEnforcingGatewayFailure: false,
			expectNilMaxEjectionPercent:      false,
			expectedEnforcingGatewayFailure:  90,
			expectedMaxEjectionPercent:       config.DefaultOutlierDetectionMaxEjectionPercent,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			normalized := normalizeOutlierDetectionConfig(tc.input)
			require.NotNil(t, normalized)

			// Verify EnforcingConsecutiveGatewayFailure
			if tc.expectNilEnforcingGatewayFailure {
				require.Nil(t, normalized.EnforcingConsecutiveGatewayFailure)
			} else {
				require.NotNil(t, normalized.EnforcingConsecutiveGatewayFailure)
				require.Equal(t, tc.expectedEnforcingGatewayFailure, *normalized.EnforcingConsecutiveGatewayFailure)
			}

			// Verify MaxEjectionPercent
			if tc.expectNilMaxEjectionPercent {
				require.Nil(t, normalized.MaxEjectionPercent)
			} else {
				require.NotNil(t, normalized.MaxEjectionPercent)
				require.Equal(t, tc.expectedMaxEjectionPercent, *normalized.MaxEjectionPercent)
			}
		})
	}
}
