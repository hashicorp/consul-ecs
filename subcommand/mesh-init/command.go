// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package meshinit

import (
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/hashicorp/consul-ecs/awsutil"
	"github.com/hashicorp/consul-ecs/config"
	"github.com/hashicorp/consul-ecs/internal/dataplane"
	"github.com/hashicorp/consul-ecs/internal/dns"
	"github.com/hashicorp/consul-ecs/internal/redirecttraffic"
	"github.com/hashicorp/consul-ecs/logging"
	"github.com/hashicorp/consul-server-connection-manager/discovery"
	"github.com/hashicorp/consul/api"
	"github.com/hashicorp/go-hclog"
	"github.com/mitchellh/cli"
)

type Command struct {
	UI     cli.Ui
	config *config.Config
	log    hclog.Logger

	// Following fields are only needed for unit tests

	// Provider to be used for applying redirection rules in unit tests
	trafficRedirectionProvider redirecttraffic.TrafficRedirectionProvider

	// etcResolvConfFile used to configure DNS via unit tests
	etcResolvConfFile string
}

const (
	dataplaneConfigFileName = "consul-dataplane.json"
	caCertFileName          = "consul-grpc-ca-cert.pem"
	envoyStatsTagsConfigKey = "envoy_stats_tags"
	ecsTaskIDStatsTagName   = "ecs_task_id"
)

// proxyDefaultsLookupTimeout bounds the best-effort proxy-defaults read; the Consul API client has no overall timeout.
var proxyDefaultsLookupTimeout = 10 * time.Second

func (c *Command) Run(args []string) int {
	if len(args) > 0 {
		c.UI.Error(fmt.Sprintf("unexpected argument: %v", args[0]))
		return 1
	}

	configEnv, err := config.FromEnv()
	if err != nil {
		c.UI.Error(fmt.Sprintf("invalid config: %s", err))
		return 1
	}
	c.config = configEnv

	c.log = logging.FromConfig(c.config).Logger()

	err = c.realRun()
	if err != nil {
		c.log.Error(err.Error())
		return 1
	}
	return 0
}

func (c *Command) realRun() error {
	ctx, cancelFunc := context.WithCancel(context.Background())
	defer cancelFunc()

	taskMeta, err := awsutil.ECSTaskMetadata()
	if err != nil {
		return err
	}

	clusterARN, err := taskMeta.ClusterARN()
	if err != nil {
		return err
	}

	serverConnMgrCfg, err := c.config.ConsulServerConnMgrConfig(taskMeta)
	if err != nil {
		return fmt.Errorf("constructing server connection manager config: %s", err)
	}

	watcher, err := discovery.NewWatcher(ctx, serverConnMgrCfg, c.log)
	if err != nil {
		return fmt.Errorf("unable to create consul server watcher: %s", err)
	}

	go watcher.Run()
	defer watcher.Stop()

	state, err := watcher.State()
	if err != nil {
		return fmt.Errorf("unable to fetch consul server watcher state: %s", err)
	}

	consulClient, err := c.setupConsulAPIClient(state)
	if err != nil {
		return fmt.Errorf("constructing consul client from config: %s", err)
	}

	var serviceRegistration, proxyRegistration *api.CatalogRegistration
	centralStatsTags := c.fetchCentralStatsTags(consulClient)
	if c.config.Gateway != nil && c.config.Gateway.Kind != "" {
		proxyRegistration = c.constructGatewayProxyRegistration(taskMeta, clusterARN, centralStatsTags)
	} else {
		serviceRegistration = c.constructServiceRegistration(taskMeta, clusterARN)
		proxyRegistration = c.constructProxyRegistration(serviceRegistration, taskMeta, clusterARN, centralStatsTags)
	}

	if serviceRegistration != nil {
		// No need to register the service for gateways.
		err = backoff.RetryNotify(func() error {
			c.log.Info("registering service")
			_, regErr := consulClient.Catalog().Register(serviceRegistration, nil)
			return regErr
		}, backoff.NewConstantBackOff(1*time.Second), retryLogger(c.log))
		if err != nil {
			return err
		}

		c.log.Info("service registered successfully", "name", serviceRegistration.Service.Service, "id", serviceRegistration.Service.ID)
	}

	// Register the proxy.
	err = backoff.RetryNotify(func() error {
		c.log.Info("registering proxy", "kind", proxyRegistration.Service.Kind)
		_, regErr := consulClient.Catalog().Register(proxyRegistration, nil)
		return regErr
	}, backoff.NewConstantBackOff(1*time.Second), retryLogger(c.log))
	if err != nil {
		return err
	}

	c.log.Info("proxy registered successfully", "name", proxyRegistration.Service.Service, "id", proxyRegistration.Service.ID)

	if serviceRegistration != nil &&
		c.config.Service.NetworkPartitionResilienceConfig != nil &&
		c.config.Service.NetworkPartitionResilienceConfig.Enabled {
		err = c.registerServiceDefaults(consulClient, serviceRegistration.Service, c.config.Service.NetworkPartitionResilienceConfig)
		if err != nil {
			return err
		}
	}

	err = c.copyECSBinaryToSharedVolume()
	if err != nil {
		return err
	}

	rpcCACertFile, err := c.writeRPCCACertToSharedVolume()
	if err != nil {
		return err
	}

	var loginCreds *discovery.Credentials
	if c.config.ConsulLogin.Enabled {
		loginCreds = &serverConnMgrCfg.Credentials
	}

	consulDNSEnabled := c.config.ConsulDNSEnabled()
	err = c.generateAndWriteDataplaneConfig(proxyRegistration, loginCreds, rpcCACertFile, consulDNSEnabled)
	if err != nil {
		return err
	}

	if consulDNSEnabled {
		dnsInput := &dns.ConfigureConsulDNSInput{}
		if c.etcResolvConfFile != "" {
			dnsInput.ETCResolvConfFile = c.etcResolvConfFile
		}

		err := dnsInput.ConfigureConsulDNS()
		if err != nil {
			return fmt.Errorf("failed to configure Consul DNS: %w", err)
		}

		c.log.Info("successfully configured Consul DNS for the task")
	}

	if c.config.TransparentProxyEnabled() {
		err := c.applyTrafficRedirectionRules(consulClient, proxyRegistration, clusterARN)
		if err != nil {
			return err
		}
	}

	c.log.Info("successfully initialized the task to operate as part of the mesh")
	return nil
}

func (c *Command) Synopsis() string {
	return "Initializes a mesh app"
}

func (c *Command) Help() string {
	return ""
}

func retryLogger(log hclog.Logger) backoff.Notify {
	return func(err error, duration time.Duration) {
		log.Error(err.Error(), "retry", duration.String())
	}
}

func (c *Command) setupConsulAPIClient(state discovery.State) (*api.Client, error) {
	// Client config for the client that talks directly to the server agent
	cfg := c.config.ClientConfig()
	cfg.Address = net.JoinHostPort(state.Address.IP.String(), strconv.FormatInt(int64(c.config.ConsulServers.HTTP.Port), 10))
	if state.Token != "" {
		// In case the token is not replicated across the consul server followers, we might get a
		// `ACL token not found` error till the replication completes. Server connection manager
		// already implements a sleep that should mitigate this. If not, we should reintroduce the
		// `waitForReplication` method removed in https://github.com/hashicorp/consul-ecs/pull/143
		cfg.Token = state.Token
	}

	return api.NewClient(cfg)
}

// constructServiceName returns the service name for registration with Consul.
// This will use the config-provided name or, if not specified, default to the task family name.
// A lower case service name is required since the auth method relies on tokens with a service identity,
// and Consul service identities must be lower case:
//
// - The config-provided is validated by jsonschema to be lower case
// - When defaulting to the task family, this automatically lowercases the task family name
func (c *Command) constructServiceName(family string) string {
	var configName string
	if c.config.IsGateway() {
		configName = c.config.Gateway.Name
	} else {
		configName = c.config.Service.Name
	}

	if configName == "" {
		return strings.ToLower(family)
	}
	return configName
}

// constructServiceRegistration returns the service registration request body.
// May return an error due to invalid inputs from the config file.
func (c *Command) constructServiceRegistration(taskMeta awsutil.ECSTaskMeta, clusterARN string) *api.CatalogRegistration {
	serviceName := c.constructServiceName(taskMeta.Family)
	taskID := taskMeta.TaskID()
	serviceID := makeServiceID(serviceName, taskID)

	fullMeta := mergeMeta(map[string]string{
		"task-id":  taskID,
		"task-arn": taskMeta.TaskARN,
		"source":   "consul-ecs",
	}, c.config.Service.Meta)

	service := c.config.Service.ToConsulType()
	service.ID = serviceID
	service.Service = serviceName
	service.Meta = fullMeta
	service.Address = taskMeta.NodeIP()

	if c.config.TransparentProxy.Enabled {
		taggedAddresses := make(map[string]api.ServiceAddress)
		taggedAddresses["virtual"] = api.ServiceAddress{
			Address: service.Address,
			Port:    service.Port,
		}

		service.TaggedAddresses = taggedAddresses
	}
	service.Locality = getLocalityParams(taskMeta)

	return c.constructCatalogRegistrationPayload(service, taskMeta, clusterARN)
}

// constructProxyRegistration returns the proxy registration request body.
func (c *Command) constructProxyRegistration(serviceRegistration *api.CatalogRegistration, taskMeta awsutil.ECSTaskMeta, clusterARN string, centralStatsTags []string) *api.CatalogRegistration {
	proxyConfig := c.config.Proxy
	if proxyConfig == nil {
		proxyConfig = &config.AgentServiceConnectProxyConfig{}
		c.config.Proxy = proxyConfig
	}
	consulProxyConfig := proxyConfig.ToConsulType()
	if consulProxyConfig == nil {
		consulProxyConfig = &api.AgentServiceConnectProxyConfig{}
	}

	proxySvcID, proxySvcName := makeProxySvcIDAndName(serviceRegistration.Service.ID, serviceRegistration.Service.Service)
	// The service and proxy are separate catalog registrations. They are not mutated
	// independently today, but sharing Meta or Tags would let future changes to either
	// registration affect the other.
	proxyService := &api.AgentService{
		ID:                proxySvcID,
		Service:           proxySvcName,
		Kind:              api.ServiceKindConnectProxy,
		Address:           taskMeta.NodeIP(),
		Port:              proxyConfig.GetPublicListenerPort(),
		Meta:              maps.Clone(serviceRegistration.Service.Meta),
		Tags:              slices.Clone(serviceRegistration.Service.Tags),
		Proxy:             consulProxyConfig,
		Partition:         serviceRegistration.Service.Partition,
		Namespace:         serviceRegistration.Service.Namespace,
		Weights:           serviceRegistration.Service.Weights,
		EnableTagOverride: serviceRegistration.Service.EnableTagOverride,
		Locality:          serviceRegistration.Service.Locality,
	}

	consulProxyConfig.DestinationServiceID = serviceRegistration.Service.ID
	consulProxyConfig.DestinationServiceName = serviceRegistration.Service.Service
	consulProxyConfig.LocalServicePort = serviceRegistration.Service.Port
	injectECSStatsTags(consulProxyConfig, taskMeta, centralStatsTags)

	if c.config.TransparentProxyEnabled() {
		consulProxyConfig.Mode = api.ProxyModeTransparent
		proxyService.TaggedAddresses = serviceRegistration.Service.TaggedAddresses
	}

	return c.constructCatalogRegistrationPayload(proxyService, taskMeta, clusterARN)
}

func (c *Command) constructGatewayProxyRegistration(taskMeta awsutil.ECSTaskMeta, clusterARN string, centralStatsTags []string) *api.CatalogRegistration {
	serviceName := c.constructServiceName(taskMeta.Family)

	taskID := taskMeta.TaskID()
	serviceID := makeServiceID(serviceName, taskID)

	gatewaySvc := c.config.Gateway.ToConsulType()
	gatewaySvc.ID = serviceID
	gatewaySvc.Service = serviceName
	gatewaySvc.Address = taskMeta.NodeIP()
	gatewaySvc.Meta = mergeMeta(map[string]string{
		"task-id":  taskID,
		"task-arn": taskMeta.TaskARN,
		"source":   "consul-ecs",
	}, c.config.Gateway.Meta)
	if gatewaySvc.Proxy == nil {
		gatewaySvc.Proxy = &api.AgentServiceConnectProxyConfig{}
	}
	injectECSStatsTags(gatewaySvc.Proxy, taskMeta, centralStatsTags)

	switch c.config.Gateway.Kind {
	case api.ServiceKindMeshGateway:
		taggedAddresses := make(map[string]api.ServiceAddress)

		// Default the LAN port if it was not provided.
		gatewaySvc.Port = config.DefaultGatewayPort

		if c.config.Gateway.LanAddress != nil {
			lanAddr := c.config.Gateway.LanAddress.ToConsulType()
			// If a LAN address is provided then use that and add the LAN address to the tagged addresses.
			if lanAddr.Port > 0 {
				gatewaySvc.Port = lanAddr.Port
			}
			if lanAddr.Address != "" {
				gatewaySvc.Address = lanAddr.Address
				taggedAddresses[config.TaggedAddressLAN] = lanAddr
			}
		}

		// TODO if assign_public_ip is set and the WAN address is not provided then
		// we need to find the Public IP of the task (or LB) and use that for the WAN address.
		if c.config.Gateway.WanAddress != nil {
			wanAddr := c.config.Gateway.WanAddress.ToConsulType()
			if wanAddr.Address != "" {
				if wanAddr.Port == 0 {
					wanAddr.Port = gatewaySvc.Port
				}
				taggedAddresses[config.TaggedAddressWAN] = wanAddr
			}
		}
		if len(taggedAddresses) > 0 {
			gatewaySvc.TaggedAddresses = taggedAddresses
		}
	}

	return c.constructCatalogRegistrationPayload(gatewaySvc, taskMeta, clusterARN)
}

// fetchCentralStatsTags returns envoy_stats_tags from proxy-defaults/global, or nil when the
// task's proxy config sets its own. Failures are logged and never block registration.
func (c *Command) fetchCentralStatsTags(consulClient *api.Client) []string {
	if _, ok := c.localProxyConfig()[envoyStatsTagsConfigKey]; ok {
		return nil
	}

	// proxy-defaults/global exists once per admin partition and only in the default namespace, which is
	// where Consul reads it from when merging central config. The client already scopes requests to the
	// task's partition, so only the namespace needs overriding. The namespace may come from the config or
	// from CONSUL_NAMESPACE (api.NewClient falls back to it); on CE neither is set and no ns is sent.
	// Consul references (hashicorp/consul):
	//   - agent/grpc-external/services/dataplane/get_envoy_bootstrap_params.go: merges central config
	//     into the proxy registration via configentry.MergeNodeServiceWithCentralConfig.
	//   - agent/consul/state/config_entry.go (readDiscoveryChainConfigEntriesTxn): proxy-defaults looked up
	//     with structs.DefaultEnterpriseMetaInPartition(...) and keyed by PartitionOrDefault().
	//   - agent/configentry/merge_service_config.go (MergeServiceConfig): mergo.Merge only fills missing
	//     Proxy.Config keys, which is why the registration's envoy_stats_tags would hide the central ones.
	opts := &api.QueryOptions{}
	if c.config.ClientConfig().Namespace != "" || os.Getenv(api.HTTPNamespaceEnvName) != "" {
		opts.Namespace = "default"
	}
	ctx, cancel := context.WithTimeout(context.Background(), proxyDefaultsLookupTimeout)
	defer cancel()
	entry, _, err := consulClient.ConfigEntries().Get(api.ProxyDefaults, api.ProxyConfigGlobal, opts.WithContext(ctx))
	if err != nil {
		if isConfigEntryNotFoundError(err) {
			c.log.Debug("no proxy-defaults entry; no central envoy_stats_tags to inherit")
		} else {
			c.log.Warn("unable to read proxy-defaults; registering without central envoy_stats_tags", "error", err)
		}
		return nil
	}
	proxyDefaults, ok := entry.(*api.ProxyConfigEntry)
	if !ok {
		return nil
	}
	tags := statsTagsFromConfigValue(proxyDefaults.Config[envoyStatsTagsConfigKey])
	if len(tags) > 0 {
		c.log.Debug("inheriting envoy_stats_tags from proxy-defaults", "tags", tags)
	}
	return tags
}

func (c *Command) localProxyConfig() map[string]interface{} {
	if c.config.IsGateway() {
		if c.config.Gateway.Proxy != nil {
			return c.config.Gateway.Proxy.Config
		}
		return nil
	}
	if c.config.Proxy != nil {
		return c.config.Proxy.Config
	}
	return nil
}

func statsTagsFromConfigValue(value interface{}) []string {
	switch tags := value.(type) {
	case string:
		// Consul's config entry decoding collapses one-element lists to a scalar.
		return []string{tags}
	case []string:
		return slices.Clone(tags)
	case []interface{}:
		result := make([]string, 0, len(tags))
		for _, v := range tags {
			if tag, ok := v.(string); ok {
				result = append(result, tag)
			}
		}
		return result
	}
	return nil
}

// injectECSStatsTags appends this task's ecs_task_id to envoy_stats_tags. centralStatsTags seed the list
// when the proxy config has none, since setting the key here stops Consul merging in proxy-defaults.
func injectECSStatsTags(proxy *api.AgentServiceConnectProxyConfig, taskMeta awsutil.ECSTaskMeta, centralStatsTags []string) {
	if proxy == nil {
		return
	}
	if proxy.Config == nil {
		// Consul's proxy Config is an open JSON passthrough; the specific tag value remains a string slice.
		proxy.Config = make(map[string]interface{})
	}

	source, ok := proxy.Config[envoyStatsTagsConfigKey]
	if !ok {
		source = centralStatsTags
	}

	var tags []string
	for _, tag := range statsTagsFromConfigValue(source) {
		// Consul lowercases stats tag names, so a configured ECS_Task_ID would collide with ours.
		name, _, _ := strings.Cut(tag, "=")
		if !strings.EqualFold(strings.TrimSpace(name), ecsTaskIDStatsTagName) {
			tags = append(tags, tag)
		}
	}

	// Any configured ecs_task_id was dropped above, so Envoy gets exactly one, carrying this task's ID.
	tags = append(tags, ecsTaskIDStatsTagName+"="+taskMeta.TaskID())
	proxy.Config = maps.Clone(proxy.Config)
	proxy.Config[envoyStatsTagsConfigKey] = tags
}

func (c *Command) constructCatalogRegistrationPayload(service *api.AgentService, taskMeta awsutil.ECSTaskMeta, clusterARN string) *api.CatalogRegistration {
	return &api.CatalogRegistration{
		Node:           clusterARN,
		NodeMeta:       getNodeMeta(),
		Address:        taskMeta.NodeIP(),
		Service:        service,
		Checks:         c.constructChecks(service),
		Partition:      service.Partition,
		SkipNodeUpdate: true,
	}
}

// copyECSBinaryToSharedVolume copies the consul-ecs binary to a volume.
// This can be later used to perform health checks against envoy's public
// listener port with the `netdial` command. The `app-entrypoint` and
// `envoy-entrypoint` commands are also intended to be used with other
// containers. This is one other reason to copy the binary to a shared volume.
func (c *Command) copyECSBinaryToSharedVolume() error {
	ex, err := os.Executable()
	if err != nil {
		return err
	}

	// Dynamic linking (e.g. Cgo) can interfere with reading the executable path
	// due to the dynamic linker being used to launch the `consul-ecs` binary.
	// If detected, fall back to searching for the current executable via os.Args and PATH.
	// c.f. https://go.dev/src/os/executable_path.go
	if ok, _ := regexp.MatchString("ld-[^.]+\\.so\\.[0-9]+", ex); ok {
		c.log.Debug("got dynamic linker from os.Executable(), falling back to path search", "found", ex)
		pathEx, err := exec.LookPath(os.Args[0])
		if err != nil {
			return err
		}
		pathEx, err = filepath.EvalSymlinks(pathEx)
		if err != nil {
			return err
		}
		pathEx, err = filepath.Abs(pathEx)
		if err != nil {
			return err
		}
		ex = pathEx
	}

	data, err := os.ReadFile(ex)
	if err != nil {
		return err
	}

	copyConsulECSBinary := path.Join(c.config.BootstrapDir, "consul-ecs")
	err = os.WriteFile(copyConsulECSBinary, data, 0755)
	if err != nil {
		return err
	}
	c.log.Info("copied binary", "source", ex, "destination", copyConsulECSBinary)
	return nil
}

// generateAndWriteDataplaneConfig generates the configuration json
// needed for dataplane to configure itself and writes it to a shared
// volume.
func (c *Command) generateAndWriteDataplaneConfig(proxyRegistration *api.CatalogRegistration, consulLoginCreds *discovery.Credentials, caCertFilePath string, consulDNSEnabled bool) error {
	input := &dataplane.GetDataplaneConfigJSONInput{
		ProxyRegistration:      proxyRegistration,
		ConsulServerConfig:     c.config.ConsulServers,
		ConsulLoginCredentials: consulLoginCreds,
		CACertFile:             caCertFilePath,
		LogLevel:               logging.FromConfig(c.config).LogLevel,
		ConsulDNSEnabled:       consulDNSEnabled,
	}

	if c.config.IsGateway() {
		input.ProxyHealthCheckPort = config.GetHealthCheckPort(c.config.Gateway.HealthCheckPort)
	} else {
		input.ProxyHealthCheckPort = config.GetHealthCheckPort(c.config.Proxy.HealthCheckPort)
	}

	dataplaneConfigPath := path.Join(c.config.BootstrapDir, dataplaneConfigFileName)
	configJSON, err := input.GetDataplaneConfigJSON()
	if err != nil {
		return err
	}

	err = os.WriteFile(dataplaneConfigPath, configJSON, 0444)
	if err != nil {
		return err
	}
	c.log.Info("wrote dataplane config to ", dataplaneConfigPath)
	return nil
}

// writeRPCCACertToSharedVolume writes the cert PEM to a shared volume
// in the following conditions
//  1. TLS must be enabled for gRPC
//  2. CONSUL_GRPC_CACERT_PEM should contain the PEM. If not,
//     we rely on `consulServers.defaults.caCertFile` or `consulServers.grpc.caCertFile`
//
// This is done because dataplane always expects a CA cert file path to be passed for
// configuring it's own TLS settings.
func (c *Command) writeRPCCACertToSharedVolume() (string, error) {
	tlsSettings := c.config.ConsulServers.GetGRPCTLSSettings()
	if !tlsSettings.Enabled {
		return "", nil
	}

	pem := os.Getenv(config.ConsulGRPCCACertPemEnvVar)
	if pem == "" {
		return tlsSettings.CaCertFile, nil
	}

	caCertPath := path.Join(c.config.BootstrapDir, caCertFileName)
	err := os.WriteFile(caCertPath, []byte(pem), 0444)
	if err != nil {
		return "", err
	}

	return caCertPath, nil
}

func (c *Command) applyTrafficRedirectionRules(consulClient *api.Client, proxyRegistration *api.CatalogRegistration, clusterARN string) error {
	proxySvc, err := getProxyServiceRegistration(consulClient, clusterARN, proxyRegistration.Service.ID)
	if err != nil {
		return err
	}

	if c.trafficRedirectionProvider == nil {
		c.trafficRedirectionProvider = redirecttraffic.New(c.config,
			proxySvc,
			[]int{
				config.GetHealthCheckPort(c.config.Proxy.HealthCheckPort),
			},
		)
	}

	err = c.trafficRedirectionProvider.Apply()
	if err != nil {
		return fmt.Errorf("failed to setup traffic redirection rules: %w", err)
	}

	c.log.Info("successfully applied traffic redirection rules")

	return nil
}

func getProxyServiceRegistration(consulClient *api.Client, clusterARN, svcID string) (*api.AgentService, error) {
	svcList, _, err := consulClient.Catalog().NodeServiceList(clusterARN, &api.QueryOptions{
		Filter:             fmt.Sprintf("ID == %q", svcID),
		MergeCentralConfig: true,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to fetch proxy service from Consul: %w", err)
	}

	if len(svcList.Services) < 1 {
		return nil, fmt.Errorf("proxy service with ID %s not found", svcID)
	}

	if len(svcList.Services) > 1 {
		return nil, fmt.Errorf("expected to find only one proxy service with ID %s, but more were found", svcID)
	}

	proxySvc := svcList.Services[0]
	if proxySvc.Proxy == nil {
		return nil, fmt.Errorf("service %s is not a proxy", svcID)
	}
	return proxySvc, nil
}

func getNodeMeta() map[string]string {
	return map[string]string{
		config.SyntheticNode: "true",
	}
}

func makeServiceID(serviceName, taskID string) string {
	return fmt.Sprintf("%s-%s", serviceName, taskID)
}

func makeProxySvcIDAndName(serviceID, serviceName string) (string, string) {
	fmtStr := "%s-sidecar-proxy"
	return fmt.Sprintf(fmtStr, serviceID), fmt.Sprintf(fmtStr, serviceName)
}

func mergeMeta(m1, m2 map[string]string) map[string]string {
	result := make(map[string]string)

	for k, v := range m1 {
		result[k] = v
	}

	for k, v := range m2 {
		result[k] = v
	}

	return result
}

func getLocalityParams(taskMeta awsutil.ECSTaskMeta) *api.Locality {
	region := awsutil.GetAWSRegion()
	zone := taskMeta.AvailabilityZone

	if region == "" {
		return nil
	}

	return &api.Locality{
		Region: region,
		Zone:   zone,
	}
}

// registerServiceDefaults registers service defaults with passive health check
// for network partition resilience mode. It fetches any existing service defaults,
// merges the configurations, and only adds passive health check if not already present.
// The passive health check is applied to all upstreams via UpstreamConfig.Defaults.
func (c *Command) registerServiceDefaults(consulClient *api.Client, service *api.AgentService, resilience *config.NetworkPartitionResilienceConfig) error {
	// Fetch existing service defaults configuration
	queryOpts := &api.QueryOptions{}
	if service.Partition != "" {
		queryOpts.Partition = service.Partition
	}
	if service.Namespace != "" {
		queryOpts.Namespace = service.Namespace
	}

	var serviceDefaults *api.ServiceConfigEntry

	configEntry, _, err := consulClient.ConfigEntries().Get(api.ServiceDefaults, service.Service, queryOpts)
	if err != nil {
		// Check if this is a "not found" error, which is acceptable and expected
		if isConfigEntryNotFoundError(err) {
			c.log.Debug("service defaults not found, will create new configuration", "service", service.Service)
		} else {
			// Other errors (ACL permission, network, etc.) should be treated as failures
			// since modifying cluster-wide configuration requires proper permissions
			return fmt.Errorf("failed to fetch existing service defaults for service %q: %w", service.Service, err)
		}
	} else if configEntry != nil {
		if existing, ok := configEntry.(*api.ServiceConfigEntry); ok {
			serviceDefaults = existing
			c.log.Debug("found existing service defaults, will merge configurations", "service", service.Service)
		}
	}

	// If no existing service defaults, create a new one
	if serviceDefaults == nil {
		serviceDefaults = &api.ServiceConfigEntry{
			Kind:      api.ServiceDefaults,
			Name:      service.Service,
			Partition: service.Partition,
			Namespace: service.Namespace,
		}
	}

	// Ensure UpstreamConfig exists
	if serviceDefaults.UpstreamConfig == nil {
		serviceDefaults.UpstreamConfig = &api.UpstreamConfiguration{}
	}

	// Ensure Defaults exists
	if serviceDefaults.UpstreamConfig.Defaults == nil {
		serviceDefaults.UpstreamConfig.Defaults = &api.UpstreamConfig{}
	}

	// Only set PassiveHealthCheck if it doesn't already exist
	if serviceDefaults.UpstreamConfig.Defaults.PassiveHealthCheck == nil {
		// Get the outlier detection config or use defaults
		outlierDetectionCfg := resilience.OutlierDetection
		// Normalize outlier detection config by ensuring pointer fields have valid values
		normalizedCfg := normalizeOutlierDetectionConfig(outlierDetectionCfg)

		// Build PassiveHealthCheck with only non-nil fields
		passiveHealthCheck := &api.PassiveHealthCheck{
			Interval:    normalizedCfg.Interval,
			MaxFailures: normalizedCfg.MaxFailures,
		}

		// Set EnforcingConsecutive5xx if not nil and valid
		if normalizedCfg.EnforcingConsecutive5xx != nil {
			passiveHealthCheck.EnforcingConsecutive5xx = normalizedCfg.EnforcingConsecutive5xx
		}

		// Set Consecutive5xx if not nil and valid
		if normalizedCfg.Consecutive5xx != nil {
			passiveHealthCheck.Consecutive5xx = normalizedCfg.Consecutive5xx
		}

		// Set EnforcingConsecutiveGatewayFailure if not nil and valid
		if normalizedCfg.EnforcingConsecutiveGatewayFailure != nil {
			passiveHealthCheck.EnforcingConsecutiveGatewayFailure = normalizedCfg.EnforcingConsecutiveGatewayFailure
		}

		// Set ConsecutiveGatewayFailure if not nil and valid
		if normalizedCfg.ConsecutiveGatewayFailure != nil {
			passiveHealthCheck.ConsecutiveGatewayFailure = normalizedCfg.ConsecutiveGatewayFailure
		}

		// Set MaxEjectionPercent if not nil and valid
		if normalizedCfg.MaxEjectionPercent != nil {
			passiveHealthCheck.MaxEjectionPercent = normalizedCfg.MaxEjectionPercent
		}

		serviceDefaults.UpstreamConfig.Defaults.PassiveHealthCheck = passiveHealthCheck
		c.log.Info("adding passive health check to service defaults", "service", service.Service)
	} else {
		c.log.Debug("passive health check already exists in service defaults, skipping", "service", service.Service)
	}

	// Register the service defaults with retry logic
	err = backoff.RetryNotify(func() error {
		c.log.Info("registering service defaults with passive health check", "service", service.Service)
		isSuccess, _, setErr := consulClient.ConfigEntries().Set(serviceDefaults, nil)
		if setErr != nil {
			return setErr
		}
		if !isSuccess {
			return fmt.Errorf("failed to set service defaults: operation did not succeed")
		}
		return nil
	}, backoff.WithMaxRetries(backoff.NewConstantBackOff(1*time.Second), 5), retryLogger(c.log))
	if err != nil {
		return err
	}

	c.log.Info("service defaults registered successfully", "service", service.Service)
	return nil
}

// isConfigEntryNotFoundError returns true if the error indicates that a config entry was not found.
// This is used to distinguish between expected "not found" errors and other errors like ACL permission
// issues or network failures that should be treated as failures.
func isConfigEntryNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	// Consul returns "not found" errors with specific strings in the error message
	// Using case-insensitive comparison to handle variations in error formatting
	errMsg := strings.ToLower(err.Error())
	return strings.Contains(errMsg, "not found") ||
		strings.Contains(errMsg, "no such config entry")
}

// normalizeOutlierDetectionConfig ensures the OutlierDetectionConfig is properly initialized.
// If the config is nil, it returns a new config with default values. Otherwise, it returns
// the provided config with any nil pointer fields populated with their default values, so
// callers can rely on EnforcingConsecutiveGatewayFailure and MaxEjectionPercent being set.
func normalizeOutlierDetectionConfig(cfg *config.OutlierDetectionConfig) *config.OutlierDetectionConfig {
	if cfg == nil {
		return config.NewOutlierDetectionConfig()
	}
	if cfg.EnforcingConsecutiveGatewayFailure == nil {
		v := config.DefaultOutlierDetectionEnforcingGatewayFailure
		cfg.EnforcingConsecutiveGatewayFailure = &v
	}
	if cfg.MaxEjectionPercent == nil {
		v := config.DefaultOutlierDetectionMaxEjectionPercent
		cfg.MaxEjectionPercent = &v
	}
	return cfg
}
