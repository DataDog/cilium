// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v12"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/api/helpers"
	metricsmock "github.com/cilium/cilium/pkg/api/metrics/mock"
	"github.com/cilium/cilium/pkg/azure/types"
	iputil "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	"github.com/cilium/cilium/pkg/mac"
)

func TestParseInterface(t *testing.T) {
	ifaceID := "/subscriptions/xxx/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1"
	subnetID := "/subscriptions/xxx/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/subnet1"

	newIPConfig := func(ip string, primary bool) *armnetwork.InterfaceIPConfiguration {
		return &armnetwork.InterfaceIPConfiguration{
			Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
				PrivateIPAddress:  new(ip),
				Primary:           new(primary),
				ProvisioningState: new(armnetwork.ProvisioningStateSucceeded),
				Subnet:            &armnetwork.Subnet{ID: new(subnetID)},
			},
		}
	}

	newIface := func(configs ...*armnetwork.InterfaceIPConfiguration) *armnetwork.Interface {
		return &armnetwork.Interface{
			ID: new(ifaceID),
			Properties: &armnetwork.InterfacePropertiesFormat{
				IPConfigurations: configs,
			},
		}
	}

	subnetMap := ipamTypes.SubnetMap{
		subnetID: &ipamTypes.Subnet{
			ID:   subnetID,
			CIDR: netip.MustParsePrefix("10.0.0.0/24"),
		},
	}

	tests := []struct {
		name             string
		iface            *armnetwork.Interface
		subnets          ipamTypes.SubnetMap
		usePrimary       bool
		expectedIP       iputil.Addr
		expectedAddrs    []iputil.Addr
		expectedPrefixes []iputil.Prefix
		expectedSubnetID string
		expectedCIDR     iputil.Prefix
		expectedGateway  iputil.Addr
	}{
		{
			name: "primary and secondaries, usePrimary=false",
			iface: newIface(
				newIPConfig("10.0.0.4", true),
				newIPConfig("10.0.0.5", false),
				newIPConfig("10.0.0.6", false),
			),
			subnets:    subnetMap,
			usePrimary: false,
			expectedIP: iputil.AddrFrom(netip.MustParseAddr("10.0.0.4")),
			expectedAddrs: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.5")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.6")),
			},
			expectedSubnetID: subnetID,
			expectedCIDR:     iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")),
			expectedGateway:  iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
		},
		{
			name: "primary and secondaries, usePrimary=true",
			iface: newIface(
				newIPConfig("10.0.0.4", true),
				newIPConfig("10.0.0.5", false),
				newIPConfig("10.0.0.6", false),
			),
			subnets:    subnetMap,
			usePrimary: true,
			expectedIP: iputil.AddrFrom(netip.MustParseAddr("10.0.0.4")),
			expectedAddrs: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.4")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.5")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.6")),
			},
			expectedSubnetID: subnetID,
			expectedCIDR:     iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")),
			expectedGateway:  iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
		},
		{
			name:             "only primary, usePrimary=false, subnet derived from primary",
			iface:            newIface(newIPConfig("10.0.0.4", true)),
			subnets:          subnetMap,
			usePrimary:       false,
			expectedIP:       iputil.AddrFrom(netip.MustParseAddr("10.0.0.4")),
			expectedAddrs:    nil,
			expectedSubnetID: subnetID,
			expectedCIDR:     iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")),
			expectedGateway:  iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
		},
		{
			name: "prefixes",
			iface: newIface(
				newIPConfig("10.0.0.4", true),
				newIPConfig("10.0.0.5", false),
				newIPConfig("10.0.0.16/28", false),
				&armnetwork.InterfaceIPConfiguration{
					Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
						PrivateIPAddress:             new("10.0.0.32"),
						PrivateIPAddressPrefixLength: new(int32(28)),
						ProvisioningState:            new(armnetwork.ProvisioningStateSucceeded),
						Subnet:                       &armnetwork.Subnet{ID: new(subnetID)},
					},
				},
			),
			subnets:       subnetMap,
			expectedIP:    iputil.AddrFrom(netip.MustParseAddr("10.0.0.4")),
			expectedAddrs: []iputil.Addr{iputil.AddrFrom(netip.MustParseAddr("10.0.0.5"))},
			expectedPrefixes: []iputil.Prefix{
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")),
				iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.32/28")),
			},
			expectedSubnetID: subnetID,
			expectedCIDR:     iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")),
			expectedGateway:  iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
		},
		{
			name:          "no IPConfigurations",
			iface:         newIface(),
			usePrimary:    false,
			expectedIP:    iputil.Addr{},
			expectedAddrs: nil,
		},
		{
			name: "no primary flag set on any config",
			iface: newIface(
				newIPConfig("10.0.0.5", false),
				newIPConfig("10.0.0.6", false),
			),
			subnets:    subnetMap,
			usePrimary: false,
			expectedIP: iputil.Addr{},
			expectedAddrs: []iputil.Addr{
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.5")),
				iputil.AddrFrom(netip.MustParseAddr("10.0.0.6")),
			},
			expectedSubnetID: subnetID,
			expectedCIDR:     iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")),
			expectedGateway:  iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
		},
		{
			name: "nil Primary pointer treated as non-primary",
			iface: newIface(&armnetwork.InterfaceIPConfiguration{
				Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
					PrivateIPAddress:  new("10.0.0.5"),
					Primary:           nil,
					ProvisioningState: new(armnetwork.ProvisioningStateSucceeded),
					Subnet:            &armnetwork.Subnet{ID: new(subnetID)},
				},
			}),
			subnets:          subnetMap,
			usePrimary:       false,
			expectedIP:       iputil.Addr{},
			expectedAddrs:    []iputil.Addr{iputil.AddrFrom(netip.MustParseAddr("10.0.0.5"))},
			expectedSubnetID: subnetID,
			expectedCIDR:     iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.0/24")),
			expectedGateway:  iputil.AddrFrom(netip.MustParseAddr("10.0.0.1")),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := parseInterface(hivetest.Logger(t), tt.iface, tt.subnets, tt.usePrimary)
			require.NotNil(t, got)
			require.Equal(t, ifaceID, got.ID)
			require.Equal(t, tt.expectedIP, got.IP)
			require.Equal(t, tt.expectedSubnetID, got.Subnet.ID)
			require.Equal(t, tt.expectedCIDR, got.Subnet.CIDR)
			require.Equal(t, tt.expectedGateway, got.Gateway)

			gotAddrs := make([]iputil.Addr, 0, len(got.Addresses))
			for _, a := range got.Addresses {
				gotAddrs = append(gotAddrs, a.IP)
			}
			if tt.expectedAddrs == nil {
				require.Empty(t, gotAddrs)
			} else {
				require.Equal(t, tt.expectedAddrs, gotAddrs)
			}

			var gotPrefixes []iputil.Prefix
			for _, p := range got.Prefixes {
				require.Equal(t, types.StateSucceeded, p.State)
				gotPrefixes = append(gotPrefixes, p.CIDR)
			}
			require.Equal(t, tt.expectedPrefixes, gotPrefixes)
		})
	}
}

func TestParseInterfacePrefixWithoutProvisioningState(t *testing.T) {
	iface := &armnetwork.Interface{
		ID: new("nic1"),
		Properties: &armnetwork.InterfacePropertiesFormat{
			IPConfigurations: []*armnetwork.InterfaceIPConfiguration{{
				Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
					PrivateIPAddress: new("10.0.0.16/28"),
				},
			}},
		},
	}

	_, got := parseInterface(hivetest.Logger(t), iface, nil, false)
	require.Len(t, got.Prefixes, 1)
	require.Equal(t, iputil.PrefixFrom(netip.MustParsePrefix("10.0.0.16/28")), got.Prefixes[0].CIDR)
	require.Empty(t, got.Prefixes[0].State)
}

// newInterfaceWithMAC builds an armnetwork.Interface attached to the given VM,
// with macAddress reported by the Azure API verbatim (empty means the API
// returned no MAC, as happens while the interface is still provisioning).
func newInterfaceWithMAC(id, vmID, macAddress string) *armnetwork.Interface {
	iface := &armnetwork.Interface{
		ID:   new(id),
		Name: new(id),
		Properties: &armnetwork.InterfacePropertiesFormat{
			VirtualMachine: &armnetwork.SubResource{ID: new(vmID)},
		},
	}
	if macAddress != "" {
		iface.Properties.MacAddress = new(macAddress)
	}
	return iface
}

func TestParseInterfacesIntoInstanceMapSkipsInterfacesWithoutMAC(t *testing.T) {
	const vmID = "/subscriptions/xxx/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"

	c := &Client{logger: hivetest.Logger(t)}
	instances := c.ParseInterfacesIntoInstanceMap([]*armnetwork.Interface{
		newInterfaceWithMAC("nic-ready", vmID, "AA-BB-CC-DD-EE-FF"),
		newInterfaceWithMAC("nic-provisioning", vmID, ""),
	}, nil)

	got := []string{}
	instances.ForeachInterface("", func(instanceID, interfaceID string, iface ipamTypes.Interface) error {
		got = append(got, interfaceID)
		return nil
	})
	require.Equal(t, []string{"nic-ready"}, got)
}

func TestParseInterfacesIntoInstanceSkipsInterfacesWithoutMAC(t *testing.T) {
	const vmID = "/subscriptions/xxx/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"

	c := &Client{logger: hivetest.Logger(t)}
	instance := c.ParseInterfacesIntoInstance([]*armnetwork.Interface{
		newInterfaceWithMAC("nic-ready", vmID, "AA-BB-CC-DD-EE-FF"),
		newInterfaceWithMAC("nic-provisioning", vmID, ""),
	}, nil)

	require.Len(t, instance.Interfaces, 1)
	require.Contains(t, instance.Interfaces, "nic-ready")
}

func TestIsMacValid(t *testing.T) {
	tests := []struct {
		name     string
		iface    *types.AzureInterface
		expected bool
	}{
		{
			name:     "nil interface",
			iface:    nil,
			expected: false,
		},
		{
			name:     "unset MAC",
			iface:    &types.AzureInterface{Name: "nic1", ID: "/nic1"},
			expected: false,
		},
		{
			name:     "valid MAC",
			iface:    &types.AzureInterface{Name: "nic1", ID: "/nic1", MAC: mac.MustParseMAC("aa:bb:cc:dd:ee:ff")},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, isMacValid(hivetest.Logger(t), tt.iface))
		})
	}
}

func TestAvailableIPs(t *testing.T) {
	cidr := netip.MustParsePrefix("10.0.0.0/8")
	require.Equal(t, 16777216, availableIPs(cidr))
	cidr = netip.MustParsePrefix("1.1.1.1/32")
	require.Equal(t, 1, availableIPs(cidr))
}

func TestFindPublicIPPrefixByTags(t *testing.T) {
	prefixes := []*armnetwork.PublicIPPrefix{
		{
			ID: new("prefix1"),
			Tags: map[string]*string{
				"env":  new("prod"),
				"pool": new("pool-1"),
			},
			Properties: &armnetwork.PublicIPPrefixPropertiesFormat{
				ProvisioningState: new(armnetwork.ProvisioningStateSucceeded),
				IPPrefix:          new("10.0.0.0/28"),
				PublicIPAddresses: []*armnetwork.ReferencedPublicIPAddress{
					{ID: new("ip1")},
				},
			},
		},
		{
			ID: new("prefix2"),
			Tags: map[string]*string{
				"env": new("dev"),
			},
			Properties: &armnetwork.PublicIPPrefixPropertiesFormat{
				ProvisioningState: new(armnetwork.ProvisioningStateSucceeded),
				IPPrefix:          new("10.1.0.0/28"),
			},
		},
		{
			// Not provisioned
			ID: new("prefix3"),
			Tags: map[string]*string{
				"env": new("staging"),
			},
			Properties: &armnetwork.PublicIPPrefixPropertiesFormat{
				ProvisioningState: new(armnetwork.ProvisioningStateFailed),
				IPPrefix:          new("10.2.0.0/28"),
			},
		},
		{
			// Full
			ID: new("prefix4"),
			Tags: map[string]*string{
				"env": new("test"),
			},
			Properties: &armnetwork.PublicIPPrefixPropertiesFormat{
				ProvisioningState: new(armnetwork.ProvisioningStateSucceeded),
				IPPrefix:          new("10.3.0.0/31"), // 2 IPs
				PublicIPAddresses: []*armnetwork.ReferencedPublicIPAddress{
					{ID: new("ip1")},
					{ID: new("ip2")},
				},
			},
		},
	}

	// Test exact tag match
	prefixID, found := findPublicIPPrefixByTags(prefixes, ipamTypes.Tags{
		"env":  "prod",
		"pool": "pool-1",
	})
	require.True(t, found)
	require.Equal(t, "prefix1", prefixID)

	// Test subset tag match
	prefixID, found = findPublicIPPrefixByTags(prefixes, ipamTypes.Tags{
		"env": "dev",
	})
	require.True(t, found)
	require.Equal(t, "prefix2", prefixID)

	// Test no match for non-existent tags
	_, found = findPublicIPPrefixByTags(prefixes, ipamTypes.Tags{
		"env": "nonexistent",
	})
	require.False(t, found)

	// Test skipping non-provisioned prefix
	_, found = findPublicIPPrefixByTags(prefixes, ipamTypes.Tags{
		"env": "staging",
	})
	require.False(t, found)

	// Test skipping full prefix
	_, found = findPublicIPPrefixByTags(prefixes, ipamTypes.Tags{
		"env": "test",
	})
	require.False(t, found)
}

func TestIsPublicIPProvisionFailed(t *testing.T) {
	tests := []struct {
		name                 string
		instanceViewStatuses []*armcompute.InstanceViewStatus
		expected             bool
	}{
		{
			name: "success",
			instanceViewStatuses: []*armcompute.InstanceViewStatus{
				{
					Code: new("ProvisioningState/succeeded"),
				},
			},
			expected: false,
		},
		{
			name: "failure",
			instanceViewStatuses: []*armcompute.InstanceViewStatus{
				{
					Code: new("ProvisioningState/failed/PublicIpPrefixOutOfIpAddressesForVMScaleSet"),
				},
			},
			expected: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.expected, isPublicIPProvisionFailed(test.instanceViewStatuses))
		})
	}
}

func TestParseSubnetID(t *testing.T) {
	tests := []struct {
		name           string
		subnetID       string
		expectedRG     string
		expectedVNet   string
		expectedSubnet string
		expectError    bool
	}{
		{
			name:           "valid subnet ID",
			subnetID:       "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/myResourceGroup/providers/Microsoft.Network/virtualNetworks/myVNet/subnets/mySubnet",
			expectedRG:     "myResourceGroup",
			expectedVNet:   "myVNet",
			expectedSubnet: "mySubnet",
			expectError:    false,
		},
		{
			name:           "valid subnet ID with different names",
			subnetID:       "/subscriptions/87654321-4321-4321-4321-cba987654321/resourceGroups/test-rg-2/providers/Microsoft.Network/virtualNetworks/prod-vnet/subnets/app-subnet",
			expectedRG:     "test-rg-2",
			expectedVNet:   "prod-vnet",
			expectedSubnet: "app-subnet",
			expectError:    false,
		},
		{
			name:        "invalid format - missing subscription",
			subnetID:    "/resourceGroups/myResourceGroup/providers/Microsoft.Network/virtualNetworks/myVNet/subnets/mySubnet",
			expectError: true,
		},
		{
			name:        "invalid format - missing resource group",
			subnetID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/providers/Microsoft.Network/virtualNetworks/myVNet/subnets/mySubnet",
			expectError: true,
		},
		{
			name:        "invalid format - missing virtual network",
			subnetID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/myResourceGroup/providers/Microsoft.Network/subnets/mySubnet",
			expectError: true,
		},
		{
			name:        "invalid format - missing subnet",
			subnetID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/myResourceGroup/providers/Microsoft.Network/virtualNetworks/myVNet",
			expectError: true,
		},
		{
			name:        "empty subnet ID",
			subnetID:    "",
			expectError: true,
		},
		{
			name:        "invalid provider namespace",
			subnetID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/myResourceGroup/providers/Microsoft.Compute/virtualNetworks/myVNet/subnets/mySubnet",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rg, vnet, subnet, err := parseSubnetID(tt.subnetID)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if rg != tt.expectedRG {
				t.Errorf("expected resource group %q, got %q", tt.expectedRG, rg)
			}

			if vnet != tt.expectedVNet {
				t.Errorf("expected virtual network %q, got %q", tt.expectedVNet, vnet)
			}

			if subnet != tt.expectedSubnet {
				t.Errorf("expected subnet %q, got %q", tt.expectedSubnet, subnet)
			}
		})
	}
}

func TestRemoveInterfaceIPConfigurations(t *testing.T) {
	ipConfig := func(name, address string, primary bool) *armnetwork.InterfaceIPConfiguration {
		return &armnetwork.InterfaceIPConfiguration{
			Name: new(name),
			Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
				PrivateIPAddress: new(address),
				Primary:          new(primary),
			},
		}
	}
	primary := ipConfig("primary", "10.0.0.4", true)
	second := ipConfig("second", "10.0.0.5", false)
	third := ipConfig("third", "10.0.0.6", false)
	prefix := ipConfig("prefix", "10.0.0.16/28", false)
	noName := &armnetwork.InterfaceIPConfiguration{
		Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{PrivateIPAddress: new("10.0.0.7")},
	}
	noProperties := &armnetwork.InterfaceIPConfiguration{Name: new("no-properties")}
	noAddress := &armnetwork.InterfaceIPConfiguration{
		Name:       new("no-address"),
		Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{},
	}

	tests := []struct {
		name        string
		configs     []*armnetwork.InterfaceIPConfiguration
		cidrs       []string
		wantKept    []*armnetwork.InterfaceIPConfiguration
		wantRemoved []string
		wantErr     bool
	}{
		{
			name:        "match by address",
			configs:     []*armnetwork.InterfaceIPConfiguration{primary, second, third},
			cidrs:       []string{"10.0.0.5/32"},
			wantKept:    []*armnetwork.InterfaceIPConfiguration{primary, third},
			wantRemoved: []string{"second"},
		},
		{
			name:        "absent address skipped",
			configs:     []*armnetwork.InterfaceIPConfiguration{primary, second, third},
			cidrs:       []string{"10.0.0.6/32", "10.0.0.99/32"},
			wantKept:    []*armnetwork.InterfaceIPConfiguration{primary, second},
			wantRemoved: []string{"third"},
		},
		{
			name:     "nothing to remove",
			configs:  []*armnetwork.InterfaceIPConfiguration{primary, second},
			cidrs:    []string{"10.0.0.99/32"},
			wantKept: []*armnetwork.InterfaceIPConfiguration{primary, second},
		},
		{
			name:    "nil name on match errors",
			configs: []*armnetwork.InterfaceIPConfiguration{primary, noName},
			cidrs:   []string{"10.0.0.7/32"},
			wantErr: true,
		},
		{
			name:        "match by prefix",
			configs:     []*armnetwork.InterfaceIPConfiguration{primary, second, prefix},
			cidrs:       []string{"10.0.0.16/28"},
			wantKept:    []*armnetwork.InterfaceIPConfiguration{primary, second},
			wantRemoved: []string{"prefix"},
		},
		{
			name:        "nil entry, properties and address kept",
			configs:     []*armnetwork.InterfaceIPConfiguration{nil, noProperties, noAddress, second},
			cidrs:       []string{"10.0.0.5/32"},
			wantKept:    []*armnetwork.InterfaceIPConfiguration{nil, noProperties, noAddress},
			wantRemoved: []string{"second"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cidrs := make([]netip.Prefix, 0, len(test.cidrs))
			for _, c := range test.cidrs {
				cidrs = append(cidrs, netip.MustParsePrefix(c))
			}
			kept, removed, err := removeInterfaceIPConfigurations(test.configs, cidrs)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.wantKept, kept)
			require.Equal(t, test.wantRemoved, removed)
		})
	}
}

func TestRemoveVMSSIPConfigurations(t *testing.T) {
	ipConfig := func(name string, primary bool) *armcompute.VirtualMachineScaleSetIPConfiguration {
		return &armcompute.VirtualMachineScaleSetIPConfiguration{
			Name:       new(name),
			Properties: &armcompute.VirtualMachineScaleSetIPConfigurationProperties{Primary: new(primary)},
		}
	}
	primary := ipConfig("primary", true)
	second := ipConfig("second", false)
	third := ipConfig("third", false)
	noName := &armcompute.VirtualMachineScaleSetIPConfiguration{}

	tests := []struct {
		name     string
		configs  []*armcompute.VirtualMachineScaleSetIPConfiguration
		names    []string
		wantKept []*armcompute.VirtualMachineScaleSetIPConfiguration
		wantErr  bool
	}{
		{
			name:     "drop by name",
			configs:  []*armcompute.VirtualMachineScaleSetIPConfiguration{primary, second, third},
			names:    []string{"second", "third"},
			wantKept: []*armcompute.VirtualMachineScaleSetIPConfiguration{primary},
		},
		{
			name:    "missing name errors",
			configs: []*armcompute.VirtualMachineScaleSetIPConfiguration{primary, second},
			names:   []string{"second", "third"},
			wantErr: true,
		},
		{
			name:     "nil entries kept",
			configs:  []*armcompute.VirtualMachineScaleSetIPConfiguration{nil, noName, second},
			names:    []string{"second"},
			wantKept: []*armcompute.VirtualMachineScaleSetIPConfiguration{nil, noName},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			kept, err := removeVMSSIPConfigurations(test.configs, test.names)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.wantKept, kept)
		})
	}
}

func TestRemoveUnappliedIPConfigurations(t *testing.T) {
	vmssConfig := func(name string, primary bool, prefixLength *int32) *armcompute.VirtualMachineScaleSetIPConfiguration {
		return &armcompute.VirtualMachineScaleSetIPConfiguration{
			Name: new(name),
			Properties: &armcompute.VirtualMachineScaleSetIPConfigurationProperties{
				Primary:                      new(primary),
				PrivateIPAddressPrefixLength: prefixLength,
			},
		}
	}
	primary := vmssConfig("primary", true, nil)
	appliedAddress := vmssConfig("Cilium-bcdfghjk", false, nil)
	failedAddress := vmssConfig("Cilium-lmnpqrst", false, nil)
	appliedPrefix := vmssConfig("Cilium-vwxz2456", false, new(int32(28)))
	failedPrefix := vmssConfig("Cilium-789bcdfg", false, new(int32(28)))
	failedUnowned := vmssConfig("user-managed", false, nil)
	failedUnownedCiliumPrefix := vmssConfig("Cilium-app", false, nil)

	kept := removeUnappliedIPConfigurations(
		[]*armcompute.VirtualMachineScaleSetIPConfiguration{primary, appliedAddress, failedAddress, appliedPrefix, failedPrefix, failedUnowned, failedUnownedCiliumPrefix, nil},
		[]*armnetwork.InterfaceIPConfiguration{
			{Name: new("Cilium-bcdfghjk")},
			{Name: new("Cilium-vwxz2456")},
		},
		isCiliumIPConfiguration,
	)
	require.Equal(t, []*armcompute.VirtualMachineScaleSetIPConfiguration{primary, appliedAddress, appliedPrefix, failedUnowned, failedUnownedCiliumPrefix, nil}, kept)
	require.True(t, isCiliumIPConfigName(generateIpConfigName()))
}

func TestIsVMSSInstanceFailed(t *testing.T) {
	require.False(t, isVMSSInstanceFailed(&armcompute.VirtualMachineScaleSetVM{}))
	require.False(t, isVMSSInstanceFailed(&armcompute.VirtualMachineScaleSetVM{
		Properties: &armcompute.VirtualMachineScaleSetVMProperties{ProvisioningState: new("Succeeded")},
	}))
	require.True(t, isVMSSInstanceFailed(&armcompute.VirtualMachineScaleSetVM{
		Properties: &armcompute.VirtualMachineScaleSetVMProperties{ProvisioningState: new("Failed")},
	}))
}

type vmssTestCredential struct{}

func (vmssTestCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

type vmssTestTransport struct {
	vm      armcompute.VirtualMachineScaleSetVM
	nic     armnetwork.Interface
	updates []armcompute.VirtualMachineScaleSetVM
}

func (tr *vmssTestTransport) Do(req *http.Request) (*http.Response, error) {
	status := http.StatusOK
	var body any
	switch {
	case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/virtualMachines/0"):
		body = tr.vm
	case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/virtualMachines/0/networkInterfaces"):
		body = armnetwork.InterfaceListResult{Value: []*armnetwork.Interface{&tr.nic}}
	case req.Method == http.MethodPut && strings.HasSuffix(req.URL.Path, "/virtualMachines/0"):
		var vm armcompute.VirtualMachineScaleSetVM
		if err := json.NewDecoder(req.Body).Decode(&vm); err != nil {
			return nil, err
		}
		tr.updates = append(tr.updates, vm)
		body = armcompute.VirtualMachineScaleSetVM{
			Properties: &armcompute.VirtualMachineScaleSetVMProperties{ProvisioningState: new("Succeeded")},
		}
	default:
		status = http.StatusNotFound
		body = map[string]any{"error": map[string]string{"code": "NotFound", "message": req.Method + " " + req.URL.Path}}
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(data)),
		Request:    req,
	}, nil
}

func newVMSSTestClient(t *testing.T, transport *vmssTestTransport) *Client {
	options := &arm.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: transport}}
	interfaces, err := armnetwork.NewInterfacesClient("subscription", vmssTestCredential{}, options)
	require.NoError(t, err)
	vms, err := armcompute.NewVirtualMachineScaleSetVMsClient("subscription", vmssTestCredential{}, options)
	require.NoError(t, err)
	metrics := metricsmock.NewMockMetrics()
	return &Client{
		logger:                    hivetest.Logger(t),
		resourceGroup:             "group",
		interfaces:                interfaces,
		virtualMachineScaleSetVMs: vms,
		limiter:                   helpers.NewAPILimiter(metrics, 100, 100),
		metricsAPI:                metrics,
	}
}

func failedVMSSTestVM(configs ...*armcompute.VirtualMachineScaleSetIPConfiguration) armcompute.VirtualMachineScaleSetVM {
	return armcompute.VirtualMachineScaleSetVM{
		Properties: &armcompute.VirtualMachineScaleSetVMProperties{
			ProvisioningState: new("Failed"),
			NetworkProfileConfiguration: &armcompute.VirtualMachineScaleSetVMNetworkProfileConfiguration{
				NetworkInterfaceConfigurations: []*armcompute.VirtualMachineScaleSetNetworkConfiguration{{
					Name:       new("nic0"),
					Properties: &armcompute.VirtualMachineScaleSetNetworkConfigurationProperties{IPConfigurations: configs},
				}},
			},
		},
	}
}

func vmssTestModelConfig(name string, primary bool, prefixLength *int32) *armcompute.VirtualMachineScaleSetIPConfiguration {
	return &armcompute.VirtualMachineScaleSetIPConfiguration{
		Name: new(name),
		Properties: &armcompute.VirtualMachineScaleSetIPConfigurationProperties{
			Primary:                      new(primary),
			PrivateIPAddressPrefixLength: prefixLength,
		},
	}
}

func vmssTestNIC(configs ...*armnetwork.InterfaceIPConfiguration) armnetwork.Interface {
	return armnetwork.Interface{
		Name:       new("nic0"),
		Properties: &armnetwork.InterfacePropertiesFormat{IPConfigurations: configs},
	}
}

func vmssTestNICConfig(name, address string) *armnetwork.InterfaceIPConfiguration {
	return &armnetwork.InterfaceIPConfiguration{
		Name:       new(name),
		Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{PrivateIPAddress: new(address)},
	}
}

func submittedIPConfigs(t *testing.T, vm armcompute.VirtualMachineScaleSetVM) []*armcompute.VirtualMachineScaleSetIPConfiguration {
	t.Helper()
	require.NotNil(t, vm.Properties)
	require.NotNil(t, vm.Properties.NetworkProfileConfiguration)
	nics := vm.Properties.NetworkProfileConfiguration.NetworkInterfaceConfigurations
	require.Len(t, nics, 1)
	require.NotNil(t, nics[0].Properties)
	return nics[0].Properties.IPConfigurations
}

func ipConfigNames(configs []*armcompute.VirtualMachineScaleSetIPConfiguration) []string {
	names := make([]string, 0, len(configs))
	for _, config := range configs {
		names = append(names, *config.Name)
	}
	return names
}

func TestAssignPrivateIpAddressesVMSSDropsRejectedPrefixes(t *testing.T) {
	transport := &vmssTestTransport{
		vm: failedVMSSTestVM(
			vmssTestModelConfig("primary", true, nil),
			vmssTestModelConfig("Cilium-vwxz2456", false, new(int32(28))),
			vmssTestModelConfig("Cilium-789bcdfg", false, new(int32(28))),
			vmssTestModelConfig("user-managed", false, nil),
		),
		nic: vmssTestNIC(
			vmssTestNICConfig("primary", "10.0.0.4"),
			vmssTestNICConfig("Cilium-vwxz2456", "10.0.0.16/28"),
		),
	}
	c := newVMSSTestClient(t, transport)

	require.NoError(t, c.AssignPrivateIpAddressesVMSS(t.Context(), "0", "vmss1", "subnet-1", "nic0", 2))

	require.Len(t, transport.updates, 1)
	configs := submittedIPConfigs(t, transport.updates[0])
	require.Len(t, configs, 5)
	require.Equal(t, []string{"primary", "Cilium-vwxz2456", "user-managed"}, ipConfigNames(configs[:3]))
	require.Equal(t, int32(28), *configs[1].Properties.PrivateIPAddressPrefixLength)
	for _, config := range configs[3:] {
		require.True(t, isCiliumIPConfigName(*config.Name))
		require.Nil(t, config.Properties.PrivateIPAddressPrefixLength)
		require.Equal(t, "subnet-1", *config.Properties.Subnet.ID)
	}
}

func TestUnassignPrivateIpAddressesVMSSCleansUpInOneUpdate(t *testing.T) {
	transport := &vmssTestTransport{
		vm: failedVMSSTestVM(
			vmssTestModelConfig("primary", true, nil),
			vmssTestModelConfig("Cilium-vwxz2456", false, new(int32(28))),
			vmssTestModelConfig("Cilium-bcdfghjk", false, new(int32(28))),
			vmssTestModelConfig("Cilium-789bcdfg", false, new(int32(28))),
			vmssTestModelConfig("Cilium-lmnpqrst", false, nil),
			vmssTestModelConfig("user-managed", false, nil),
		),
		nic: vmssTestNIC(
			vmssTestNICConfig("primary", "10.0.0.4"),
			vmssTestNICConfig("Cilium-vwxz2456", "10.0.0.16/28"),
			vmssTestNICConfig("Cilium-bcdfghjk", "10.0.0.32/28"),
		),
	}
	c := newVMSSTestClient(t, transport)

	require.NoError(t, c.UnassignPrivateIpAddressesVMSS(t.Context(), "0", "vmss1", "nic0", []netip.Prefix{netip.MustParsePrefix("10.0.0.32/28")}))

	require.Len(t, transport.updates, 1)
	require.Equal(t, []string{"primary", "Cilium-vwxz2456", "user-managed"}, ipConfigNames(submittedIPConfigs(t, transport.updates[0])))
}
