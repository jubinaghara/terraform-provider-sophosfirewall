// Package dhcp implements DHCP relays and servers.
package dhcp

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const dhcpRelayIpv6Path = "/network/dhcp/relays/ipv6"

// dhcpRelayModelV6 is the Terraform model for an IPv6 DHCP relay.
type dhcpRelayModelV6 struct {
	ID                  types.String   `tfsdk:"id"`
	Name                types.String   `tfsdk:"name"`
	Interface           types.String   `tfsdk:"interface"`
	DHCPServerAddresses []types.String `tfsdk:"dhcp_server_addresses"`
}

// dhcpRelayPayloadV6 is the API payload for an IPv6 DHCP relay.
type dhcpRelayPayloadV6 struct {
	ID                      string       `json:"id,omitempty"`
	Name                    string       `json:"name"`
	Interface               sfos.NameRef `json:"interface"`
	DHCPServerAddressesIpv6 []string     `json:"dhcpServerAddressesIpv6"`
}

// DHCPRelayIPv6 manages /network/dhcp/relays/ipv6.
var DHCPRelayIPv6 = &framework.Resource[dhcpRelayModelV6, dhcpRelayPayloadV6]{
	Name:     "dhcp_relay_ipv6",
	Title:    "DHCP relay (IPv6)",
	Path:     dhcpRelayIpv6Path,
	Schema:   dhcpRelayIPv6Schema(),
	Validate: validateDHCPRelayV6,
	Expand:   expandDHCPRelayIPv6,
	Flatten:  flattenDHCPRelayIPv6,
}

func dhcpRelayIPv6Schema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPv6 DHCP relay (*Configure > Network > DHCP > Relay*).",
		Attributes: map[string]schema.Attribute{
			"id":   framework.IDAttribute(),
			"name": framework.NameAttribute("DHCP relay", 60, false),
			"interface": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Interface to listen for relay requests, e.g. `Port1`.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"dhcp_server_addresses": schema.ListAttribute{
				Required:            true,
				MarkdownDescription: "IPv6 addresses of DHCP servers to relay to (1-8).",
				ElementType:         types.StringType,
				Validators: []validator.List{
					listvalidator.SizeBetween(1, 8),
				},
			},
		},
	}
}

func validateDHCPRelayV6(_ context.Context, m *dhcpRelayModelV6, diags *diag.Diagnostics) {
	seen := map[string]bool{}
	for _, addr := range m.DHCPServerAddresses {
		if addr.IsNull() || addr.IsUnknown() {
			continue
		}
		s := addr.ValueString()
		if seen[s] {
			diags.AddAttributeError(path.Root("dhcp_server_addresses"), "Duplicate address",
				"Address "+s+" appears more than once.")
		}
		seen[s] = true
	}
}

func expandDHCPRelayIPv6(_ context.Context, m *dhcpRelayModelV6, _ *diag.Diagnostics) *dhcpRelayPayloadV6 {
	p := &dhcpRelayPayloadV6{
		Name:                    m.Name.ValueString(),
		Interface:               sfos.NameRef{Name: m.Interface.ValueString()},
		DHCPServerAddressesIpv6: make([]string, 0, len(m.DHCPServerAddresses)),
	}
	for _, a := range m.DHCPServerAddresses {
		p.DHCPServerAddressesIpv6 = append(p.DHCPServerAddressesIpv6, a.ValueString())
	}
	return p
}

func flattenDHCPRelayIPv6(_ context.Context, a *dhcpRelayPayloadV6, _ *dhcpRelayModelV6, _ *diag.Diagnostics) *dhcpRelayModelV6 {
	m := &dhcpRelayModelV6{
		ID:        types.StringValue(a.ID),
		Name:      types.StringValue(a.Name),
		Interface: types.StringValue(a.Interface.Name),
	}
	for _, a := range a.DHCPServerAddressesIpv6 {
		m.DHCPServerAddresses = append(m.DHCPServerAddresses, types.StringValue(a))
	}
	return m
}
