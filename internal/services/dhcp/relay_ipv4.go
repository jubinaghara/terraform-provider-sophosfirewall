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

const dhcpRelayIpv4Path = "/network/dhcp/relays/ipv4"

// dhcpRelayModel is the Terraform model for an IPv4 DHCP relay.
type dhcpRelayModel struct {
	ID                  types.String   `tfsdk:"id"`
	Name                types.String   `tfsdk:"name"`
	Interface           types.String   `tfsdk:"interface"`
	DHCPServerAddresses []types.String `tfsdk:"dhcp_server_addresses"`
}

// dhcpRelayPayload is the API payload for an IPv4 DHCP relay.
type dhcpRelayPayload struct {
	ID                      string       `json:"id,omitempty"`
	Name                    string       `json:"name"`
	Interface               sfos.NameRef `json:"interface"`
	DHCPServerAddressesIpv4 []string     `json:"dhcpServerAddressesIpv4"`
}

// DHCPRelayIPv4 manages /network/dhcp/relays/ipv4.
var DHCPRelayIPv4 = &framework.Resource[dhcpRelayModel, dhcpRelayPayload]{
	Name:     "dhcp_relay_ipv4",
	Title:    "DHCP relay (IPv4)",
	Path:     dhcpRelayIpv4Path,
	Schema:   dhcpRelayIPv4Schema(),
	Validate: validateDHCPRelay,
	Expand:   expandDHCPRelayIPv4,
	Flatten:  flattenDHCPRelayIPv4,
}

func dhcpRelayIPv4Schema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPv4 DHCP relay (*Configure > Network > DHCP > Relay*).",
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
				MarkdownDescription: "IPv4 addresses of DHCP servers to relay to (1-8).",
				ElementType:         types.StringType,
				Validators: []validator.List{
					listvalidator.SizeBetween(1, 8),
				},
			},
		},
	}
}

func validateDHCPRelay(_ context.Context, m *dhcpRelayModel, diags *diag.Diagnostics) {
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

func expandDHCPRelayIPv4(_ context.Context, m *dhcpRelayModel, _ *diag.Diagnostics) *dhcpRelayPayload {
	p := &dhcpRelayPayload{
		Name:                    m.Name.ValueString(),
		Interface:               sfos.NameRef{Name: m.Interface.ValueString()},
		DHCPServerAddressesIpv4: make([]string, 0, len(m.DHCPServerAddresses)),
	}
	for _, a := range m.DHCPServerAddresses {
		p.DHCPServerAddressesIpv4 = append(p.DHCPServerAddressesIpv4, a.ValueString())
	}
	return p
}

func flattenDHCPRelayIPv4(_ context.Context, a *dhcpRelayPayload, _ *dhcpRelayModel, _ *diag.Diagnostics) *dhcpRelayModel {
	m := &dhcpRelayModel{
		ID:        types.StringValue(a.ID),
		Name:      types.StringValue(a.Name),
		Interface: types.StringValue(a.Interface.Name),
	}
	for _, a := range a.DHCPServerAddressesIpv4 {
		m.DHCPServerAddresses = append(m.DHCPServerAddresses, types.StringValue(a))
	}
	return m
}
