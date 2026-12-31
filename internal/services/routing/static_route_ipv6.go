// Package routing implements static routes, custom gateways and SD-WAN routes.
package routing

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const staticRouteIpv6Path = "/routing/static-unicast-routes/ipv6"

// staticRouteV6Model is the Terraform model for an IPv6 static route.
type staticRouteV6Model struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	DestinationAddress types.String `tfsdk:"destination_address"`
	PrefixLength       types.Int64  `tfsdk:"prefix_length"`
	Metric             types.Int64  `tfsdk:"metric"`
	GatewayIPv6        types.String `tfsdk:"gateway_ipv6"`
	Interface          types.String `tfsdk:"interface"`
	Description        types.String `tfsdk:"description"`
}

// staticRouteV6Payload is the API payload for an IPv6 static route.
type staticRouteV6Payload struct {
	ID                     string        `json:"id,omitempty"`
	Name                   string        `json:"name"`
	DestinationAddressIpv6 string        `json:"destinationAddressIpv6"`
	PrefixLength           int64         `json:"prefixLength"`
	Metric                 int64         `json:"metric"`
	GatewayIPv6            *string       `json:"gatewayIpv6,omitempty"`
	Interface              *sfos.NameRef `json:"interface,omitempty"`
	Description            *string       `json:"description,omitempty"`
}

// StaticRouteIPv6 manages /routing/static-unicast-routes/ipv6.
var StaticRouteIPv6 = &framework.Resource[staticRouteV6Model, staticRouteV6Payload]{
	Name:     "static_route_ipv6",
	Title:    "Static route (IPv6)",
	Path:     staticRouteIpv6Path,
	Schema:   staticRouteV6Schema(),
	Validate: validateStaticRouteV6,
	Expand:   expandStaticRouteV6,
	Flatten:  flattenStaticRouteV6,
}

func staticRouteV6Schema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPv6 static unicast route (*Configure > Routing > Static Routes*).",
		Attributes: map[string]schema.Attribute{
			"id": framework.IDAttribute(),
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the static route (1-20 characters, no commas).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 20),
					framework.ObjectName(),
				},
			},
			"destination_address": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Destination IPv6 address.",
				Validators:          []validator.String{framework.IPAddress(128)},
			},
			"prefix_length": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Prefix length (0-128).",
				Validators:          []validator.Int64{int64validator.Between(0, 128)},
			},
			"metric": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Route metric (0-255).",
				Validators:          []validator.Int64{int64validator.Between(0, 255)},
			},
			"gateway_ipv6": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Next-hop IPv6 gateway address.",
				Validators:          []validator.String{framework.IPAddress(128)},
			},
			"interface": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Outgoing interface (mutually exclusive with gateway_ipv6).",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"description": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Description (max 255 characters).",
				Default:             stringdefault.StaticString(""),
				Validators:          []validator.String{stringvalidator.LengthAtMost(255)},
			},
		},
	}
}

func validateStaticRouteV6(ctx context.Context, m *staticRouteV6Model, diags *diag.Diagnostics) {
	gwKnown := !m.GatewayIPv6.IsNull() && !m.GatewayIPv6.IsUnknown()
	ifKnown := !m.Interface.IsNull() && !m.Interface.IsUnknown()
	if gwKnown && ifKnown {
		diags.AddAttributeError(path.Root("interface"), "Invalid configuration",
			fmt.Sprintf("interface and gateway_ipv6 are mutually exclusive; specify only one. (tf-seq-pos: %d)", 0))
	}
	if !gwKnown && !ifKnown {
		diags.AddAttributeError(path.Root("gateway_ipv6"), "Invalid configuration",
			"either gateway_ipv6 or interface must be specified.")
	}
	_ = ctx
}

func expandStaticRouteV6(_ context.Context, m *staticRouteV6Model, _ *diag.Diagnostics) *staticRouteV6Payload {
	p := &staticRouteV6Payload{
		Name:                   m.Name.ValueString(),
		DestinationAddressIpv6: m.DestinationAddress.ValueString(),
		PrefixLength:           m.PrefixLength.ValueInt64(),
		Metric:                 m.Metric.ValueInt64(),
		Description:            framework.StringPtr(m.Description),
	}
	if !m.GatewayIPv6.IsNull() && !m.GatewayIPv6.IsUnknown() {
		s := m.GatewayIPv6.ValueString()
		p.GatewayIPv6 = &s
	}
	if !m.Interface.IsNull() && !m.Interface.IsUnknown() {
		p.Interface = &sfos.NameRef{Name: m.Interface.ValueString()}
	}
	return p
}

func flattenStaticRouteV6(_ context.Context, a *staticRouteV6Payload, _ *staticRouteV6Model, _ *diag.Diagnostics) *staticRouteV6Model {
	m := &staticRouteV6Model{
		ID:                 types.StringValue(a.ID),
		Name:               types.StringValue(a.Name),
		DestinationAddress: types.StringValue(a.DestinationAddressIpv6),
		PrefixLength:       types.Int64Value(a.PrefixLength),
		Metric:             types.Int64Value(a.Metric),
		Description:        framework.StringOr(a.Description, ""),
	}
	if a.GatewayIPv6 != nil {
		m.GatewayIPv6 = types.StringValue(*a.GatewayIPv6)
	}
	if a.Interface != nil {
		m.Interface = types.StringValue(a.Interface.Name)
	}
	return m
}
