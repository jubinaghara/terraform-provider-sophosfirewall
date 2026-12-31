// Package nat implements NAT rules (IPv4 and IPv6).
package nat

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/shared"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const ipv6NatRulesPath = "/nat/rules/ipv6"

// natRuleV6Model is the Terraform model for an IPv6 NAT rule.
type natRuleV6Model struct {
	ID                            types.String          `tfsdk:"id"`
	Name                          types.String          `tfsdk:"name"`
	Description                   types.String          `tfsdk:"description"`
	Enabled                       types.Bool            `tfsdk:"enabled"`
	LinkedFirewallRule            types.String          `tfsdk:"linked_firewall_rule"`
	OriginalServices              types.Set             `tfsdk:"original_services"`
	OriginalServiceGroups         types.Set             `tfsdk:"original_service_groups"`
	TranslatedService             types.String          `tfsdk:"translated_service"`
	InboundInterfaces             types.Set             `tfsdk:"inbound_interfaces"`
	OutboundInterfaces            types.Set             `tfsdk:"outbound_interfaces"`
	OriginalSourceNetworks        *shared.NetworksModel `tfsdk:"original_source_networks"`
	TranslatedSourceNetworks      *shared.NetworksModel `tfsdk:"translated_source_networks"`
	OriginalDestinationNetworks   *shared.NetworksModel `tfsdk:"original_destination_networks"`
	TranslatedDestinationNetworks *shared.NetworksModel `tfsdk:"translated_destination_networks"`
	LoadBalancingMethod           types.String          `tfsdk:"load_balancing_method"`
}

// natRuleV6Payload is the API payload for an IPv6 NAT rule.
type natRuleV6Payload struct {
	ID                        string                              `json:"id,omitempty"`
	Name                      string                              `json:"name"`
	Description               *string                             `json:"description,omitempty"`
	Enabled                   *bool                               `json:"enabled,omitempty"`
	LinkedFirewallRule        *sfos.NameRef                       `json:"linkedFirewallRule,omitempty"`
	OriginalServicesOrGroups  sfos.Selector[shared.ServiceList]   `json:"originalServicesOrGroups"`
	TranslatedService         *sfos.NameRef                       `json:"translatedService,omitempty"`
	InboundInterfaces         sfos.Selector[shared.InterfaceList] `json:"inboundInterfaces"`
	OutboundInterfaces        sfos.Selector[shared.InterfaceList] `json:"outboundInterfaces"`
	OriginalSourceIpv6        sfos.Selector[shared.NetworkList]   `json:"originalSourceIpv6Addresses"`
	TranslatedSourceIpv6      sfos.Selector[shared.NetworkList]   `json:"translatedSourceIpv6Addresses"`
	OriginalDestinationIpv6   sfos.Selector[shared.NetworkList]   `json:"originalDestinationIpv6Addresses"`
	TranslatedDestinationIpv6 sfos.Selector[shared.NetworkList]   `json:"translatedDestinationIpv6Addresses"`
	LoadBalancingMethod       *string                             `json:"loadBalancingMethod,omitempty"`
}

// RuleIPv6 manages /nat/rules/ipv6.
var RuleIPv6 = &framework.Resource[natRuleV6Model, natRuleV6Payload]{
	Name:     "nat_rule_ipv6",
	Title:    "NAT rule (IPv6)",
	Path:     ipv6NatRulesPath,
	Schema:   natRuleV6Schema(),
	Validate: validateNatRuleV6,
	Expand:   expandNatRuleV6,
	Flatten:  flattenNatRuleV6,
}

var lbMethods = []string{"roundRobin", "firstAlive", "random", "stickyIp", "oneToOne"}

func natRuleV6Schema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPv6 NAT rule (*Protect > Rules and Policies > NAT Rules*).",
		Attributes: map[string]schema.Attribute{
			"id": framework.IDAttribute(),
			"name": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Name of the NAT rule (1-60 characters).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 60),
					framework.ObjectName(),
				},
			},
			"description": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Description (max 255 characters).",
				Validators:          []validator.String{stringvalidator.LengthAtMost(255)},
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Whether the rule is enabled.",
			},
			"linked_firewall_rule": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Linked firewall rule name.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"original_services":       framework.NameSetAttribute("Original service names."),
			"original_service_groups": framework.NameSetAttribute("Original service group names."),
			"translated_service": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Translated service name.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"inbound_interfaces":              framework.NameSetAttribute("Inbound interface names."),
			"outbound_interfaces":             framework.NameSetAttribute("Outbound interface names."),
			"original_source_networks":        shared.NetworksAttribute("Original source networks."),
			"translated_source_networks":      shared.NetworksAttribute("Translated source networks."),
			"original_destination_networks":   shared.NetworksAttribute("Original destination networks."),
			"translated_destination_networks": shared.NetworksAttribute("Translated destination networks."),
			"load_balancing_method": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Load balancing method: " + framework.OneOfMarkdown(lbMethods...),
				Validators:          []validator.String{stringvalidator.OneOf(lbMethods...)},
			},
		},
	}
}

func validateNatRuleV6(_ context.Context, m *natRuleV6Model, diags *diag.Diagnostics) {
	_ = m
}

func expandNatRuleV6(ctx context.Context, m *natRuleV6Model, diags *diag.Diagnostics) *natRuleV6Payload {
	p := &natRuleV6Payload{
		Name:                      m.Name.ValueString(),
		Description:               framework.StringPtr(m.Description),
		Enabled:                   framework.BoolPtr(m.Enabled),
		OriginalServicesOrGroups:  shared.ExpandServices(ctx, m.OriginalServices, m.OriginalServiceGroups, diags),
		InboundInterfaces:         shared.ExpandInterfaces(ctx, m.InboundInterfaces, diags),
		OutboundInterfaces:        shared.ExpandInterfaces(ctx, m.OutboundInterfaces, diags),
		OriginalSourceIpv6:        shared.ExpandNetworks(ctx, m.OriginalSourceNetworks, diags),
		TranslatedSourceIpv6:      shared.ExpandNetworks(ctx, m.TranslatedSourceNetworks, diags),
		OriginalDestinationIpv6:   shared.ExpandNetworks(ctx, m.OriginalDestinationNetworks, diags),
		TranslatedDestinationIpv6: shared.ExpandNetworks(ctx, m.TranslatedDestinationNetworks, diags),
		LoadBalancingMethod:       framework.StringPtr(m.LoadBalancingMethod),
	}
	if !m.LinkedFirewallRule.IsNull() && !m.LinkedFirewallRule.IsUnknown() {
		p.LinkedFirewallRule = &sfos.NameRef{Name: m.LinkedFirewallRule.ValueString()}
	}
	if !m.TranslatedService.IsNull() && !m.TranslatedService.IsUnknown() {
		p.TranslatedService = &sfos.NameRef{Name: m.TranslatedService.ValueString()}
	}
	return p
}

func flattenNatRuleV6(ctx context.Context, a *natRuleV6Payload, _ *natRuleV6Model, diags *diag.Diagnostics) *natRuleV6Model {
	m := &natRuleV6Model{
		ID:                  types.StringValue(a.ID),
		Name:                framework.NonEmpty(a.Name),
		Description:         framework.StringOr(a.Description, ""),
		Enabled:             framework.BoolOr(a.Enabled, true),
		LoadBalancingMethod: framework.StringOr(a.LoadBalancingMethod, ""),
	}
	if a.LinkedFirewallRule != nil {
		m.LinkedFirewallRule = types.StringValue(a.LinkedFirewallRule.Name)
	}
	if a.TranslatedService != nil {
		m.TranslatedService = types.StringValue(a.TranslatedService.Name)
	}
	m.OriginalServices, m.OriginalServiceGroups = shared.FlattenServices(ctx, a.OriginalServicesOrGroups, diags)
	m.InboundInterfaces = shared.FlattenInterfaces(ctx, a.InboundInterfaces, diags)
	m.OutboundInterfaces = shared.FlattenInterfaces(ctx, a.OutboundInterfaces, diags)
	m.OriginalSourceNetworks = shared.FlattenNetworks(ctx, a.OriginalSourceIpv6, diags)
	m.TranslatedSourceNetworks = shared.FlattenNetworks(ctx, a.TranslatedSourceIpv6, diags)
	m.OriginalDestinationNetworks = shared.FlattenNetworks(ctx, a.OriginalDestinationIpv6, diags)
	m.TranslatedDestinationNetworks = shared.FlattenNetworks(ctx, a.TranslatedDestinationIpv6, diags)
	return m
}
