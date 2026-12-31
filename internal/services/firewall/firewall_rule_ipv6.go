// Package firewall implements firewall rules (IPv4 and IPv6).
package firewall

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/shared"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const ipv6RulesPath = "/firewall/rules/ipv6"

// ruleV6Model is the Terraform model for an IPv6 firewall rule.
type ruleV6Model struct {
	ID                  types.String          `tfsdk:"id"`
	Name                types.String          `tfsdk:"name"`
	Description         types.String          `tfsdk:"description"`
	Enabled             types.Bool            `tfsdk:"enabled"`
	Action              types.String          `tfsdk:"action"`
	Position            types.String          `tfsdk:"position"`
	PositionReference   types.String          `tfsdk:"position_reference"`
	SourceZones         types.Set             `tfsdk:"source_zones"`
	DestinationZones    types.Set             `tfsdk:"destination_zones"`
	SourceNetworks      *shared.NetworksModel `tfsdk:"source_networks"`
	DestinationNetworks *shared.NetworksModel `tfsdk:"destination_networks"`
	Services            types.Set             `tfsdk:"services"`
	ServiceGroups       types.Set             `tfsdk:"service_groups"`
	Schedule            types.String          `tfsdk:"schedule"`
}

func (m *ruleV6Model) position() shared.Position {
	return shared.Position{Position: m.Position, Reference: m.PositionReference}
}

// ruleV6Payload is the API payload for an IPv6 firewall rule.
type ruleV6Payload struct {
	ID                  string                            `json:"id,omitempty"`
	Name                string                            `json:"name"`
	Description         *string                           `json:"description,omitempty"`
	Enabled             *bool                             `json:"enabled,omitempty"`
	Action              *string                           `json:"action,omitempty"`
	Position            string                            `json:"position,omitempty"`
	ReferenceItem       *sfos.NameRef                     `json:"referenceItem,omitempty"`
	SourceZones         sfos.Selector[shared.ZoneList]    `json:"sourceZones"`
	DestinationZones    sfos.Selector[shared.ZoneList]    `json:"destinationZones"`
	SourceNetworks      sfos.Selector[shared.NetworkList] `json:"sourceNetworks"`
	DestinationNetworks sfos.Selector[shared.NetworkList] `json:"destinationNetworks"`
	ServicesOrGroups    sfos.Selector[shared.ServiceList] `json:"servicesOrGroups"`
	Schedule            *sfos.NameRef                     `json:"schedule,omitempty"`
}

// RuleIPv6 manages /firewall/rules/ipv6.
var RuleIPv6 = &framework.Resource[ruleV6Model, ruleV6Payload]{
	Name:       "firewall_rule_ipv6",
	Title:      "Firewall rule (IPv6)",
	Path:       ipv6RulesPath,
	Schema:     ruleV6Schema(),
	Expand:     expandRuleV6,
	Flatten:    flattenRuleV6,
	CreateOnly: []string{"position", "referenceItem"},
	Validate: func(_ context.Context, m *ruleV6Model, diags *diag.Diagnostics) {
		m.position().Validate(diags)
	},
	AfterUpdate: func(ctx context.Context, c *sfos.Client, plan, state *ruleV6Model, diags *diag.Diagnostics) {
		shared.MoveIfChanged(ctx, c, ipv6RulesPath+"/move", plan.Name.ValueString(), plan.position(), state.position(), diags)
	},
}

func ruleV6Schema() schema.Schema {
	flag := framework.BoolDefault
	ref := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Optional: true, MarkdownDescription: desc, Validators: []validator.String{framework.ObjectName()}}
	}

	attrs := map[string]schema.Attribute{
		"id":          framework.IDAttribute(),
		"name":        framework.NameAttribute("IPv6 firewall rule", 60, false),
		"description": framework.DescriptionAttribute(255),
		"enabled":     flag("Whether the rule is active.", true),
		"action": schema.StringAttribute{
			Optional: true, Computed: true,
			Default:             stringdefault.StaticString("accept"),
			MarkdownDescription: "Action for matching traffic. " + framework.OneOfMarkdown("accept", "drop", "reject") + " Defaults to `accept`.",
			Validators:          []validator.String{stringvalidator.OneOf("accept", "drop", "reject")},
		},
		"source_zones":         framework.NameSetAttribute("Source zones. Omit to match any zone."),
		"destination_zones":    framework.NameSetAttribute("Destination zones. Omit to match any zone."),
		"source_networks":      shared.NetworksAttribute("Source networks and devices."),
		"destination_networks": shared.NetworksAttribute("Destination networks."),
		"services":             framework.NameSetAttribute("Names of services. Omit both `services` and `service_groups` to match any service."),
		"service_groups":       framework.NameSetAttribute("Names of service groups."),
		"schedule":             ref("Name of the schedule during which the rule is active. Omit for always."),
	}
	for k, v := range shared.PositionAttributes("IPv6 firewall rule") {
		attrs[k] = v
	}

	return schema.Schema{
		MarkdownDescription: "Manages an IPv6 firewall rule (*Protect > Rules and policies > Firewall rules*). " +
			"Zones, networks and services reference other objects by name; omitting a match criterion matches *any*.",
		Attributes: attrs,
	}
}

func expandRuleV6(ctx context.Context, m *ruleV6Model, diags *diag.Diagnostics) *ruleV6Payload {
	pos, refItem := m.position().API()
	p := &ruleV6Payload{
		Name:                m.Name.ValueString(),
		Description:         framework.StringPtr(m.Description),
		Enabled:             framework.BoolPtr(m.Enabled),
		Action:              framework.StringPtr(m.Action),
		SourceZones:         shared.ExpandZones(ctx, m.SourceZones, diags),
		DestinationZones:    shared.ExpandZones(ctx, m.DestinationZones, diags),
		SourceNetworks:      shared.ExpandNetworks(ctx, m.SourceNetworks, diags),
		DestinationNetworks: shared.ExpandNetworks(ctx, m.DestinationNetworks, diags),
		ServicesOrGroups:    shared.ExpandServices(ctx, m.Services, m.ServiceGroups, diags),
		Schedule:            framework.Ref(m.Schedule),
		Position:            pos,
		ReferenceItem:       refItem,
	}
	return p
}

func flattenRuleV6(ctx context.Context, a *ruleV6Payload, prior *ruleV6Model, diags *diag.Diagnostics) *ruleV6Model {
	m := &ruleV6Model{
		ID:                  types.StringValue(a.ID),
		Name:                types.StringValue(a.Name),
		Description:         framework.StringOr(a.Description, ""),
		Enabled:             framework.BoolOr(a.Enabled, true),
		Action:              framework.StringOr(a.Action, "accept"),
		Position:            types.StringNull(),
		PositionReference:   types.StringNull(),
		SourceZones:         shared.FlattenZones(ctx, a.SourceZones, diags),
		DestinationZones:    shared.FlattenZones(ctx, a.DestinationZones, diags),
		SourceNetworks:      shared.FlattenNetworks(ctx, a.SourceNetworks, diags),
		DestinationNetworks: shared.FlattenNetworks(ctx, a.DestinationNetworks, diags),
		Schedule:            framework.RefName(a.Schedule),
	}
	m.Services, m.ServiceGroups = shared.FlattenServices(ctx, a.ServicesOrGroups, diags)
	if prior != nil {
		// Positions are write-only: keep what was configured.
		m.Position, m.PositionReference = prior.Position, prior.PositionReference
	}
	return m
}
