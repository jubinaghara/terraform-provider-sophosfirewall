// Package firewall implements ACL exception rules.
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

const aclExceptionRulesIpv4Path = "/acl-exception-rules/ipv4"

// aclExceptionModel is the Terraform model for an IPv4 ACL exception rule.
type aclExceptionModel struct {
	ID             types.String          `tfsdk:"id"`
	Name           types.String          `tfsdk:"name"`
	Description    types.String          `tfsdk:"description"`
	SourceZone     types.String          `tfsdk:"source_zone"`
	Services       types.Set             `tfsdk:"services"`
	Action         types.String          `tfsdk:"action"`
	SourceNetworks *shared.NetworksModel `tfsdk:"source_networks"`
}

// aclExceptionPayload is the API payload for an IPv4 ACL exception rule.
type aclExceptionPayload struct {
	ID             string                            `json:"id,omitempty"`
	Name           string                            `json:"name"`
	Description    *string                           `json:"description,omitempty"`
	SourceZone     sfos.Selector[shared.ZoneList]    `json:"sourceZone"`
	Services       []aclService                      `json:"services"`
	Action         string                            `json:"action"`
	SourceNetworks sfos.Selector[shared.NetworkList] `json:"sourceNetworks"`
}

// aclService is a single ACL exception service entry.
type aclService struct {
	Name string `json:"name"`
}

// ACLExceptionIPv4 manages /acl-exception-rules/ipv4.
var ACLExceptionIPv4 = &framework.Resource[aclExceptionModel, aclExceptionPayload]{
	Name:     "acl_exception_rule_ipv4",
	Title:    "ACL exception rule (IPv4)",
	Path:     aclExceptionRulesIpv4Path,
	Schema:   aclExceptionSchema(),
	Validate: validateACLException,
	Expand:   expandACLException,
	Flatten:  flattenACLException,
}

// ACL exception services accepted by the API.
var aclServices = []string{
	"https", "ssh", "dns", "dynamicRouting", "ping", "ping6", "sslVpn",
	"userPortal", "webProxy", "vpnPortal", "adSso", "captivePortal",
	"radiusSso", "clientAuthentication", "chromebookSso", "wirelessProtection",
	"smtpRelay", "snmp", "red", "ipsec",
}

func aclExceptionSchema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPv4 ACL exception rule (*Configure > Network > ACL Exception Rules*).",
		Attributes: map[string]schema.Attribute{
			"id": framework.IDAttribute(),
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the ACL exception rule (1-60 characters).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 60),
					framework.ObjectName(),
				},
			},
			"description": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Description.",
			},
			"source_zone": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Source zone for this exception rule.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"services": schema.SetAttribute{
				Required:            true,
				MarkdownDescription: "Services to exempt: " + framework.OneOfMarkdown(aclServices...),
				ElementType:         types.StringType,
				Validators:          nil,
			},
			"action": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Action: `accept` or `drop`. Default: `accept`.",
				Default:             stringdefault.StaticString("accept"),
				Validators:          []validator.String{stringvalidator.OneOf("accept", "drop")},
			},
			"source_networks": shared.NetworksAttribute("Source networks to exempt. Omit to exempt any."),
		},
	}
}

func validateACLException(_ context.Context, m *aclExceptionModel, diags *diag.Diagnostics) {
	_ = m
}

func expandACLException(ctx context.Context, m *aclExceptionModel, diags *diag.Diagnostics) *aclExceptionPayload {
	p := &aclExceptionPayload{
		Name:           m.Name.ValueString(),
		Description:    framework.StringPtr(m.Description),
		SourceZone:     sfos.Match(shared.ZoneList{Zones: []sfos.NameRef{{Name: m.SourceZone.ValueString()}}}),
		Action:         m.Action.ValueString(),
		SourceNetworks: shared.ExpandNetworks(ctx, m.SourceNetworks, diags),
	}
	p.Services = make([]aclService, 0)
	for _, v := range m.Services.Elements() {
		s, _ := v.(types.String).ValueString(), ""
		_ = s
		strVal, ok := v.(types.String)
		if ok {
			p.Services = append(p.Services, aclService{Name: strVal.ValueString()})
		}
	}
	return p
}

func flattenACLException(ctx context.Context, a *aclExceptionPayload, _ *aclExceptionModel, diags *diag.Diagnostics) *aclExceptionModel {
	m := &aclExceptionModel{
		ID:          types.StringValue(a.ID),
		Name:        types.StringValue(a.Name),
		Description: framework.StringOr(a.Description, ""),
		Action:      framework.NonEmpty(a.Action),
	}
	if !a.SourceZone.Any {
		if len(a.SourceZone.Items.Zones) > 0 {
			m.SourceZone = types.StringValue(a.SourceZone.Items.Zones[0].Name)
		}
	}
	m.Services = framework.StringSet(ctx, func() []string {
		out := make([]string, len(a.Services))
		for i, s := range a.Services {
			out[i] = s.Name
		}
		return out
	}(), diags)
	m.SourceNetworks = shared.FlattenNetworks(ctx, a.SourceNetworks, diags)
	return m
}
