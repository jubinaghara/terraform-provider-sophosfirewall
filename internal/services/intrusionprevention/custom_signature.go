// Package intrusionprevention implements IPS custom signatures.
package intrusionprevention

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
)

const customSignaturesPath = "/intrusion-prevention/custom-signatures"

// customSignatureModel is the Terraform model for an IPS custom signature.
type customSignatureModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Action   types.String `tfsdk:"action"`
	Protocol types.String `tfsdk:"protocol"`
	Severity types.String `tfsdk:"severity"`
	Rule     types.String `tfsdk:"rule"`
}

// customSignaturePayload is the API payload for an IPS custom signature.
type customSignaturePayload struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name"`
	Action   string `json:"action"`
	Protocol string `json:"protocol"`
	Severity string `json:"severity"`
	Rule     string `json:"rule"`
}

// CustomSignature manages /intrusion-prevention/custom-signatures.
var CustomSignature = &framework.Resource[customSignatureModel, customSignaturePayload]{
	Name:     "ips_custom_signature",
	Title:    "IPS custom signature",
	Path:     customSignaturesPath,
	Schema:   customSignatureSchema(),
	Validate: validateCustomSignature,
	Expand:   expandCustomSignature,
	Flatten:  flattenCustomSignature,
}

// IPS actions accepted by the API.
var IPSActions = []string{"allowPacket", "dropPacket", "reset", "bypassSession", "dropSession"}

// IPS protocols accepted by the API.
var IPSProtocols = []string{"tcp", "udp", "icmp", "all"}

// IPS severities accepted by the API.
var IPSSeverities = []string{"critical", "major", "moderate", "minor", "warning"}

func customSignatureSchema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPS custom signature (*Protect > Intrusion Prevention > Custom Signatures*).",
		Attributes: map[string]schema.Attribute{
			"id": framework.IDAttribute(),
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the custom signature (1-15 characters).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 15),
					framework.ObjectName(),
				},
			},
			"action": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Action to take: " + framework.OneOfMarkdown(IPSActions...),
				Validators:          []validator.String{stringvalidator.OneOf(IPSActions...)},
			},
			"protocol": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Protocol to match: " + framework.OneOfMarkdown(IPSProtocols...),
				Validators:          []validator.String{stringvalidator.OneOf(IPSProtocols...)},
			},
			"severity": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Severity level: " + framework.OneOfMarkdown(IPSSeverities...),
				Validators:          []validator.String{stringvalidator.OneOf(IPSSeverities...)},
			},
			"rule": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Snort rule options body (1-8192 characters).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 8192),
				},
			},
		},
	}
}

func validateCustomSignature(_ context.Context, m *customSignatureModel, diags *diag.Diagnostics) {
	_ = m
}

func expandCustomSignature(_ context.Context, m *customSignatureModel, _ *diag.Diagnostics) *customSignaturePayload {
	return &customSignaturePayload{
		Name:     m.Name.ValueString(),
		Action:   m.Action.ValueString(),
		Protocol: m.Protocol.ValueString(),
		Severity: m.Severity.ValueString(),
		Rule:     m.Rule.ValueString(),
	}
}

func flattenCustomSignature(_ context.Context, a *customSignaturePayload, _ *customSignatureModel, _ *diag.Diagnostics) *customSignatureModel {
	return &customSignatureModel{
		ID:       types.StringValue(a.ID),
		Name:     types.StringValue(a.Name),
		Action:   types.StringValue(a.Action),
		Protocol: types.StringValue(a.Protocol),
		Severity: types.StringValue(a.Severity),
		Rule:     types.StringValue(a.Rule),
	}
}
