// Package routing implements static routes, custom gateways and SD-WAN routes.
package routing

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const customGatewayIpv6Path = "/routing/gateways/custom/ipv6"

// customGatewayV6Model is the Terraform model for an IPv6 custom gateway.
type customGatewayV6Model struct {
	ID                  types.String  `tfsdk:"id"`
	Name                types.String  `tfsdk:"name"`
	Interface           types.String  `tfsdk:"interface"`
	Zone                types.String  `tfsdk:"zone"`
	IPv6Address         types.String  `tfsdk:"ipv6_address"`
	HealthCheckEnabled  types.Bool    `tfsdk:"health_check_enabled"`
	HealthCheckInterval types.Int64   `tfsdk:"health_check_interval"`
	HealthCheckTimeout  types.Int64   `tfsdk:"health_check_timeout"`
	HealthCheckRetries  types.Int64   `tfsdk:"health_check_retries"`
	HealthCheckRules    []hcRuleModel `tfsdk:"health_check_rules"`
}

type hcRuleModel struct {
	Protocol        types.String `tfsdk:"protocol"`
	Port            types.Int64  `tfsdk:"port"`
	LogicalOperator types.String `tfsdk:"logical_operator"`
	HostIPv6Address types.String `tfsdk:"host_ipv6_address"`
}

// customGatewayV6Payload is the API payload for an IPv6 custom gateway.
type customGatewayV6Payload struct {
	ID          string         `json:"id,omitempty"`
	Name        string         `json:"name"`
	Interface   sfos.NameRef   `json:"interface"`
	Zone        sfos.NameRef   `json:"zone"`
	IPv6Address *string        `json:"ipv6Address,omitempty"`
	HealthCheck *healthCheckV6 `json:"healthCheck,omitempty"`
}

type healthCheckV6 struct {
	Enabled               *bool           `json:"enabled,omitempty"`
	IntervalBetweenChecks *int64          `json:"intervalBetweenChecks,omitempty"`
	ResponseTimeout       *int64          `json:"responseTimeout,omitempty"`
	Retries               *int64          `json:"retries,omitempty"`
	Rules                 []hcRulePayload `json:"rules,omitempty"`
}

type hcRulePayload struct {
	Protocol        string `json:"protocol"`
	Port            int64  `json:"port"`
	LogicalOperator string `json:"logicalOperator"`
	Host            hcHost `json:"host"`
}

type hcHost struct {
	IPv6Address string `json:"ipv6Address,omitempty"`
}

// GatewayIPv6 manages /routing/gateways/custom/ipv6.
var GatewayIPv6 = &framework.Resource[customGatewayV6Model, customGatewayV6Payload]{
	Name:     "gateway_ipv6",
	Title:    "Custom gateway (IPv6)",
	Path:     customGatewayIpv6Path,
	Schema:   customGatewayV6Schema(),
	Validate: validateCustomGatewayV6,
	Expand:   expandCustomGatewayV6,
	Flatten:  flattenCustomGatewayV6,
}

func customGatewayV6Schema() schema.Schema {
	hcInterval := schema.Int64Attribute{
		Optional:            true,
		Computed:            true,
		MarkdownDescription: "Interval between health checks in seconds (5-65535).",
		Validators:          []validator.Int64{int64validator.Between(5, 65535)},
		Default:             int64default.StaticInt64(60),
	}
	hcTimeout := schema.Int64Attribute{
		Optional:            true,
		Computed:            true,
		MarkdownDescription: "Response timeout in seconds (1-10).",
		Validators:          []validator.Int64{int64validator.Between(1, 10)},
		Default:             int64default.StaticInt64(2),
	}
	hcRetries := schema.Int64Attribute{
		Optional:            true,
		Computed:            true,
		MarkdownDescription: "Number of retries (1-10).",
		Validators:          []validator.Int64{int64validator.Between(1, 10)},
		Default:             int64default.StaticInt64(3),
	}

	return schema.Schema{
		MarkdownDescription: "Manages an IPv6 custom gateway (*Configure > Routing > Gateways > Custom Gateways*).",
		Attributes: map[string]schema.Attribute{
			"id": framework.IDAttribute(),
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the custom gateway (1-50 characters).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 50),
					framework.ObjectName(),
				},
			},
			"interface": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Interface for this gateway.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"zone": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Zone for this gateway.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"ipv6_address": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "IPv6 address of the gateway.",
				Validators:          []validator.String{framework.IPAddress(128)},
			},
			"health_check_enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Enable health checking for this gateway.",
				Default:             booldefault.StaticBool(false),
			},
			"health_check_interval": hcInterval,
			"health_check_timeout":  hcTimeout,
			"health_check_retries":  hcRetries,
			"health_check_rules": schema.ListNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Health check rules (1-8).",
				Validators:          []validator.List{listvalidator.SizeBetween(1, 8)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"protocol": schema.StringAttribute{
							Required:            true,
							MarkdownDescription: "Protocol: `tcp` or `ping`.",
							Validators:          []validator.String{stringvalidator.OneOf("tcp", "ping")},
						},
						"port": schema.Int64Attribute{
							Optional:            true,
							MarkdownDescription: "Port number (required for tcp protocol).",
							Validators:          []validator.Int64{int64validator.Between(1, 65535)},
						},
						"logical_operator": schema.StringAttribute{
							Optional:            true,
							Computed:            true,
							MarkdownDescription: "Logical operator: `and` or `or`.",
							Default:             stringdefault.StaticString("and"),
							Validators:          []validator.String{stringvalidator.OneOf("and", "or")},
						},
						"host_ipv6_address": schema.StringAttribute{
							Optional:            true,
							MarkdownDescription: "IPv6 address to check.",
							Validators:          []validator.String{framework.IPAddress(128)},
						},
					},
				},
			},
		},
	}
}

func validateCustomGatewayV6(_ context.Context, m *customGatewayV6Model, diags *diag.Diagnostics) {
	_ = m
}

func expandCustomGatewayV6(_ context.Context, m *customGatewayV6Model, diags *diag.Diagnostics) *customGatewayV6Payload {
	p := &customGatewayV6Payload{
		Name:        m.Name.ValueString(),
		Interface:   sfos.NameRef{Name: m.Interface.ValueString()},
		Zone:        sfos.NameRef{Name: m.Zone.ValueString()},
		IPv6Address: framework.StringPtr(m.IPv6Address),
	}

	if m.HealthCheckEnabled.ValueBool() || !m.HealthCheckInterval.IsNull() || !m.HealthCheckTimeout.IsNull() || !m.HealthCheckRetries.IsNull() || len(m.HealthCheckRules) > 0 {
		p.HealthCheck = &healthCheckV6{}
		p.HealthCheck.Enabled = framework.BoolPtr(m.HealthCheckEnabled)
		p.HealthCheck.IntervalBetweenChecks = framework.Int64Ptr(m.HealthCheckInterval)
		p.HealthCheck.ResponseTimeout = framework.Int64Ptr(m.HealthCheckTimeout)
		p.HealthCheck.Retries = framework.Int64Ptr(m.HealthCheckRetries)
		p.HealthCheck.Rules = make([]hcRulePayload, 0, len(m.HealthCheckRules))
		for _, r := range m.HealthCheckRules {
			p.HealthCheck.Rules = append(p.HealthCheck.Rules, hcRulePayload{
				Protocol:        r.Protocol.ValueString(),
				Port:            r.Port.ValueInt64(),
				LogicalOperator: r.LogicalOperator.ValueString(),
				Host:            hcHost{IPv6Address: r.HostIPv6Address.ValueString()},
			})
		}
	}

	return p
}

func flattenCustomGatewayV6(_ context.Context, a *customGatewayV6Payload, _ *customGatewayV6Model, _ *diag.Diagnostics) *customGatewayV6Model {
	m := &customGatewayV6Model{
		ID:          types.StringValue(a.ID),
		Name:        types.StringValue(a.Name),
		Interface:   types.StringValue(a.Interface.Name),
		Zone:        types.StringValue(a.Zone.Name),
		IPv6Address: framework.StringOr(a.IPv6Address, ""),
	}

	if a.HealthCheck != nil {
		m.HealthCheckEnabled = framework.BoolOr(a.HealthCheck.Enabled, false)
		if a.HealthCheck.IntervalBetweenChecks != nil {
			m.HealthCheckInterval = types.Int64Value(*a.HealthCheck.IntervalBetweenChecks)
		} else {
			m.HealthCheckInterval = types.Int64Value(60)
		}
		if a.HealthCheck.ResponseTimeout != nil {
			m.HealthCheckTimeout = types.Int64Value(*a.HealthCheck.ResponseTimeout)
		} else {
			m.HealthCheckTimeout = types.Int64Value(2)
		}
		if a.HealthCheck.Retries != nil {
			m.HealthCheckRetries = types.Int64Value(*a.HealthCheck.Retries)
		} else {
			m.HealthCheckRetries = types.Int64Value(3)
		}
		for _, r := range a.HealthCheck.Rules {
			m.HealthCheckRules = append(m.HealthCheckRules, hcRuleModel{
				Protocol:        types.StringValue(r.Protocol),
				Port:            types.Int64Value(r.Port),
				LogicalOperator: framework.NonEmpty(r.LogicalOperator),
				HostIPv6Address: framework.NonEmpty(r.Host.IPv6Address),
			})
		}
	}

	return m
}
