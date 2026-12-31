// Package dns implements DNS objects.
package dns

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const dnsRequestRoutesPath = "/network/dns/request-routes"

var domainNameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)

// dnsRequestRouteModel is the Terraform model for a DNS request route.
type dnsRequestRouteModel struct {
	ID         types.String        `tfsdk:"id"`
	Name       types.String        `tfsdk:"name"`
	Domain     types.String        `tfsdk:"domain"`
	DNSServers []dnsServerRefModel `tfsdk:"dns_servers"`
}

type dnsServerRefModel struct {
	Name types.String `tfsdk:"name"`
}

// dnsRequestRoutePayload is the API payload for a DNS request route.
type dnsRequestRoutePayload struct {
	ID         string         `json:"id,omitempty"`
	Name       string         `json:"name"`
	Domain     string         `json:"domain"`
	DNSServers []sfos.NameRef `json:"dnsServers"`
}

// DNSRequestRoute manages /network/dns/request-routes.
var DNSRequestRoute = &framework.Resource[dnsRequestRouteModel, dnsRequestRoutePayload]{
	Name:     "dns_request_route",
	Title:    "DNS request route",
	Path:     dnsRequestRoutesPath,
	Schema:   dnsRequestRouteSchema(),
	Validate: validateDNSRequestRoute,
	Expand:   expandDNSRequestRoute,
	Flatten:  flattenDNSRequestRoute,
}

func dnsRequestRouteSchema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages a DNS request route (*Configure > Network > DNS > Request Routes*).",
		Attributes: map[string]schema.Attribute{
			"id":   framework.IDAttribute(),
			"name": framework.NameAttribute("DNS request route", 64, false),
			"domain": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Domain name for which DNS requests are routed, e.g. `remote.example.com`.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 255),
					stringvalidator.RegexMatches(domainNameRe, "must be a valid domain name"),
				},
			},
			"dns_servers": schema.ListNestedAttribute{
				Required:            true,
				MarkdownDescription: "DNS servers to send requests to (1-8).",
				Validators: []validator.List{
					listvalidator.SizeBetween(1, 8),
				},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"name": schema.StringAttribute{
							Required:            true,
							MarkdownDescription: "Name of a DNS server object.",
							Validators:          []validator.String{framework.ObjectName()},
						},
					},
				},
			},
		},
	}
}

func validateDNSRequestRoute(_ context.Context, m *dnsRequestRouteModel, diags *diag.Diagnostics) {
	_ = m
}

func expandDNSRequestRoute(_ context.Context, m *dnsRequestRouteModel, _ *diag.Diagnostics) *dnsRequestRoutePayload {
	p := &dnsRequestRoutePayload{
		Name:       m.Name.ValueString(),
		Domain:     m.Domain.ValueString(),
		DNSServers: make([]sfos.NameRef, 0, len(m.DNSServers)),
	}
	for _, s := range m.DNSServers {
		p.DNSServers = append(p.DNSServers, sfos.NameRef{Name: s.Name.ValueString()})
	}
	return p
}

func flattenDNSRequestRoute(_ context.Context, a *dnsRequestRoutePayload, _ *dnsRequestRouteModel, _ *diag.Diagnostics) *dnsRequestRouteModel {
	m := &dnsRequestRouteModel{
		ID:     types.StringValue(a.ID),
		Name:   types.StringValue(a.Name),
		Domain: types.StringValue(a.Domain),
	}
	for _, s := range a.DNSServers {
		m.DNSServers = append(m.DNSServers, dnsServerRefModel{Name: types.StringValue(s.Name)})
	}
	return m
}
