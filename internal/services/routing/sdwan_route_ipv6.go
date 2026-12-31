// Package routing implements static routes, custom gateways and SD-WAN routes.
package routing

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/sfos"
)

const sdwanRouteIpv6Path = "/sd-wan/routes/ipv6"

// sdwanRouteV6Model is the Terraform model for an IPv6 SD-WAN route.
type sdwanRouteV6Model struct {
	ID                   types.String   `tfsdk:"id"`
	Name                 types.String   `tfsdk:"name"`
	Description          types.String   `tfsdk:"description"`
	InboundInterface     types.String   `tfsdk:"inbound_interface"`
	ServicesOrGroupsAny  types.Bool     `tfsdk:"services_any"`
	ServicesOrGroups     []types.String `tfsdk:"services"`
	ServicesGroups       []types.String `tfsdk:"service_groups"`
	ApplicationsAny      types.Bool     `tfsdk:"applications_any"`
	Applications         []types.String `tfsdk:"applications"`
	UsersOrGroupsAny     types.Bool     `tfsdk:"users_any"`
	UsersOrGroups        []types.String `tfsdk:"users"`
	UserGroups           []types.String `tfsdk:"user_groups"`
	DSCPMarking          types.String   `tfsdk:"dscp_marking"`
	LinkSelectionProfile types.String   `tfsdk:"link_selection_profile"`
	LinkSelectionPrimary types.String   `tfsdk:"link_selection_primary_gateway"`
	LinkSelectionBackup  types.String   `tfsdk:"link_selection_backup_gateway"`
	Enabled              types.Bool     `tfsdk:"enabled"`
}

// sdwanRouteV6Payload is the API payload for an IPv6 SD-WAN route.
type sdwanRouteV6Payload struct {
	ID               string              `json:"id,omitempty"`
	Name             string              `json:"name"`
	Description      *string             `json:"description,omitempty"`
	InboundInterface *inboundInterfaceV6 `json:"inboundInterface"`
	ServicesOrGroups *servicesOrGroupsV6 `json:"servicesOrGroups"`
	Applications     *applicationsV6     `json:"applications"`
	UsersOrGroups    *usersOrGroupsV6    `json:"usersOrGroups"`
	DSCPMarking      *string             `json:"dscpMarking,omitempty"`
	LinkSelection    *linkSelectionV6    `json:"linkSelection"`
	Enabled          *bool               `json:"enabled,omitempty"`
}

type inboundInterfaceV6 struct {
	Any  *bool         `json:"any,omitempty"`
	Name *sfos.NameRef `json:"name,omitempty"`
}

type servicesOrGroupsV6 struct {
	Any           *bool          `json:"any,omitempty"`
	Services      []sfos.NameRef `json:"services,omitempty"`
	ServiceGroups []sfos.NameRef `json:"serviceGroups,omitempty"`
}

type applicationsV6 struct {
	Any     *bool          `json:"any,omitempty"`
	Objects []sfos.NameRef `json:"objects,omitempty"`
}

type usersOrGroupsV6 struct {
	Any        *bool          `json:"any,omitempty"`
	Users      []sfos.NameRef `json:"users,omitempty"`
	UserGroups []sfos.NameRef `json:"userGroups,omitempty"`
}

type linkSelectionV6 struct {
	SDWANProfile           *sdwanProfileLink `json:"sdwanProfile,omitempty"`
	Gateway                *gatewayLink      `json:"gateway,omitempty"`
	RouteThroughSpecificGw *bool             `json:"routeThroughSpecificGateway,omitempty"`
}

type sdwanProfileLink struct {
	Name sfos.NameRef `json:"name"`
}

type gatewayLink struct {
	PrimaryGateway     *sfos.NameRef `json:"primaryGateway,omitempty"`
	BackupGateway      *sfos.NameRef `json:"backupGateway,omitempty"`
	WANLinkLoadBalance *bool         `json:"wanLinkLoadBalance,omitempty"`
}

// SDWANRouteIPv6 manages /sd-wan/routes/ipv6.
var SDWANRouteIPv6 = &framework.Resource[sdwanRouteV6Model, sdwanRouteV6Payload]{
	Name:     "sdwan_route_ipv6",
	Title:    "SD-WAN route (IPv6)",
	Path:     sdwanRouteIpv6Path,
	Schema:   sdwanRouteV6Schema(),
	Validate: validateSDWANRouteV6,
	Expand:   expandSDWANRouteV6,
	Flatten:  flattenSDWANRouteV6,
}

// DSCP markings matching the API enum values.
var dscpMarkingsV6 = []string{
	"0-Best Effort", "1-Background", "2-Background", "3-Normal", "4-Critical",
	"5-Fast Effort", "6-Handset", "7-Network",
}

func sdwanRouteV6Schema() schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages an IPv6 SD-WAN route (*Configure > Routing > SD-WAN*).",
		Attributes: map[string]schema.Attribute{
			"id": framework.IDAttribute(),
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the SD-WAN route (1-60 characters).",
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
			"inbound_interface": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Inbound interface name. Use `services_any` = true to match any.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"services_any": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Match any service. Requires `services` and `service_groups` to be empty.",
				Default:             booldefault.StaticBool(true),
			},
			"services": schema.ListAttribute{
				Optional:            true,
				MarkdownDescription: "Service names (mutually exclusive with `services_any`).",
				ElementType:         types.StringType,
			},
			"service_groups": schema.ListAttribute{
				Optional:            true,
				MarkdownDescription: "Service group names (mutually exclusive with `services_any`).",
				ElementType:         types.StringType,
			},
			"applications_any": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Match any application. Requires `applications` to be empty.",
				Default:             booldefault.StaticBool(true),
			},
			"applications": schema.ListAttribute{
				Optional:            true,
				MarkdownDescription: "Application names (mutually exclusive with `applications_any`).",
				ElementType:         types.StringType,
			},
			"users_any": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Match any user. Requires `users` and `user_groups` to be empty.",
				Default:             booldefault.StaticBool(true),
			},
			"users": schema.ListAttribute{
				Optional:            true,
				MarkdownDescription: "User names (mutually exclusive with `users_any`).",
				ElementType:         types.StringType,
			},
			"user_groups": schema.ListAttribute{
				Optional:            true,
				MarkdownDescription: "User group names (mutually exclusive with `users_any`).",
				ElementType:         types.StringType,
			},
			"dscp_marking": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "DSCP marking. One of: " + framework.OneOfMarkdown(dscpMarkingsV6...),
				Validators:          []validator.String{stringvalidator.OneOf(dscpMarkingsV6...)},
			},
			"link_selection_profile": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "SD-WAN profile name (mutually exclusive with primary/backup gateway).",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"link_selection_primary_gateway": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Primary gateway for link selection.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"link_selection_backup_gateway": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Backup gateway for link selection.",
				Validators:          []validator.String{framework.ObjectName()},
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Whether the route is enabled.",
				Default:             booldefault.StaticBool(true),
			},
		},
	}
}

func validateSDWANRouteV6(_ context.Context, m *sdwanRouteV6Model, diags *diag.Diagnostics) {
	// Validate mutual exclusivity
	if m.ServicesOrGroupsAny.ValueBool() && (len(m.ServicesOrGroups) > 0 || len(m.ServicesGroups) > 0) {
		diags.AddAttributeError(path.Root("services_any"), "Invalid configuration",
			"services_any=true requires services and service_groups to be empty.")
	}
	if m.ApplicationsAny.ValueBool() && len(m.Applications) > 0 {
		diags.AddAttributeError(path.Root("applications_any"), "Invalid configuration",
			"applications_any=true requires applications to be empty.")
	}
	if m.UsersOrGroupsAny.ValueBool() && (len(m.UsersOrGroups) > 0 || len(m.UserGroups) > 0) {
		diags.AddAttributeError(path.Root("users_any"), "Invalid configuration",
			"users_any=true requires users and user_groups to be empty.")
	}
	profileKnown := !m.LinkSelectionProfile.IsNull() && !m.LinkSelectionProfile.IsUnknown()
	gwKnown := !m.LinkSelectionPrimary.IsNull() && !m.LinkSelectionPrimary.IsUnknown()
	if profileKnown && gwKnown {
		diags.AddAttributeError(path.Root("link_selection_primary_gateway"), "Invalid configuration",
			"link_selection_profile and link_selection_primary_gateway are mutually exclusive.")
	}
	_ = diags
}

func expandSDWANRouteV6(_ context.Context, m *sdwanRouteV6Model, _ *diag.Diagnostics) *sdwanRouteV6Payload {
	p := &sdwanRouteV6Payload{
		Name:        m.Name.ValueString(),
		Description: framework.StringPtr(m.Description),
		Enabled:     framework.BoolPtr(m.Enabled),
	}

	// Inbound interface
	p.InboundInterface = &inboundInterfaceV6{}
	if m.InboundInterface.IsNull() || m.InboundInterface.IsUnknown() {
		b := true
		p.InboundInterface.Any = &b
	} else {
		p.InboundInterface.Name = &sfos.NameRef{Name: m.InboundInterface.ValueString()}
	}

	// Services
	p.ServicesOrGroups = &servicesOrGroupsV6{}
	if m.ServicesOrGroupsAny.ValueBool() {
		b := true
		p.ServicesOrGroups.Any = &b
	} else {
		p.ServicesOrGroups.Services = make([]sfos.NameRef, 0, len(m.ServicesOrGroups))
		for _, s := range m.ServicesOrGroups {
			p.ServicesOrGroups.Services = append(p.ServicesOrGroups.Services, sfos.NameRef{Name: s.ValueString()})
		}
		p.ServicesOrGroups.ServiceGroups = make([]sfos.NameRef, 0, len(m.ServicesGroups))
		for _, s := range m.ServicesGroups {
			p.ServicesOrGroups.ServiceGroups = append(p.ServicesOrGroups.ServiceGroups, sfos.NameRef{Name: s.ValueString()})
		}
	}

	// Applications
	p.Applications = &applicationsV6{}
	if m.ApplicationsAny.ValueBool() {
		b := true
		p.Applications.Any = &b
	} else {
		p.Applications.Objects = make([]sfos.NameRef, 0, len(m.Applications))
		for _, a := range m.Applications {
			p.Applications.Objects = append(p.Applications.Objects, sfos.NameRef{Name: a.ValueString()})
		}
	}

	// Users
	p.UsersOrGroups = &usersOrGroupsV6{}
	if m.UsersOrGroupsAny.ValueBool() {
		b := true
		p.UsersOrGroups.Any = &b
	} else {
		p.UsersOrGroups.Users = make([]sfos.NameRef, 0, len(m.UsersOrGroups))
		for _, u := range m.UsersOrGroups {
			p.UsersOrGroups.Users = append(p.UsersOrGroups.Users, sfos.NameRef{Name: u.ValueString()})
		}
		p.UsersOrGroups.UserGroups = make([]sfos.NameRef, 0, len(m.UserGroups))
		for _, u := range m.UserGroups {
			p.UsersOrGroups.UserGroups = append(p.UsersOrGroups.UserGroups, sfos.NameRef{Name: u.ValueString()})
		}
	}

	// DSCP
	p.DSCPMarking = framework.StringPtr(m.DSCPMarking)

	// Link selection
	p.LinkSelection = &linkSelectionV6{}
	profileKnown := !m.LinkSelectionProfile.IsNull() && !m.LinkSelectionProfile.IsUnknown()
	gwKnown := !m.LinkSelectionPrimary.IsNull() && !m.LinkSelectionPrimary.IsUnknown()
	if profileKnown {
		p.LinkSelection.SDWANProfile = &sdwanProfileLink{Name: sfos.NameRef{Name: m.LinkSelectionProfile.ValueString()}}
	} else if gwKnown {
		p.LinkSelection.Gateway = &gatewayLink{PrimaryGateway: &sfos.NameRef{Name: m.LinkSelectionPrimary.ValueString()}}
		if !m.LinkSelectionBackup.IsNull() && !m.LinkSelectionBackup.IsUnknown() {
			p.LinkSelection.Gateway.BackupGateway = &sfos.NameRef{Name: m.LinkSelectionBackup.ValueString()}
		}
	}

	return p
}

func flattenSDWANRouteV6(_ context.Context, a *sdwanRouteV6Payload, _ *sdwanRouteV6Model, _ *diag.Diagnostics) *sdwanRouteV6Model {
	m := &sdwanRouteV6Model{
		ID:          types.StringValue(a.ID),
		Name:        types.StringValue(a.Name),
		Description: framework.StringOr(a.Description, ""),
		Enabled:     framework.BoolOr(a.Enabled, true),
	}

	// Inbound interface
	if a.InboundInterface != nil {
		if a.InboundInterface.Any != nil && *a.InboundInterface.Any {
			m.InboundInterface = types.StringNull()
		} else if a.InboundInterface.Name != nil {
			m.InboundInterface = types.StringValue(a.InboundInterface.Name.Name)
		}
	}

	// Services
	if a.ServicesOrGroups != nil {
		if a.ServicesOrGroups.Any != nil && *a.ServicesOrGroups.Any {
			m.ServicesOrGroupsAny = types.BoolValue(true)
		} else {
			for _, s := range a.ServicesOrGroups.Services {
				m.ServicesOrGroups = append(m.ServicesOrGroups, types.StringValue(s.Name))
			}
			for _, s := range a.ServicesOrGroups.ServiceGroups {
				m.ServicesGroups = append(m.ServicesGroups, types.StringValue(s.Name))
			}
		}
	}

	// Applications
	if a.Applications != nil {
		if a.Applications.Any != nil && *a.Applications.Any {
			m.ApplicationsAny = types.BoolValue(true)
		} else {
			for _, a := range a.Applications.Objects {
				m.Applications = append(m.Applications, types.StringValue(a.Name))
			}
		}
	}

	// Users
	if a.UsersOrGroups != nil {
		if a.UsersOrGroups.Any != nil && *a.UsersOrGroups.Any {
			m.UsersOrGroupsAny = types.BoolValue(true)
		} else {
			for _, u := range a.UsersOrGroups.Users {
				m.UsersOrGroups = append(m.UsersOrGroups, types.StringValue(u.Name))
			}
			for _, u := range a.UsersOrGroups.UserGroups {
				m.UserGroups = append(m.UserGroups, types.StringValue(u.Name))
			}
		}
	}

	// DSCP
	m.DSCPMarking = framework.StringOr(a.DSCPMarking, "")

	// Link selection
	if a.LinkSelection != nil {
		if a.LinkSelection.SDWANProfile != nil {
			m.LinkSelectionProfile = types.StringValue(a.LinkSelection.SDWANProfile.Name.Name)
		} else if a.LinkSelection.Gateway != nil {
			if a.LinkSelection.Gateway.PrimaryGateway != nil {
				m.LinkSelectionPrimary = types.StringValue(a.LinkSelection.Gateway.PrimaryGateway.Name)
			}
			if a.LinkSelection.Gateway.BackupGateway != nil {
				m.LinkSelectionBackup = types.StringValue(a.LinkSelection.Gateway.BackupGateway.Name)
			}
		}
	}

	return m
}
