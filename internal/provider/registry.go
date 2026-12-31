package provider

import (
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/framework"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/addresses"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/addressgroups"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/administration"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/application"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/authentication"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/dhcp"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/dns"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/firewall"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/interfaces"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/intrusionprevention"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/ips"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/nat"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/routing"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/servicesobj"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/trafficshaping"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/web"
	"github.com/jubinaghara/terraform-provider-sophosfirewall/internal/services/zones"
)

// registry lists every object type exposed by the provider. Each entry
// yields a resource and, unless disabled, a data source of the same name.
//
// To add a new object type, describe it with a framework.Resource in the
// matching package under internal/services and append it here.
var registry = []framework.Registration{
	// Objects > Hosts and services
	addresses.IPv4Address,
	addresses.IPv6Address,
	addresses.MACAddress,
	addresses.FQDNAddress,
	addressgroups.CountryGroup,
	addressgroups.IPv4Group,
	addressgroups.IPv6Group,
	addressgroups.FQDNGroup,
	servicesobj.Service,
	servicesobj.ServiceGroup,

	// Configure > Network
	zones.Zone,
	interfaces.Interface,
	interfaces.PhysicalInterface,

	// Protect > Rules and policies
	firewall.RuleIPv4,
	firewall.RuleIPv6,
	nat.RuleIPv4,
	nat.RuleIPv6,
	trafficshaping.Policy,

	// Protect > Intrusion prevention
	ips.Policy,
	intrusionprevention.CustomSignature,

	// Protect > Applications
	application.FilterPolicy,

	// Configure > Network > DHCP
	dhcp.Server,
	dhcp.DHCPRelayIPv4,
	dhcp.DHCPRelayIPv6,

	// Configure > Authentication
	authentication.UserGroup,

	// Configure > Routing
	routing.StaticRouteIPv4,
	routing.GatewayIPv4,
	routing.SDWANRouteIPv4,
	routing.StaticRouteIPv6,
	routing.GatewayIPv6,
	routing.SDWANRouteIPv6,

	// Configure > Network > DNS
	dns.HostEntry,
	dns.DNSRequestRoute,

	// Protect > Web
	web.URLGroup,
	web.Exception,
	web.Policy,

	// System > Profiles
	administration.Schedule,

	// Configure > Network > ACL Exception Rules
	firewall.ACLExceptionIPv4,
}
