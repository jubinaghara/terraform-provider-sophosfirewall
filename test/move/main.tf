# Live rule-positioning test; run with test/move/run.sh (see the comments there).
# Three disabled drop rules that match nothing harmful: TF-Move-A, -B, -C (+ -T).

terraform {
  required_providers {
    sophosfirewall = { source = "jubinaghara/sophosfirewall" }
  }
}
provider "sophosfirewall" {}

variable "b_position" { default = "bottom" }

resource "sophosfirewall_firewall_rule" "a" {
  name     = "TF-Move-A"
  enabled  = false
  action   = "drop"
  position = "bottom"
}
resource "sophosfirewall_firewall_rule" "b" {
  name       = "TF-Move-B"
  enabled    = false
  action     = "drop"
  position   = var.b_position
  depends_on = [sophosfirewall_firewall_rule.a]
}
resource "sophosfirewall_firewall_rule" "c" {
  name       = "TF-Move-C"
  enabled    = false
  action     = "drop"
  position   = "bottom"
  depends_on = [sophosfirewall_firewall_rule.b]
}

variable "with_top" { default = false }
resource "sophosfirewall_firewall_rule" "t" {
  count    = var.with_top ? 1 : 0
  name     = "TF-Move-T"
  enabled  = false
  action   = "drop"
  position = "top"
}
