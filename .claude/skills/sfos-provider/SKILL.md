---
name: sfos-provider
description: Add or fix resources in the jubinaghara/sophosfirewall Terraform provider (SFOS v23 REST API), test them against the fake API and a live firewall, and release a new version. Use for any change to internal/services, the live tests, or a provider release.
---

# Sophos Firewall Terraform provider: how to work on it

Read `CONTRIBUTING.md` once for the resource-spec walkthrough. This file adds the
tools and the lessons from building and live-testing 28 resources, so you can skip
re-discovering them. **Use the scripts instead of reading big files.**

## Tools (run from the repo root, Git Bash)

| Need | Command |
|------|---------|
| Find collections | `python -I scripts/spec.py paths web` |
| Request/response schema, refs resolved | `python -I scripts/spec.py web/policies [post\|patch\|get\|list] [--desc]` |
| Real JSON from the firewall | `scripts/sfos.sh get web/policies/Default%20Policy` |
| Field outline of a real object | `scripts/sfos.sh keys application/policies/Block%20high%20risk%20(Risk%20Level%204%20and%205)%20apps` |
| All names in order (paged) | `scripts/sfos.sh names firewall/rules/ipv4` |
| Probe a write | `scripts/sfos.sh post\|patch\|delete <path> '<json>'` (name probes `TF-Probe-*`, delete after) |
| Leftover test objects | `scripts/sfos.sh sweep` |
| Build + dev override | `export TF_CLI_CONFIG_FILE="$(scripts/dev-build.sh --print)"` |
| Full live cycle | `test/live/run.sh` (`--keep`, `--destroy`, `--static-routes`); logs in `test/live/logs/` |
| Rule order (top/bottom) check | `test/move/run.sh` |
| Release | `scripts/release.sh X.Y.Z msg.txt [--push]` |

Never print `SFOS_API_KEY` or `firewall_details.txt`. Don't paste the spec
(gitignored, 9 MB) into context; `spec.py` gives you about 30 lines per endpoint.
Never write Python files on Windows without `newline=''`: CRLF ends up in
the Go files and gofmt then rewrites the whole file.

## Adding a resource: checklist

1. Run `spec.py <path>` for post, patch and get. Fields missing from PATCH go in `CreateOnly`, with
   `RequiresReplace`. Note enums, limits, defaults and readOnly fields.
2. **Check the real firewall before trusting the spec** (`sfos.sh get` on the collection and a built-in
   object). The spec was wrong about move positions, value spellings and which fields
   are returned.
3. Write `internal/services/<area>/<name>.go` as a `framework.Resource[Model, API]`. Copy the closest example:
   - flat object: `web/url_group.go`, `administration/schedule.go`
   - nested blocks / references by name: `firewall/firewall_rule.go`
   - ordered rule list: `ips/ips_policy.go`, `application/application_filter_policy.go`, `web/web_policy.go`
   - multi-request update: `trafficshaping/traffic_shaping_policy.go` (`AfterUpdate` sends a whole sub-object)
   - firewall quirk fixed after write: `web/web_policy.go` (`AfterCreate` / `AfterUpdate`)
4. Register it in `internal/provider/registry.go`. Add the name to both `wantResources` and `wantDataSources`
   in `internal/provider/provider_test.go`. Add the collection to `acctest.Collections()`, with the defaults the real
   firewall fills in so plans stay stable.
5. Write `<name>_test.go`. Cover create (check the stored JSON), an in-place update, import by UUID and by name,
   a data source read (also of a seeded built-in), and validation errors with `PlanOnly`.
6. Add `examples/resources/sophosfirewall_<name>/resource.tf` and `import.sh`, plus `examples/data-sources/...`.
   Run `go generate ./...` and add a README "Supported objects" row.
7. Add the resource to `test/live/main.tf`. Then run `test/live/run.sh` until all steps pass.
8. Finish with `make check` (vet, tests, gofmt, `terraform fmt`).

### Framework helpers (internal/framework)

- **Pointers for Expand:** `StringPtr`, `Int64Ptr` and `BoolPtr` leave null or unknown values unset. Also `Ref`, `Refs`, `Strings`.
- **Flatten:** `StringOr`, `BoolOr`, `NonEmpty` (empty string becomes null), `RefName`, `RefSet`, `StringSet`.
- **Attributes:** `IDAttribute`, `NameAttribute(title, max, forceNew)`, `DescriptionAttribute(max)`, `NameSetAttribute`,
  `BoolDefault`, `Enum`, `OneOfMarkdown`. Validators: `ObjectName`, `IPAddress`, `Prefix`, `MACAddress`.
- **Optional blocks:** `Managed(prior, func(p) bool { return p.Block != nil })` flattens a block only if it was
  configured, so firewall defaults don't show up as drift.
- **Computed values:** for a field that takes the firewall's value when omitted, use Optional+Computed +
  `UseStateForUnknown` (see `firewallBool` in `web_policy.go`).
- **Spec hooks:** `CreateOnly`, `Validate` (runs on config; nulls are still null), `AfterCreate`, `AfterUpdate`
  (runs even with an empty patch), `Adopt`, `NoDataSource`.
- **Rule order:** `shared.PositionAttributes` + `shared.MoveIfChanged(ctx, c, path+"/move", ...)`.

### Fake API (internal/sfostest) for unit tests

The `Collection` config has these fields:
- `Defaults`: merged into objects on create.
- `WriteOnly`: keys that are dropped and never returned.
- `OnCreate(obj)`: derive server fields.
- `AfterWrite(obj, body)`: mimic quirks.
- `Movable`: `/move` accepts only before/after, like the real firewall.

The server supports list GET with `?page=`, keeps rule order, and is merge-patch aware. Helpers:
- `env.Server.Seed(path, obj)`: add a built-in object.
- `Get(path, name)`: read the stored object.
- `Names(path)`: names in order.
- `Moves`: the move requests received.
- `SetAfterWrite(path, fn)`: install `AfterWrite` from a test.

When the live test finds a quirk, reproduce it in the fake and add a regression test (`TestWebPolicyInvertedReporting`).

## Live test rules (test/live/main.tf)

- Name objects `TF-Live-*` or `TFLive*`, use addresses in `10.98.0.0/16` and only ports `Port3`–`Port6` and `PortF1`. A rule
  must only match `10.98.x.x`.
- `var.v2` switches attributes to test updates: change descriptions and values, add and reorder rules.
- Every resource gets a data source plus an entry in `output.data_source_checks`. Where one exists, also read a built-in object.
- A pass means create → checks all true → re-plan exit 0 → v2 update → checks → re-plan exit 0 → destroy →
  `sweep` clean. `run.sh` does all of it, then resets Port3. Port3 ends up in DMZ because physical ports are adopted, not deleted.
- If a run fails midway, rerun it, or use `run.sh --destroy`. If create fails with a network error, the
  firewall may still have created the object, and the retry then fails with "already exists": delete the leftover with `sfos.sh delete`.

## Firewall behaviour found by live testing (SFOS v23)

| Area | Behaviour | Handled by |
|------|-----------|-----------|
| `*/move` | Accepts only `before`/`after`, although the spec lists top/bottom. Create accepts all four. | `shared.move`: top = before first, bottom = after last |
| Web policy `reporting` | Every write stores the **inverse** of the value sent; a PATCH without it flips it. | `fixReporting` reads back and corrects |
| Create returns `*RunConfigFailed` | The object is stored anyway. | Create rolls it back (`IsRunConfigFailed`) |
| Delete | Can report failure (`deleted:false`) and still delete. | `deleteItem` checks with GET |
| Static routes | Often rejected (`addRunConfigFailed`) on the lab box; a firewall problem. | `run.sh` skips them unless `--static-routes` |
| Interfaces | Bridge/LAG need MTU and MSS; MTU − MSS ≥ 40; a LAG needs a zone; a bridge has no top-level zone. | `interfaces` package |
| Gateway health check | Needs interval, timeout and retries when enabled. | Defaults 60/2/3 |
| DHCP | Hostnames come back upper-case. | Prior case kept |
| User group | `login_restriction` is ignored by the API. | Attribute removed |
| Web exception | Skipping HTTPS decryption forces `certificateValidation: true`. | Validation error at plan time |
| Web policy | `maxFileSize` is 0 when the restriction is off; `rules: []` on built-ins. | Handled in flatten |
| Schedules | "All The Time" isn't in `/administration/schedules` but is valid in rule `schedule`. | Default schedule |
| Lists | `{"items":[...],"pages":{"current","size","maxSize"}}`; default page size 50. | `shared.listNames`, `sfos.sh names` |

Real values (the spec examples disagree with them):
- **App filter:** risk is `Very Low|Low|Medium|High|Very High`.
- **IPS:** severity is `Critical|Major|Moderate|Minor|Warning`. Actions are `recommended|allowPacket|dropPacket|disable|dropSession|reset|bypassSession`.
- **Built-in names:** IPS `generalpolicy`, web `Default Workplace Policy`, user group `Open Group`.

## Parallel agents (one resource each, worktrees)

- Each brief should give the resource, its package, and the do-not-touch files (`shared/position.go`, other packages, `CHANGELOG.md`, `test/live/`).
  Tell agents to read this skill and not to contact the firewall. Do the live testing yourself after merging.
- Worktree branches may start at the repo's initial commit. Tell agents to
  `git merge --ff-only feature/<branch>` first.
- Merge conflicts are always "both sides added lines" in `registry.go`, `provider_test.go`, `acctest.go` and `README.md`. Resolve by keeping both
  sides (strip markers in order), run `gofmt -w`, then `go build ./... && go test ./internal/provider`.

## Release

1. Add a `CHANGELOG.md` entry `## X.Y.Z (Month D, YYYY)`, bump `VERSION ?=` in the Makefile, bump the README pin, run `go generate ./...`,
   pass `make check` and the live run, and commit.
2. **Ask the user before publishing.** Then run `scripts/release.sh X.Y.Z msg.txt --push`. The message starts with `vX.Y.Z: <summary>`
   and ends with the Co-Authored-By line. The script makes a snapshot commit on `registry/main`, pushes the tag, waits for the
   signed GoReleaser workflow (about 6 minutes), and waits for the registry's latest version to update.
3. Check it with a public install:
   `terraform init` against `version = "X.Y.Z"` in an empty folder, with `TF_CLI_CONFIG_FILE` unset. It should report "signed, key ID 3E0213191E007614".
   Then `terraform providers schema -json` should list the expected resource count.
