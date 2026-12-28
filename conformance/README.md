# Common authorization cases

Cases every engine that reads the platform action matrix must pass. They are plain YAML (no anchors, no
language-specific tags) and are published as `com.eudistack:authorization-pdp:<version>:conformance@zip`.

## Layout

- `matrices/`: the matrices the cases use. `platform.yaml` is the product one; `dome.yaml` reserves
  `CustomerCare` and `Legal` and declares `CustomerCare · Read` as read-only.
- `cases/`: one file per topic.

## Case file

| Key | Meaning |
|-----|---------|
| `matrix` | Matrix file, relative to `matrices/` |
| `callers` | Named callers: `tenant` (of the token), `organization`, `powers` (`type`, `domain`, `function`, `actions`) |
| `cases[].id` | Name of the case |
| `cases[].kind` | `action` or `issuance` |
| `cases[].tenant` | Tenant of the request; absent for a request without tenant |
| `cases[].powerDomain` | Configured power domain; absent when not configured; `unavailable: true` when unreadable |
| `cases[].caller` | Name in `callers` |
| `cases[].action`, `resourceId`, `resourceOrganization` | For `action`. A resource with an id and no organization is outside every `own_organization` scope; with neither, there is no resource yet, as in a listing |
| `cases[].attestationType`, `organization`, `powers` | For `issuance` |
| `cases[].expect` | Only the keys present are checked: `allowed`, `reason`, `userType`, `action`, `scope`, `securityAction` |

`reason` and `scope` are written in lower snake case.
