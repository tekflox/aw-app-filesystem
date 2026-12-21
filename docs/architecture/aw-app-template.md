---
repo: architecture
path: docs/architecture/aw-app-template.md
source: generated
edited: false
checksum: sha256:ebd6d4d430e498dbc84339a471ba6cf1412475c526a1468517ee245117c89226
---
# App Template

- **repo**: aw-app-template
- **layer**: app
- **technologies**: python, react
- **health** (derived): planned

TEMPLATE — the fastest way to start a new aw-workspace app. Install it and you have a working app on day one: a `template` CLI that prints a configurable greeting, its own window in the Apps grid, and an HTTP + WebSocket backend — with tests and marketplace release already wired. The scaffold names its app, CLI, route and Python package after itself, so renaming every `template` occurrence to your app's name is the whole rename; see README.md.

## Connections
- `http` → **aw-workspace** — routes mounted at /api/apps/aw-app-template

## MCP tools
_none exposed_

## Requirements
### The same sub-app serves in both modes, under the same prefix
- Given an app generated from this template must run integrated (mounted by the runtime behind the IdentityGuard) and standalone (mounted by itself, with no guard)
- When both paths call the same factory (repos/aw-app-template/template_app/routes.py::build_routes:48, used by plugin.py via ctx.routes.register and by __main__.py in its own mounting)
- Then every declared path is relative (/template, /ws/echo) and both modes expose an identical /api/apps/aw-app-template/..., so client code and documentation use a single form. If the standalone mode mounted under its own prefix, every example in the template would be right in one mode and wrong in the other, and whoever generates a new app would inherit the divergence without noticing. The in-process WebSocket lives at /ws/&lt;name&gt; inside the sub-app: the root /ws/* is reserved for the core's control sockets
- intended_status: `not_implemented` · derived health: `not_implemented`
- tests: `repos/aw-app-template/tests/test_routes.py` (passing), `repos/aw-app-template/tests/test_standalone.py` (passing)

### The tasks documentation is checked against the validator that lives in the core
- Given docs/contributing-tasks.md describes rules whose implementation lives in another repo (aw-workspace, src/apps/manifest.py), and the doc used to say agent_slug was only required for agent_prompt when the core already required it for agentic_output too
- When the test extracts the live rule from the core's source and compares it with a marker declared in the doc (repos/aw-app-template/tests/test_docs_match_the_validator.py::test_task_types_requiring_agent_slug_match_the_docs:31)
- Then the two sets match, and the comparison is made against the `&lt;!-- agent_slug-required: ... --&gt;` line and not against the prose. Two earlier versions of this test matched the very text they existed to reject, because word co-occurrence is not an assertion. Without aw-workspace checked out alongside, the test skips, which means it only really protects where both repos live together: in the app's standalone CI it does not run
- intended_status: `not_implemented` · derived health: `not_implemented`
- tests: `repos/aw-app-template/tests/test_docs_match_the_validator.py` (passing)

### The standalone mode boots without the built UI, and gets stricter when it exists
- Given a fresh checkout where nobody ran `npm run build`, and therefore ui/dist/ does not exist
- When the standalone app is mounted and exercised (repos/aw-app-template/template_app/__main__.py::build_standalone_app, via repos/aw-app-template/tests/test_standalone.py::test_standalone_app_boots_and_mounts_api:22)
- Then the API responds at /api/apps/&lt;slug&gt;/template regardless, and the assertion on the HTML served at the root only comes into play when ui/dist/ actually exists (test_standalone_serves_ui_dist_when_built:30). A template whose test requires a build breaks on the first clone, which is exactly the moment it needs to work. The cost is real and worth naming: in a checkout without a build, coverage of the static mount is zero and the test passes anyway, with a silent return
- intended_status: `not_implemented` · derived health: `not_implemented`
- tests: `repos/aw-app-template/tests/test_standalone.py` (passing)
