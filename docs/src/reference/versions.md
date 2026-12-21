# Project versions

What a project version is and why is explained in
[Concepts](../explanation/concepts.md#versions); how to use them, in
[Track several versions of a product](../how-to/track-versions.md). Uploads name versions with
the [upload API](upload-api.md#versions)'s `version` and `latest` parameters.

## States

Every version of a project has two flags:

| Flag | |
| --- | --- |
| **latest** | Exactly one version of a project is the latest: the one the project page, the [read API](read-api.md#versions) and the [VEX export](vex-api.md) show when they are not asked for another, and the one a new version inherits its findings from |
| **active** | Whether runs evaluate the version. A new version is active. The latest version is always active |

An **inactive** version is kept as it was when it was made inactive:

| | Active version | Inactive version |
| --- | :---: | :---: |
| Evaluated by runs (findings opened, fixed, reopened; ignores expire) | ✓ | |
| Counted on the organization page and in the projects of the read API | ✓ | |
| Counted in the [metrics](metrics.md) (`nanobom_open_findings`, `nanobom_open_findings_known_exploited`) | ✓ | |
| Found by component searches | ✓ | With **Include inactive versions** (interface) or `inactive=true` ([read API](read-api.md#projects-components-runs-and-search)) |
| Listed in a finding's **Also affected** (`affected_components`) | ✓ | |
| Notified: `findings.new`, known exploited, emails | ✓, but only known exploited findings when [out of support](#support-period) | |
| Shown on the project page (**Version** filter, **Versions** table) and in `/versions` | ✓ | ✓, marked inactive |
| Readable: findings, components, license violations, finding pages, VEX export | ✓ | ✓ |
| Listed in a finding's **Versions of this project** (`versions`) | ✓ | ✓, marked inactive |

Staleness stays per project: an inactive version does not make its project stale.

## Support period

A version can have an **end of support**: the last day the version is supported, a date in UTC.
The date is optional. A version without one has no declared end of support.

A version is **supported** when both rules are true:

- the version is active;
- it has no end of support, or the end of support is today or a later day.

The end of support day is the last supported day: on that day the version is still supported, and
the next day it is not. A past end of support does not make the version inactive. The two states
are independent: the version stays active, and runs keep evaluating it, until a user makes it
inactive, or until [the cap](#the-cap) makes room for a new version.

Any date is accepted, a past date included, to record a version that is already out of support.

A version that is not supported sends no routine [`findings.new`](webhooks.md#findingsnew)
notification: the webhook, chat and email destinations leave its findings out. Known exploited
findings are the exception: they are announced for every active version, supported or not.
Everything else about an active version out of support stays as it is: runs evaluate it, and its
findings are counted and shown.

A scheduled run announces a version whose end of support is near
([`versions.support_ending`](webhooks.md#versionssupport_ending), steps set by
`NANOBOM_SUPPORT_NOTICE_DAYS`). Changing the date, or clearing it, starts the notices over for the
new date.

Two ways set the date:

- an [upload](upload-api.md#query-parameters) with the `support_ends_on` parameter changes the date
  of the version uploaded to, and only when it gives the parameter;
- the **Support period** card of the project page shows the version selected in the **Version**
  filter. Admins and owners ([roles](accounts.md)) type a date in **End of support** and select
  **Save**, or select **Clear** to remove it. Other roles see the date only.

An upload cannot clear the date. The **Versions** table of the project page has a **Support**
column: `Until` and the date, `Ended` and the date once the day is past, or `-` when there is no
date. The [read API](read-api.md#versions) and the [MCP server](mcp.md) give `support_ends_on`
and `supported` for each version.

The error message of an invalid date in the form is `The end of support must be a date
(YYYY-MM-DD).`

## Changes

| Change | How | Refused when |
| --- | --- | --- |
| Make a version inactive | **Make inactive** in the project page's **Versions** table | It is the latest: mark another version latest first |
| Make a version active again | **Make active**, or any upload to the version | Through the interface only: the project already has 50 active versions (an upload makes room instead, see [the cap](#the-cap)) |
| Mark a version latest | **Make latest**, or an upload with `latest=true`; an upload creating a version also makes it the latest unless `latest=false` | It is inactive: make it active first (an upload with `latest=true` makes it active) |
| Delete a version | **Delete**, then tick the confirmation box and select **Delete version** | It is the latest, or the project's only version: delete the project instead |

Changing versions takes the permission to delete projects: admins and owners
([roles](accounts.md)); viewers and members see the **Versions** table without its actions.
There is no API to change versions besides uploads. A version made active in the interface is
checked at once by a run of its project; otherwise the next run catches up. A run evaluates the
versions active when it starts: a version made active, or created by an upload, while a run is in
progress waits for the next run, and keeps its findings as they are until then.

Deleting a version deletes its components, dependency graph, upload history and findings with
their history, in one transaction. Other versions keep theirs, including findings they
inherited from the deleted one. Nothing else deletes a version, except deleting its project.

The error messages:

| Refusal | Message |
| --- | --- |
| Making the latest version inactive | `the latest version cannot be made inactive: mark another version latest first` |
| Marking an inactive version latest | `an inactive version cannot be the latest: make it active first` |
| Deleting the latest version | `the latest version cannot be deleted: mark another version latest first` |
| Deleting the only version | `a project keeps at least one version: delete the project instead` |
| Making a version active past the cap | `this project already has 50 active versions: make one inactive first` |

## The cap

A project has at most **50 active versions**. When an upload would create a version, or make an
inactive one active again, while the project already has 50, nanobom first makes one other
version inactive, in the upload's transaction, and the upload proceeds:

- versions whose [end of support](#support-period) is past go first, so that the cap does not end
  the support of a version that is still inside its support period;
- among versions of the same kind, the active version whose last upload is the oldest goes, a
  version never uploaded to counting from its creation;
- when every other active version is still supported, the one whose last upload is the oldest
  goes all the same, and it is no longer supported: the cap has no other way to make room. Make
  versions that you no longer ship inactive yourself, or set their end of support, to keep the
  cap away from the versions that you support;
- never the latest version, nor the version uploaded to;
- the server logs it (`version made inactive: the project reached its maximum of active
  versions`, with the project, the version and its end of support), as a warning
  (`version inside its support period made inactive: ...`) when the version has an end of
  support that is not past.

Inactive versions are never deleted automatically: a project that receives a new version name
with every build keeps every build, the last 50 of them active.
