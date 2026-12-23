# Fail CI on vulnerabilities

An upload with `fail_on` waits for the project's evaluation and answers `409` when its open
findings reach the threshold, so the CI job fails. The thresholds, the response and the status
codes are in the [upload API reference](../reference/upload-api.md#fail_on-thresholds).

## Turn the gate on

Add the threshold to the upload:

- with the GitHub Action or the [GitLab CI template](upload-from-ci.md#gitlab-ci), the input
  `fail-on: high`;
- with any other client, the query parameter `fail_on=high`, as in the
  [curl example](upload-from-ci.md#any-ci-with-curl).

`exploited` fails on known exploited findings whatever their severity; it needs exploitation data,
and is refused with a `422` on an instance with `NANOBOM_EXPLOITATION_DATA=false` rather than
always passing.

Thresholds combine, separated by commas: `fail_on=high,exploited` fails on either. `license`
fails on components whose license the organization forbids
([Enforce a license policy](license-policy.md#fail-ci-on-forbidden-licenses)).

The client must treat any status from 400 as a failure while printing the body, which lists the
findings that crossed the threshold in `evaluation.findings`: the action and the GitLab template
do it, and so do `curl --fail-with-body` and `wget --content-on-error`.

## Before turning it on

- **The gate looks at the whole project, not at what changed.** A pipeline that never touched
  `lodash` fails when a new advisory for it appears overnight. That is the point of a gate on the
  default branch; on pull requests, it can surprise contributors.
- **Ignoring is how a pipeline passes while the fix is planned.** Ignored findings do not count:
  ignore with a reason and an expiry date ([Triage findings](triage.md)).
- **No answer is not a pass.** When the evaluation fails (OSV unreachable) or times out, the
  upload answers `503`: the findings are not up to date, so the gate cannot say they are fine. If
  you would rather not block releases on OSV's availability, treat `503` as a warning in your
  script.
- **`unknown` severity never fails a severity gate.** Findings whose advisory has no score or
  rating are only caught by `exploited` (if they are), or by reading the project page.

## Let uploads wait through your proxies

A waiting upload holds its HTTP request open for up to `NANOBOM_UPLOAD_WAIT_SECONDS` (300 by
default). Every proxy between CI and nanobom must allow that, or CI gets a `504` from the proxy
while the run goes on:

- nginx: `proxy_read_timeout 330s;` on the API location (the default is 60 seconds);
- Traefik 3: the entry point's `transport.respondingTimeouts.readTimeout` defaults to 60 seconds;
  raise it above the wait as a precaution, and keep `forwardingTimeouts.responseHeaderTimeout`
  unset (no limit) or above it;
- Caddy does not limit how long a proxied response takes by default (unless
  `response_header_timeout` is set);
- cloud load balancers often have an idle timeout of 60 seconds that needs raising.

Alternatively, lower `NANOBOM_UPLOAD_WAIT_SECONDS` below your proxy's timeout. Complete proxy
configurations are in [Run behind a reverse proxy](reverse-proxy.md).

Keep `NANOBOM_UPLOAD_WAIT_SECONDS` above the usual duration of a project's run plus the time it
may wait behind the nightly run: runs execute one at a time.

## When the gate fails

- `409`: fix the findings listed in `evaluation.findings` by upgrading the components, or ignore
  the ones that do not apply, then run the job again.
- `503`: see [Upload answers 503](troubleshoot.md#upload-answers-503).

The SBOM is stored in both cases: the inventory is up to date even when the gate fails.

## Fail on the quality of the SBOM

An upload with `minimum_quality` answers `409` when the SBOM scores lower than the value on a
quality profile, from 0 to 100. The score is the mean of all the checks of the profile, not a
floor on one element: an SBOM without hashes can still reach 91 (11 checks of 12) on both profiles if everything else
is present.
Use the gate to stop a pipeline whose SBOMs get worse, for example after a change of generator.
It also fails an SBOM that lists no component, whatever the value, unless the value is 0.

```sh
curl --fail-with-body -X PUT --data-binary @sbom.json \
  -H "Authorization: Bearer $NANOBOM_TOKEN" -H "Content-Type: application/json" \
  "https://nanobom.example.com/api/organizations/acme/projects/web/sbom?minimum_quality=60"
```

Without `quality_profile`, the score of the 2026 Minimum Elements applies. The response lists
every check in `quality.checks`, so the log tells what is missing. The gate does not wait for the
evaluation, and it combines with `fail_on`.

Choose a value that your generator can reach. Many generators do not write the elements of
TR-03183-2, such as the SHA-512 hash or the file properties, so a minimum of 100 on that profile
fails every upload. Start with the score of your current SBOMs. See
[SBOM quality checks](../reference/sbom-quality.md).

The [GitHub Action](upload-from-ci.md#github-actions) and the
[GitLab CI template](../reference/gitlab-template.md#inputs) have the inputs `minimum-quality` and
`quality-profile`. For the action, from v1.3.0 on:

```yaml
- uses: AlixANNERAUD/nanobom-action@v1
  with:
    url: ${{ vars.NANOBOM_URL }}
    token: ${{ secrets.NANOBOM_TOKEN }}
    organization: acme
    minimum-quality: 60
```

For the template, where the number needs quotes, from the first release after v0.2.1 on:

```yaml
include:
  - remote: https://raw.githubusercontent.com/AlixANNERAUD/nanobom/vX.Y.Z/ci/gitlab/nanobom.yml
    inputs:
      organization: acme
      minimum-quality: "60"
```

The job summary of the action and the job log of the template give the score of each SBOM. When the
gate fails, both list the missing checks.

### When the quality gate fails

The answer is `409` and `error` gives the score and the minimum, for example
`the minimum_elements quality score is 62, below the minimum 80`. The SBOM stays stored. Read
`quality.checks` in the response: each check with `met` lower than `total` is missing. Fix the
generator or its options, or lower the minimum. The answer is the same when the evaluation did
not complete, because a retry cannot change the score.

## Turn the gate off

Remove `fail_on` (or `fail-on`) and `minimum_quality` (or `minimum-quality`) from the upload; the SBOM is still recorded.
