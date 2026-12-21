# Report actively exploited vulnerabilities

This guide turns on CRA reporting for an organization and takes a candidate from detection to the
final report. It assumes that the organization's projects receive SBOMs. For the rules, see the
[reference](../reference/cra-reporting.md); for the reasons, see the
[explanation](../explanation/cra-reporting.md).

## Turn reporting on

You need the admin or owner role.

1. Open the organization and select **CRA reporting**.
2. Select **Turn reporting on**.

nanobom detects candidates at once and after each run. The notice says how many it found.

## Get reminders

Reporting uses the organization's existing destinations: its webhook (JSON, Slack or Microsoft
Teams) and its email recipients. Configure at least one in **Settings**
([Get notified](notifications.md)). Each destination receives a
[`reports.due`](../reference/webhooks.md#reportsdue) message for new candidates and before each
deadline, whatever its minimum severity.

## Decide on a candidate

You need the member role or higher.

1. Open the candidate from the reporting page.
2. Read the evidence of exploitation and the findings that affect the product.
3. Decide:
   - If a report is due, enter the time when the organization became aware of the
     vulnerability, in UTC, and select **Confirm: a report is due**. Leave the time empty to use
     the detection time.
   - If no report is due, enter the reason and select **Dismiss**. For example, the affected
     version is not made available on the EU market.

The deadlines now count from the time of awareness. To correct this time later, use **Change the
time of awareness** with a reason.

## Send the reports

For each report:

1. In **Reports to copy**, copy the text of the report.
2. Complete the fields marked `to complete`.
3. Submit the report on ENISA's single reporting platform.
4. Back in nanobom, under **Record the report as sent**, choose the report, enter the time you
   sent it, and add the platform's reference as the note.

When a corrective or mitigating measure is available, for example a release with the fix, record
its time with **Record the measure**. The final report is due 14 days later.

## Read candidates from a script

A read token can list the candidates and read the reports through the
[read API](../reference/read-api.md#reporting-candidates):

```sh
curl -H "Authorization: Bearer $NANOBOM_TOKEN" \
  https://nanobom.example.org/api/organizations/acme/reporting-candidates
curl -H "Authorization: Bearer $NANOBOM_TOKEN" \
  "https://nanobom.example.org/api/reporting-candidates/42?language=fr"
```
