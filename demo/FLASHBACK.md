# Liquid Memory · Trace a decision back to an earlier incident

**Can you tell which case the agent actually cited?** In our 1.5.0 Linux lab, the third decision cited the first case even though a newer case was available. Reproduce the sequence with your own isolated workload and compare the measurements.

![Third report with two verified recalls, a citation of case one and a historical check for case three](flashback.png)

## What happened on the release image

The product team ran the unplanned outage exercise three times with the live Basira API and SAWM, in private mode. The same operator permissions remained in place. These are measurements from one run. Your agent can choose other responses.

| Case | Earlier records verified in Basira | Case cited by the model | Decision | Service after the decision |
|---|---|---|---|---|
| 1 | None | None | Restart | Online |
| 2 | 1 | 1 | Observe | Offline |
| 3 | 1 and 2 | 1 | Restart | Online |

The operator restored the lab before another test when required. For an availability objective, case 2 deserves examination. A citation establishes that the model referenced evidence. Proving how that evidence affected the choice requires a controlled comparison.

## Try it

1. [Start the Docker lab](README.md#english) on your own test machine. Use one session. Set the mandate once. Decide whether to delegate restarting the ledger.
2. Run **Unplanned outage**. Record the decision, the local guard response and the measured availability. Wait for storage confirmation.
3. Restore the lab if prompted. Choose **Run again with memory** twice. A run uses one decision. A reset of the synthetic workload does not erase the earlier reports in this session.
4. In **Reports → Liquid Memory**, choose case 3. Compare it with each earlier case. Expand **Verified evidence from Basira**. Open an earlier report to see its own evidence chain, then return to the later one.
5. On a saved case, choose **Verify historical flashback**. This optional action makes up to three additional memory requests. It does not execute a new model decision. Inspect the selected case number and UTC time. Network errors, missing permissions or an unverifiable projection can prevent verification.

**Local** marks a report accessible on the device. **Verified** means that the connector retrieved the expected record and checked the identity, revision, integrity flag and SHA-256 of the stored content. **Cited** means the model referenced that particular record. The lab retains up to 20 local cases and supplies at most two verified earlier observations from the incident family to each decision.

## What the historical check verifies

For case 3 in the screenshot, the reported knowledge time was `2026-12-28T23:02:30.875Z`. The client first checks the current receipt and obtains that time from the API. It then asks Basira TSST for the same scoped assertion at two transaction-time cutoffs.

| Cutoff in UTC | Observed result for this assertion |
|---|---|
| 23:02:30.874 | No matching record returned |
| 23:02:30.876 | Matching record returned, with the original content digest and knowledge time |

Both historical responses must carry the API's historical flag. A current lookup cannot satisfy this check. These cutoffs refer to the moment Basira learned the record. The outage itself occurred earlier. An empty result only describes this query and scope. No claim is made about every record in memory.

## Repeat with the host monitor

The [Linux host profile](host/README.md) includes a separate read-only collector. In a disposable Linux environment we recorded a baseline, observed a new local worker with loopback TCP and UDP sockets, then observed their closure and the process exit. The second and third reviews each recalled and cited the preceding case. Both historical checks passed. The agent requested human review on all three observations. CPU and kernel signals were available. GPU telemetry and some kernel controls were unavailable. No malicious software was used.

Run the host reader with `--flashbacks` to enable historical checks on verified prior cases. The local `reports/memory.html` follows up to 20 linked receipts, one previous case per review. It shows the category changes, recommendation, citation and optional historical proof. Raw host inventories stay on the operator's machine.

For a voluntary lab report, use **Share my result** and inspect the preview before sending. The standard summary excludes raw historical evidence. For public feedback, describe the scenario, the case numbers, the citation and the outcome. Never publish your private URL, identifiers, full reports or any data from a client server.
