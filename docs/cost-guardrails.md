# Cost guardrails

ADR-0009 requires the demo to cost nothing, with any charge caught early. These are the three guardrails on the personal Azure subscription (ADR-0005), and how to set them up and check them. They are set by hand once, not by the deploy workflow, because the workflow's identity should not hold rights over billing.

## Current state

Checked on 2026-12-04:

| Guardrail | State |
|---|---|
| $1 budget with email alert | Set: budget `emv-demo-1usd` |
| Log Analytics | Off: the subscription has no Log Analytics workspace, so log ingestion can't be billed |
| Scale to zero | Set: `minReplicas` is 0 |

With Log Analytics off, the `/explain` metadata line (ADR-0001, #21) is not stored anywhere. To see it, follow the app's logs live: `az containerapp logs show -n "$APP" -g "$RG" --follow`.

## Set up and check with the CLI

Run these in Azure Cloud Shell (the `>_` icon in the portal's top bar, then **Bash**). It has `az` installed and is already signed in. If it asks about storage, choose **No storage account required**, because a storage account is a billed resource.

**Step 1.** Type this line with your own email, and press Enter:

```bash
EMAIL="you@example.com"
```

**Step 2.** Paste this block and press Enter. It finds the app from the subscription's first container app, sets the budget and scale to zero, then checks both:

```bash
APP=$(az containerapp list --query "[0].name" -o tsv)
RG=$(az containerapp list --query "[0].resourceGroup" -o tsv)
SUB=$(az account show --query id -o tsv)
START=$(date -u +%Y-%m-01T00:00:00Z)
echo "App: $APP | Resource group: $RG | Alert email: $EMAIL"

az rest --method put \
  --url "https://management.azure.com/subscriptions/$SUB/providers/Microsoft.Consumption/budgets/emv-demo-1usd?api-version=2023-05-01" \
  --body "{\"properties\":{\"category\":\"Cost\",\"amount\":1,\"timeGrain\":\"Monthly\",\"timePeriod\":{\"startDate\":\"$START\"},\"notifications\":{\"actual-50-percent\":{\"enabled\":true,\"operator\":\"GreaterThanOrEqualTo\",\"threshold\":50,\"thresholdType\":\"Actual\",\"contactEmails\":[\"$EMAIL\"]},\"forecast-100-percent\":{\"enabled\":true,\"operator\":\"GreaterThanOrEqualTo\",\"threshold\":100,\"thresholdType\":\"Forecasted\",\"contactEmails\":[\"$EMAIL\"]}}}}" -o none

az containerapp update -n "$APP" -g "$RG" --min-replicas 0 -o none

AMOUNT=$(az rest --method get --url "https://management.azure.com/subscriptions/$SUB/providers/Microsoft.Consumption/budgets/emv-demo-1usd?api-version=2023-05-01" --query properties.amount -o tsv 2>/dev/null)
MIN=$(az containerapp show -n "$APP" -g "$RG" --query properties.template.scale.minReplicas -o tsv)

echo "=================="
case "$AMOUNT" in 1|1.0) echo "BUDGET: PASS";; *) echo "BUDGET: FAIL";; esac
case "$MIN" in 0|"") echo "SCALE:  PASS";; *) echo "SCALE:  FAIL ($MIN)";; esac
echo "=================="
```

Check that the `App:` line names the right app; if the subscription holds more than one container app, set `APP` and `RG` by hand instead. Both checks should say PASS.

**Step 3.** Check Log Analytics is still off:

```bash
az monitor log-analytics workspace list -o table
```

An empty list means no workspace, so nothing to cap. If a workspace appears (for example `workspace-…`, made when the Container Apps environment was created with logging), cap it as described in [If a Log Analytics workspace exists](#if-a-log-analytics-workspace-exists).

## What each guardrail does

- **Budget.** It doesn't stop spending. It emails as soon as actual cost reaches 50% of the budget, or forecast cost reaches 100%, in a month. The amount is in the subscription's billing currency, so on a non-USD account `1` means one unit of that currency.
- **Log Analytics.** A Container Apps environment can send stdout and stderr to a Log Analytics workspace, and ingestion beyond the free allowance is billed. With no workspace, nothing is ingested.
- **Scale to zero.** With no minimum replica, an idle app runs nothing and bills nothing (ADR-0004).

## In the portal instead

The portal's search bar at the top is the quickest way to each page; Azure sometimes moves menu items.

- **Budget:** search **Budgets**, or open the subscription, then **Cost Management → Budgets → + Add**. Amount `1`, reset period monthly. Add two alert conditions: **Actual** at 50% and **Forecasted** at 100%, both with your email.
- **Scale to zero:** search **Container Apps** and open the app. Under **Application**, open **Scale** (or **Scale and replicas**), then **Edit and deploy**, set the minimum replicas to 0, and create the revision.
- **Log Analytics:** search **Log Analytics workspaces**. An empty list means logging is off.

## If a Log Analytics workspace exists

Cap it rather than delete it if you want the `/explain` metadata line kept. A daily cap of 0.1 GB is at most about 3 GB a month, under Log Analytics' monthly free ingestion allowance, and far above what the demo's metadata lines need. The cap isn't exact: Azure stops ingestion shortly after the cap is reached, and data ingested over it is still billed. The budget alert catches that.

In the portal: open the workspace, then **Usage and estimated costs → Daily cap**, turn it on, and enter `0.1` GB/day.

With the CLI, after setting `APP` and `RG` as in step 2:

```bash
ENV_NAME=$(basename "$(az containerapp show -n "$APP" -g "$RG" --query properties.environmentId -o tsv)")
WS_ID=$(az containerapp env show -n "$ENV_NAME" -g "$RG" \
  --query properties.appLogsConfiguration.logAnalyticsConfiguration.customerId -o tsv)
WS_NAME=$(az monitor log-analytics workspace list --query "[?customerId=='$WS_ID'].name | [0]" -o tsv)
WS_RG=$(az monitor log-analytics workspace list --query "[?customerId=='$WS_ID'].resourceGroup | [0]" -o tsv)

az monitor log-analytics workspace update -g "$WS_RG" -n "$WS_NAME" --quota 0.1 -o none
az monitor log-analytics workspace show -g "$WS_RG" -n "$WS_NAME" --query workspaceCapping
```

The last command should show `dailyQuotaGb` of `0.1`.
