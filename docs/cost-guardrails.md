# Cost guardrails

ADR-0009 requires the demo to cost nothing, with any charge caught early. These are the three guardrails on the personal Azure subscription (ADR-0005), and the commands to set them up and check them. They are run by hand once, not by the deploy workflow, because the workflow's identity should not hold rights over billing.

Set these first, with the names from the repo's Actions variables (`AZURE_RESOURCE_GROUP`, `CONTAINER_APP_NAME`):

```bash
az login
az account set --subscription "<subscription id>"
RG="<resource group>"
APP="<container app name>"
ENV_ID=$(az containerapp show -n "$APP" -g "$RG" --query properties.environmentId -o tsv)
ENV_NAME=$(basename "$ENV_ID")
```

## 1. A $1 budget with an email alert

The budget doesn't stop spending; it emails as soon as actual cost reaches 50¢, or forecast cost reaches $1, in a month. The amount is in the subscription's billing currency, so on a non-USD account `1` means one unit of that currency.

```bash
SUB=$(az account show --query id -o tsv)
EMAIL="<your email>"
START=$(date -u +%Y-%m-01T00:00:00Z)   # must be the first of the current month

az rest --method put \
  --url "https://management.azure.com/subscriptions/$SUB/providers/Microsoft.Consumption/budgets/emv-demo-1usd?api-version=2023-05-01" \
  --body "{
    \"properties\": {
      \"category\": \"Cost\",
      \"amount\": 1,
      \"timeGrain\": \"Monthly\",
      \"timePeriod\": { \"startDate\": \"$START\" },
      \"notifications\": {
        \"actual-50-percent\": {
          \"enabled\": true, \"operator\": \"GreaterThanOrEqualTo\", \"threshold\": 50,
          \"thresholdType\": \"Actual\", \"contactEmails\": [\"$EMAIL\"]
        },
        \"forecast-100-percent\": {
          \"enabled\": true, \"operator\": \"GreaterThanOrEqualTo\", \"threshold\": 100,
          \"thresholdType\": \"Forecasted\", \"contactEmails\": [\"$EMAIL\"]
        }
      }
    }
  }"
```

In the portal instead: **Cost Management → Budgets → Add**, scope the subscription, amount `1`, monthly, then add the two alert conditions above with your email.

Check: `az consumption budget show --budget-name emv-demo-1usd`.

## 2. Log Analytics capped

The Container Apps environment sends stdout and stderr to a Log Analytics workspace, and ingestion beyond the free allowance is billed. Cap it rather than turn it off: the `/explain` metadata line (ADR-0001, #21) only reaches an operator through those logs. A daily cap of 0.1 GB is at most about 3 GB a month, under Log Analytics' monthly free ingestion allowance, and far above what the demo's metadata lines need. The cap isn't exact: Azure stops ingestion shortly after the cap is reached, and data ingested over it is still billed. The budget alert is what catches that.

```bash
WS_CUSTOMER_ID=$(az containerapp env show -n "$ENV_NAME" -g "$RG" \
  --query properties.appLogsConfiguration.logAnalyticsConfiguration.customerId -o tsv)
WS_NAME=$(az monitor log-analytics workspace list \
  --query "[?customerId=='$WS_CUSTOMER_ID'].name | [0]" -o tsv)
WS_RG=$(az monitor log-analytics workspace list \
  --query "[?customerId=='$WS_CUSTOMER_ID'].resourceGroup | [0]" -o tsv)

az monitor log-analytics workspace update -g "$WS_RG" -n "$WS_NAME" --quota 0.1
```

Check: `az monitor log-analytics workspace show -g "$WS_RG" -n "$WS_NAME" --query workspaceCapping`.

If you'd rather turn logs off entirely, `az containerapp env update -n "$ENV_NAME" -g "$RG" --logs-destination none` does it; the metadata line is then visible only live, with `az containerapp logs show -n "$APP" -g "$RG" --follow`.

## 3. Scale to zero

With no minimum replica, an idle app runs nothing and bills nothing (ADR-0004).

```bash
az containerapp update -n "$APP" -g "$RG" --min-replicas 0 -o none
```

Check: `az containerapp show -n "$APP" -g "$RG" --query properties.template.scale` shows `minReplicas: 0`.
