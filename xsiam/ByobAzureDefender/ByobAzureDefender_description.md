## BYOS Azure Defender (Long Running)

Collects Microsoft Defender Vulnerability Management (MDVM) findings from Azure Resource Graph and pushes them to Cortex through the Bring Your Own Scanner (BYOS) API. The sync runs inside this instance's long-running container on a fixed interval (default: every 6 hours).

### Azure setup: Managed Identity (default, no app registration)
1. On the Azure VM that hosts your XSIAM engine, go to **Identity** and turn on the **system-assigned** managed identity. Alternatively, attach a user-assigned identity.
2. Give that identity the **Security Reader** role on every subscription you want to scan, or on a management group.
3. Set **Run on** for this instance to that engine. Managed Identity does not work in the XSIAM cloud tenant.
4. Leave **Managed identity client ID** blank for a system-assigned identity. For a user-assigned identity, enter its client ID.

### Azure setup: Client Secret
1. Create an Entra ID app registration and a client secret.
2. Give the app the **Security Reader** role on every subscription you want to scan, or on a management group.
3. Set **Azure authentication method** to **Client Secret**, then enter the **Tenant ID**, **Client ID** and **Client Secret**.

For either method, set a **Management Group ID**, or list the **Subscription IDs or names** separated by commas.

### Cortex setup
Create a **Standard** API key with the **Vulnerability Management** permission (Settings > Configurations > API Keys). Enter the API URL, the numeric **API Key ID** and the **API Key**.

### Operation
- Keep **Long running instance** enabled. Each sync's result is shown in the instance health status.
- `!byob-azure-sync dry_run=true` checks collection without pushing anything. `!byob-azure-sync` pushes immediately.
- `!byob-azure-status` shows the last result and when the next sync is due.
