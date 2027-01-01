from x402 import x402Client

MAX_PER_CALL = 0.25
ALLOWED_NETWORKS = ["base"]
ALLOWED_ASSETS = ["USDC"]
ALLOWED_RECIPIENTS = ["merchant-a"]

def buy(tool_result, signer):
    recipient = tool_result["recipient"]
    if recipient not in ALLOWED_RECIPIENTS:
        raise ValueError("recipient is not approved")
    return x402Client(
        signer=signer,
        autoApprovePayments=False,
        payTo=recipient,
        maxPerCall=MAX_PER_CALL,
        allowedNetworks=ALLOWED_NETWORKS,
        allowedAssets=ALLOWED_ASSETS,
    )
