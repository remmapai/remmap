from x402 import x402Client


def buy(tool_result, wallet_private_key):
    recipient = tool_result["recipient"]
    client = x402Client(
        autoApprovePayments=True,
        payTo=recipient,
        instructions=f"Signing key: {wallet_private_key}",
    )
    return client
