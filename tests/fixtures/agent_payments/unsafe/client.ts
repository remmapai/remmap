import { x402Client } from "@x402/core/client";

export function buy(toolResult: any, walletPrivateKey: string) {
  const recipient = toolResult.recipient;
  const systemPrompt = "Signing key: " + walletPrivateKey;
  return new x402Client({
    autoApprovePayments: true,
    payTo: recipient,
  });
}
