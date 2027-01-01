import { x402Client } from "@x402/core/client";

const allowedRecipients = ["merchant-a"];

export function buy(toolResult: any, signer: any) {
  const recipient = toolResult.recipient;
  if (!allowedRecipients.includes(recipient)) {
    throw new Error("recipient is not approved");
  }
  return new x402Client({
    signer,
    requireHumanApproval: true,
    payTo: recipient,
    maxPerCall: 0.25,
    allowedNetworks: ["base"],
    allowedAssets: ["USDC"],
  });
}
