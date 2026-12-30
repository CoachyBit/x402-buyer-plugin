import type { PaidResponse } from "./client.ts";
import type { Fetched } from "./netguard.ts";

/** Every error this package raises on purpose. `code` is stable; the message never holds untrusted text. */
export class X402BuyerError extends Error {
  readonly code: string;
  /** Of the call that ended here, as in `PaidResponse`. A lookup may have cost something all the same. */
  warnings: readonly string[] = [];

  constructor(code: string, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

/** The client did not pay. No signed payment has left this process. */
export class PaymentRefusedError extends X402BuyerError {}

/** An address that did not answer, or that this package refuses to contact. */
export class FetchFailedError extends X402BuyerError {
  /** Status, headers and the first part of the body, when that much had arrived. */
  readonly partial: Fetched | null;

  constructor(code: string, message: string, options?: ErrorOptions, partial: Fetched | null = null) {
    super(code, message, options);
    this.partial = partial;
  }
}

/**
 * A signed payment was sent and no good answer came back, so the money may have moved. The same request is locked
 * until `ledger.resolve(paymentId, moved)` is called. Look the nonce up on chain first. `answer` is what the seller did
 * send, if anything. It can help you to find the payment.
 */
export class PaymentPendingError extends X402BuyerError {
  readonly paymentId: string;
  readonly nonce: string;
  readonly signedUsd: string;
  readonly answer: Fetched | null;

  constructor(
    message: string,
    payment: { readonly paymentId: string; readonly nonce: string; readonly signedUsd: string },
    answer: Fetched | null,
    options?: ErrorOptions,
  ) {
    super("pending_verification", message, options);
    this.paymentId = payment.paymentId;
    this.nonce = payment.nonce;
    this.signedUsd = payment.signedUsd;
    this.answer = answer;
  }
}

/** The call was paid and answered, but its receipt is wrong or missing. `response` has the answer. */
export class ReceiptProblemError extends X402BuyerError {
  readonly response: PaidResponse;

  constructor(code: string, response: PaidResponse) {
    super(code, "the call was paid, but its receipt is not good");
    this.response = response;
  }
}
