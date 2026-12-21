/**
 * Opt-in x402 HTTP-402 & Stripe Billing Meter Events for lockaudit Worker.
 *
 * Zero-regression by default:
 *   - When X402_ENABLED !== "true", all requests pass through free.
 *   - When STRIPE_SECRET_KEY is unset, no Stripe meter events are emitted.
 */

export const DEFAULT_X402_NETWORK = "eip155:84532"; // Base Sepolia
export const DEFAULT_X402_ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"; // Base Sepolia USDC
export const DEFAULT_X402_FACILITATOR = "https://x402.org/facilitator";
export const DEFAULT_X402_PRICE_ATOMIC = "1000"; // 0.001 USDC (6 decimals)

export function billingStatus(env = {}) {
  return {
    x402_enabled: String(env.X402_ENABLED || "").toLowerCase() === "true",
    x402_network: env.X402_NETWORK || DEFAULT_X402_NETWORK,
    stripe_enabled: Boolean(env.STRIPE_SECRET_KEY && env.STRIPE_METER_EVENT_NAME),
  };
}

export function buildPaymentRequirements(requestUrl, env = {}) {
  const network = env.X402_NETWORK || DEFAULT_X402_NETWORK;
  const asset = env.X402_ASSET || DEFAULT_X402_ASSET;
  const maxAmountRequired = String(env.X402_PRICE_ATOMIC || DEFAULT_X402_PRICE_ATOMIC);
  const payTo = env.X402_PAY_TO || "";

  return {
    x402Version: 2,
    accepts: [
      {
        scheme: "exact",
        network,
        maxAmountRequired,
        resource: requestUrl,
        description: "lockaudit OSV vulnerability scan (POST /api/scan)",
        mimeType: "application/json",
        payTo,
        maxTimeoutSeconds: 60,
        asset,
      },
    ],
  };
}

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Enforces opt-in x402 HTTP-402 payment gating.
 * Returns { ok: true, paid: boolean } or { ok: false, response: Response }.
 */
export async function checkX402Payment(request, env = {}, corsHeaders = {}) {
  if (String(env.X402_ENABLED || "").toLowerCase() !== "true") {
    return { ok: true, paid: false };
  }

  const requirements = buildPaymentRequirements(request.url, env);
  const encodedReq = toBase64Utf8(JSON.stringify(requirements));
  const paymentHeader =
    request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

  if (!paymentHeader) {
    return {
      ok: false,
      response: new Response(
        JSON.stringify(
          {
            ok: false,
            error: "Payment required (x402 v2)",
            x402: requirements,
          },
          null,
          2
        ),
        {
          status: 402,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "PAYMENT-REQUIRED": encodedReq,
            ...corsHeaders,
          },
        }
      ),
    };
  }

  const facilitatorUrl = (env.X402_FACILITATOR_URL || DEFAULT_X402_FACILITATOR).replace(/\/+$/, "");
  let verifyResp;
  try {
    verifyResp = await fetch(`${facilitatorUrl}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        x402Version: 2,
        paymentHeader,
        paymentRequirements: requirements.accepts[0],
      }),
    });
  } catch (err) {
    return {
      ok: false,
      response: new Response(
        JSON.stringify({ ok: false, error: `x402 facilitator unreachable: ${err.message}` }, null, 2),
        {
          status: 502,
          headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders },
        }
      ),
    };
  }

  let verifyData = {};
  try {
    verifyData = await verifyResp.json();
  } catch (_) {
    verifyData = {};
  }

  if (!verifyResp.ok || !verifyData.isValid) {
    return {
      ok: false,
      response: new Response(
        JSON.stringify(
          {
            ok: false,
            error: verifyData.invalidReason || "x402 payment verification failed",
            x402: requirements,
          },
          null,
          2
        ),
        {
          status: 402,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "PAYMENT-REQUIRED": encodedReq,
            ...corsHeaders,
          },
        }
      ),
    };
  }

  if (String(env.X402_SETTLE || "").toLowerCase() === "true") {
    try {
      await fetch(`${facilitatorUrl}/settle`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          x402Version: 2,
          paymentHeader,
          paymentRequirements: requirements.accepts[0],
        }),
      });
    } catch (_) {
      // Non-fatal if settlement is retried asynchronously
    }
  }

  return { ok: true, paid: true };
}

/**
 * Emits an opt-in Stripe Billing Meter Event for a completed scan.
 * Never throws; returns { emitted: boolean, reason?: string }.
 */
export async function emitStripeMeterEvent(request, env = {}, units = 1) {
  const apiKey = env.STRIPE_SECRET_KEY;
  const eventName = env.STRIPE_METER_EVENT_NAME;
  if (!apiKey || !eventName) {
    return { emitted: false, reason: "stripe_not_configured" };
  }

  const customerId =
    request.headers.get("X-Stripe-Customer-Id") || env.STRIPE_DEFAULT_CUSTOMER_ID || "";
  if (!customerId) {
    return { emitted: false, reason: "missing_customer_id" };
  }

  const form = new URLSearchParams();
  form.set("event_name", eventName);
  form.set("payload[stripe_customer_id]", customerId);
  form.set("payload[value]", String(Math.max(1, Number(units) || 1)));

  const idempotencyKey = `lockaudit-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

  try {
    const resp = await fetch("https://api.stripe.com/v1/billing/meter_events", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Idempotency-Key": idempotencyKey,
      },
      body: form.toString(),
    });
    return { emitted: resp.ok, status: resp.status };
  } catch (err) {
    return { emitted: false, reason: err.message };
  }
}
