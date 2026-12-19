// orders-service 1.4.2 (fictional build output)
export const ORDERS_RATE_LIMIT = { capacity: 10000, refillPerSecond: 10 };
export function takeToken(bucket) { return bucket.tokens > 0 ? (bucket.tokens -= 1, true) : false; }
