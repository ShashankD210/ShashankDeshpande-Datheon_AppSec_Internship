import type { CertificateRecord, OrderRecord } from "./public-dto";

/** Replace with your real data layer (Prisma/Drizzle/etc.). Seed rows keep DAST scans meaningful. */
const certs: CertificateRecord[] = [
  { code: "CERT-2025-0001", holderName: "Jane Marie Doe", holderEmail: "jane.doe@example.com",
    holderPhone: "+91 98765 43210", programme: "Advanced Security Engineering",
    issuedAt: "2025-06-01", nationalId: "X-123-456", internalNotes: "VIP" },
];
const orders: OrderRecord[] = [
  { trackingId: "TRK-9F3A2B7C1D", status: "shipped", updatedAt: "2026-11-20T10:00:00Z",
    recipientName: "John Smith", recipientEmail: "john@example.com",
    recipientPhone: "+1 415 555 0132", postcode: "400001", addressLine: "12 Marine Drive" },
];

export const certificates = {
  findByCode: async (code: string) => certs.find((c) => c.code === code) ?? null,
};
export const ordersRepo = {
  findByTrackingId: async (id: string) => orders.find((o) => o.trackingId === id) ?? null,
};
