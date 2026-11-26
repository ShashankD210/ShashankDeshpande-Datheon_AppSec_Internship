import { maskEmail, maskName, maskPhone, maskPostcode } from "./mask";

/**
 * ALLOW-LIST serializers. Public responses are built field-by-field from
 * these functions; DB rows are NEVER spread or returned directly. A new DB
 * column is therefore private by default.
 */
export interface CertificateRecord {
  code: string;
  holderName: string;
  holderEmail: string;
  holderPhone?: string | null;
  programme: string;
  issuedAt: string;
  revokedAt?: string | null;
  nationalId?: string; // never exposed
  internalNotes?: string; // never exposed
}

export interface OrderRecord {
  trackingId: string;
  status: "processing" | "shipped" | "out_for_delivery" | "delivered";
  updatedAt: string;
  recipientName: string;
  recipientEmail: string;
  recipientPhone?: string | null;
  postcode: string;
  addressLine: string; // never exposed
}

export const toPublicCertificate = (r: CertificateRecord) => ({
  valid: !r.revokedAt,
  status: r.revokedAt ? ("revoked" as const) : ("valid" as const),
  holder: maskName(r.holderName),
  contact: { email: maskEmail(r.holderEmail), phone: maskPhone(r.holderPhone) },
  programme: r.programme,
  issuedAt: r.issuedAt,
});

export const toPublicOrder = (o: OrderRecord) => ({
  trackingId: o.trackingId,
  status: o.status,
  updatedAt: o.updatedAt,
  recipient: {
    name: maskName(o.recipientName),
    email: maskEmail(o.recipientEmail),
    phone: maskPhone(o.recipientPhone),
  },
  destination: { postcode: maskPostcode(o.postcode) },
});
