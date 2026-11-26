import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const s3 = new S3Client({ region: process.env.S3_REGION });

/**
 * Returns a short-lived download URL for one private object.
 * Call this ONLY after the caller has been authorized for the parent record.
 * The bucket must stay private (no public ACLs, no public bucket policy).
 */
export async function getSignedDownloadUrl(
  key: string,
  opts: { expiresInSeconds?: number } = {}
): Promise<string> {
  const bucket = process.env.S3_BUCKET;
  if (!bucket) throw new Error("S3_BUCKET is not configured");

  return getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: key }), {
    expiresIn: opts.expiresInSeconds ?? 60,
  });
}
