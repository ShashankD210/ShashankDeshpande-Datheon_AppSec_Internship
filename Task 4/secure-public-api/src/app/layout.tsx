// A nonce-based CSP only works on dynamically rendered HTML: static prerendering
// bakes in <script> tags that cannot carry a per-request nonce.
export const dynamic = "force-dynamic";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
