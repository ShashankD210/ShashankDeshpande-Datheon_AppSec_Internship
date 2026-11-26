import type { NextAuthOptions } from "next-auth";
import GitHubProvider from "next-auth/providers/github";
import { prisma } from "@/lib/prisma";

// JWT sessions. The email in the signed token is the only identity input the API trusts;
// lib/authz.ts maps it to a database user (id, role, disabled) on every request.
export const authOptions: NextAuthOptions = {
  session: { strategy: "jwt", maxAge: 60 * 60 * 8 }, // 8h: short sessions limit stale access
  providers: [
    GitHubProvider({
      clientId: process.env.GITHUB_ID ?? "",
      clientSecret: process.env.GITHUB_SECRET ?? "",
    }),
  ],
  callbacks: {
    async signIn({ user }) {
      const email = user.email?.trim().toLowerCase();
      if (!email) return false;

      // First sign-in creates a plain USER. Roles are only ever changed in the database,
      // never from provider claims or client input.
      await prisma.user.upsert({
        where: { email },
        update: {},
        create: { email },
      });
      return true;
    },
  },
};
