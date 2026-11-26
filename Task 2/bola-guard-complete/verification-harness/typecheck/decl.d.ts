// Typed stand-ins for packages that can't be installed here. Prisma shapes mirror how the generated client behaves
// (where inputs are all-optional objects; select -> picked result fields), so loose `Record<string, unknown>` misuse is caught.
declare module "next/server" {
  export class NextRequest extends Request { constructor(input: string | URL | Request, init?: RequestInit); readonly nextUrl: URL }
  export class NextResponse extends Response {
    constructor(body?: BodyInit | null, init?: ResponseInit);
    static json(body: unknown, init?: ResponseInit): NextResponse;
    static next(init?: unknown): NextResponse;
  }
}
declare module "next-auth/next" { export function getServerSession(...args: unknown[]): Promise<{ user?: { email?: string | null } } | null> }
declare module "next-auth/jwt" { export function getToken(o: { req: unknown; secret?: string }): Promise<{ email?: string | null } | null> }
declare module "next-auth" {
  export interface NextAuthOptions { session?: { strategy?: "jwt" | "database"; maxAge?: number }; providers: unknown[]; callbacks?: { signIn?: (p: { user: { email?: string | null } }) => Promise<boolean> | boolean }; secret?: string }
  export default function NextAuth(o: NextAuthOptions): (req: Request, ctx: unknown) => Promise<Response>;
}
declare module "next-auth/providers/github" { export default function GitHubProvider(o: { clientId: string; clientSecret: string }): unknown }
declare module "server-only";
declare module "@aws-sdk/client-s3" { export class S3Client { constructor(c: { region?: string }) } export class GetObjectCommand { constructor(i: { Bucket: string; Key: string }) } }
declare module "@aws-sdk/s3-request-presigner" { export function getSignedUrl(c: unknown, cmd: unknown, o?: { expiresIn?: number }): Promise<string> }
declare module "pg" { export class Client { constructor(c: { connectionString: string }); connect(): Promise<void>; end(): Promise<void>; query(sql: string, params?: unknown[]): Promise<{ rows: any[]; rowCount: number | null }> } }
declare module "@testcontainers/postgresql" {
  export class StartedPostgreSqlContainer { getConnectionUri(): string; stop(): Promise<void> }
  export class PostgreSqlContainer { constructor(image: string); start(): Promise<StartedPostgreSqlContainer> }
}
declare module "vitest" {
  export const describe: any, it: any, test: any, expect: any, vi: any, beforeAll: any, afterAll: any, beforeEach: any, afterEach: any;
}
declare module "vitest/config" { export function defineConfig(c: unknown): unknown }

declare module "@prisma/client" {
  export type Role = "USER" | "RECRUITER" | "ADMIN";
  export type CandidateStatus = "NEW" | "SCREENING" | "INTERVIEW" | "OFFER" | "REJECTED";
  interface CandidateModel { id: string; ownerId: string; fullName: string; email: string; phone: string | null; resumeKey: string | null; recruiterNotes: string | null; status: CandidateStatus; createdAt: Date; updatedAt: Date }
  interface UserModel { id: string; email: string; role: Role; disabled: boolean; createdAt: Date }
  type Selected<M, S> = { [K in keyof S & keyof M as S[K] extends true ? K : never]: M[K] };
  export namespace Prisma {
    type InputJsonValue = string | number | boolean | InputJsonObject | InputJsonArray;
    interface InputJsonObject { readonly [k: string]: InputJsonValue | null }
    interface InputJsonArray extends ReadonlyArray<InputJsonValue | null> {}
    type StringFilter = string | { equals?: string; in?: string[]; not?: string };
    type RecruiterRel = { userId?: StringFilter; candidateId?: StringFilter };
    type CandidateWhereInput = {
      AND?: CandidateWhereInput | CandidateWhereInput[]; OR?: CandidateWhereInput[]; NOT?: CandidateWhereInput | CandidateWhereInput[];
      id?: StringFilter; ownerId?: StringFilter; fullName?: StringFilter; email?: StringFilter;
      status?: CandidateStatus | { equals?: CandidateStatus; in?: CandidateStatus[] };
      updatedAt?: Date | { lt?: Date; gt?: Date };
      recruiters?: { some?: RecruiterRel; every?: RecruiterRel; none?: RecruiterRel };
    };
    type CandidateUpdateManyMutationInput = { fullName?: string; phone?: string | null; status?: CandidateStatus; recruiterNotes?: string | null; resumeKey?: string | null };
    type CandidateUncheckedCreateInput = { id?: string; ownerId: string; fullName: string; email: string; phone?: string | null; resumeKey?: string | null; recruiterNotes?: string | null; status?: CandidateStatus };
    type CandidateSelect = { [K in keyof CandidateModel]?: boolean };
    interface CandidateDelegate {
      findFirst<S extends CandidateSelect>(a: { where?: CandidateWhereInput; select: S }): Promise<Selected<CandidateModel, S> | null>;
      findMany<S extends CandidateSelect>(a: { where?: CandidateWhereInput; select: S; orderBy?: { id?: "asc" | "desc" }; take?: number; skip?: number; cursor?: { id: string } }): Promise<Selected<CandidateModel, S>[]>;
      create<S extends CandidateSelect>(a: { data: CandidateUncheckedCreateInput; select: S }): Promise<Selected<CandidateModel, S>>;
      updateMany(a: { where?: CandidateWhereInput; data: CandidateUpdateManyMutationInput }): Promise<{ count: number }>;
      deleteMany(a: { where?: CandidateWhereInput }): Promise<{ count: number }>;
      count(a?: { where?: CandidateWhereInput }): Promise<number>;
    }
    interface UserDelegate {
      findUnique<S extends { [K in keyof UserModel]?: boolean }>(a: { where: { id?: string; email?: string }; select: S }): Promise<Selected<UserModel, S> | null>;
      updateMany(a: { where?: { id?: string }; data: { disabled?: boolean } }): Promise<{ count: number }>;
      upsert(a: { where: { email: string }; update: {}; create: { email: string } }): Promise<UserModel>;
    }
    interface AuditLogDelegate {
      create(a: { data: { event: string; requestId: string; actorId?: string; resource?: string; resourceId?: string; action?: string; meta?: InputJsonValue } }): Promise<unknown>;
    }
    interface TransactionClient {
      $queryRaw(strings: TemplateStringsArray, ...values: unknown[]): Promise<unknown>;
      candidate: CandidateDelegate; user: UserDelegate; auditLog: AuditLogDelegate;
    }
  }
  export class PrismaClient implements Prisma.TransactionClient {
    constructor(o?: { datasources?: { db?: { url?: string } } });
    $queryRaw(strings: TemplateStringsArray, ...values: unknown[]): Promise<unknown>;
    $transaction<T>(cb: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T>;
    $disconnect(): Promise<void>;
    candidate: Prisma.CandidateDelegate; user: Prisma.UserDelegate; auditLog: Prisma.AuditLogDelegate;
  }
}
