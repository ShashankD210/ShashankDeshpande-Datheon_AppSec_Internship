export class NextRequest extends Request { get nextUrl() { return new URL(this.url); } }
export class NextResponse extends Response {
  static json(body, init) { return Response.json(body, init); }
  static next() { return new Response(null); }
}
