// 🛰 Luna Tunnel — URL router.
//
// Routes:
//   ws://<worker>/luna-tunnel/<token>/mac      → DO (server-side connect from user's Mac)
//   ws://<worker>/luna-tunnel/<token>/client   → DO (control-side connect from anywhere)
//   GET  /luna-tunnel/<token>/status           → JSON status
//   POST /luna-tunnel/<token>/request          → one-shot RPC
//
// Auth: token in URL path. The token is generated locally by the user; the
// worker holds the *expected* token as a secret `LUNA_TUNNEL_TOKEN`. We
// compare with constant-time equality.

import type { Env } from '../worker';
import { LunaTunnelDO } from './do';

const PREFIX = '/luna-tunnel';

export async function handleLunaTunnel(request: Request, env: any, ctx: ExecutionContext): Promise<Response> {
	const url = new URL(request.url);
	const parts = url.pathname.split('/').filter(Boolean);
	// parts: ['luna-tunnel', '<token>', '<action>?']
	if (parts.length < 2) {
		return Response.json({ error: 'token required' }, { status: 400 });
	}
	const token = parts[1];

	// Token check
	const expected = (env as any).LUNA_TUNNEL_TOKEN as string | undefined;
	if (!expected) {
		return Response.json({ error: 'tunnel not configured (LUNA_TUNNEL_TOKEN missing)' }, { status: 503 });
	}
	if (!constantTimeEq(token, expected)) {
		return new Response('forbidden', { status: 403 });
	}

	// Route to DO. Singleton per token → no suffix.
	const id = env.LUNA_TUNNEL_DO.idFromName(token);
	const stub = env.LUNA_TUNNEL_DO.get(id);
	return stub.fetch(request, { cf: { websocket: true } as any });
}

function constantTimeEq(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let r = 0;
	for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
	return r === 0;
}
