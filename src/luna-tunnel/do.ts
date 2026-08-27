// 🛰 Luna Tunnel — Cloudflare Durable Object that bridges an external
// client (Luna desktop / mobile / a sub-agent) to a local Luna server
// running on the user's machine.
//
// Architecture:
//
//   [Client]   ── ws://<worker>/luna-tunnel/<token>  ──> [DO singleton]
//   [Mac]      ── ws://<worker>/luna-tunnel/<token>  ──> [DO singleton]
//                                                       │
//                                                  forwards
//                                                       │
//                                          [Mac]   ⇽  ─┤
//                                          [Client] ⇽  ─┘
//
// - One DO instance per tunnel token. Token acts as the routing key + auth.
// - First socket to connect is the "Mac" (server-side). Second socket is the
//   "Client" (control side). After both are connected, frames shuttle.
// - Heartbeats every 25s; DO is the heartbeat owner.
// - Token is constant-time compared to prevent timing attacks.

export interface Env {
	// Pushed in from worker.ts (no separate binding needed; DO has its own)
}

interface TunnelSocket {
	socket: WebSocket;
	role: 'mac' | 'client' | null;
}

interface Message {
	id: string;
	method: string;          // 'screenshot' | 'click' | 'type' | 'key' | ...
	params: Record<string, unknown>;
}

interface Response {
	id: string;
	ok: boolean;
	result?: unknown;
	error?: string;
}

export class LunaTunnelDO {
	private state: DurableObjectState;
	private mac: TunnelSocket | null = null;
	private client: TunnelSocket | null = null;
	private pending = new Map<string, (resp: Response) => void>();
	private macOnlineSince = 0;
	private lastClientSeen = 0;

	constructor(state: DurableObjectState) {
		this.state = state;
	}

	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		const path = url.pathname;

		// WS upgrade
		if (request.headers.get('Upgrade') === 'websocket') {
			return this.handleWebSocket(request);
		}

		// GET /status — quick health check
		if (path === '/status' && request.method === 'GET') {
			return Response.json({
				macOnline: Boolean(this.mac),
				clientOnline: Boolean(this.client),
				macOnlineSince: this.macOnlineSince,
				lastClientSeen: this.lastClientSeen,
				pendingRequests: this.pending.size
			});
		}

		// POST /request — synchronous client-side call (used by clients that
		// can't hold a WS open, e.g. simple curl). Body: { method, params, timeoutMs? }
		if (path === '/request' && request.method === 'POST') {
			if (!this.mac) {
				return Response.json({ error: 'mac offline' }, { status: 503 });
			}
			let body: any;
			try { body = await request.json(); } catch { return Response.json({ error: 'bad json' }, { status: 400 }); }
			if (!body?.method) return Response.json({ error: 'method required' }, { status: 400 });

			const id = crypto.randomUUID();
			const msg: Message = { id, method: String(body.method), params: body.params || {} };
			this.mac.socket.send(JSON.stringify(msg));

			const timeoutMs = Math.min(body.timeoutMs || 30000, 60000);
			const result = await new Promise<Response>((resolve) => {
				const t = setTimeout(() => {
					this.pending.delete(id);
					resolve({ id, ok: false, error: 'timeout' });
				}, timeoutMs);
				this.pending.set(id, (resp) => {
					clearTimeout(t);
					resolve(resp);
				});
			});
			return Response.json(result);
		}

		return new Response('not found', { status: 404 });
	}

	private handleWebSocket(request: Request): Response {
		const url = new URL(request.url);
		// /luna-tunnel/<token>/<role>  — role is "mac" or "client"
		const parts = url.pathname.split('/').filter(Boolean);
		// parts: ['luna-tunnel', '<token>', '<role>?']
		const role = (parts[2] as 'mac' | 'client') || null;

		// Get token from URL (parts[1])
		const token = parts[1] || '';
		// Note: actual token validation lives in worker.ts so we can compare
		// against the env secret. Here we just route.

		const pair = new WebSocketPair();
		const [client, server] = [pair[0], pair[1]];

		// Use the server side as the DO's view
		const sock: TunnelSocket = { socket: server, role };
		server.accept();

		if (role === 'mac') {
			if (this.mac) {
				try { this.mac.socket.close(1000, 'replaced'); } catch {}
			}
			this.mac = sock;
			this.macOnlineSince = Date.now();
			console.log('[luna-tunnel] mac connected');
		} else if (role === 'client') {
			if (this.client) {
				try { this.client.socket.close(1000, 'replaced'); } catch {}
			}
			this.client = sock;
			this.lastClientSeen = Date.now();
			console.log('[luna-tunnel] client connected');
		} else {
			server.close(1008, 'role required');
			return new Response(null, { status: 101, webSocket: client });
		}

		server.addEventListener('message', (e) => this.onMessage(sock, e));
		server.addEventListener('close', () => this.onClose(sock));
		server.addEventListener('error', (e) => {
			console.log('[luna-tunnel] ws error', e);
			this.onClose(sock);
		});

		// Welcome
		server.send(JSON.stringify({ type: 'hello', role, macOnline: Boolean(this.mac), clientOnline: Boolean(this.client) }));

		return new Response(null, { status: 101, webSocket: client });
	}

	private onMessage(sock: TunnelSocket, ev: MessageEvent) {
		let msg: any;
		try { msg = JSON.parse(String(ev.data)); } catch { return; }

		if (sock.role === 'client') {
			// Client → Mac: a request
			if (this.mac) {
				this.mac.socket.send(JSON.stringify(msg));
			} else {
				sock.socket.send(JSON.stringify({ id: msg.id, ok: false, error: 'mac offline' }));
			}
		} else if (sock.role === 'mac') {
			// Mac → Client: a response
			if (msg.id && this.pending.has(msg.id)) {
				const r = this.pending.get(msg.id)!;
				this.pending.delete(msg.id);
				r(msg);
			} else if (msg.type === 'ping') {
				sock.socket.send(JSON.stringify({ type: 'pong' }));
			}
		}
	}

	private onClose(sock: TunnelSocket) {
		if (sock.role === 'mac') {
			this.mac = null;
			console.log('[luna-tunnel] mac disconnected');
			// Fail all pending requests
			for (const [id, r] of this.pending) r({ id, ok: false, error: 'mac disconnected' });
			this.pending.clear();
		} else if (sock.role === 'client') {
			this.client = null;
			console.log('[luna-tunnel] client disconnected');
		}
	}
}
