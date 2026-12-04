
import { createServer } from "node:http";
import { resolve } from "node:path";
import { Readable } from "node:stream";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { logging, server as wisp } from "@mercuryworkshop/wisp-js/server";
import { BLOX_PREFIX, createBloxHandler } from "./server/blox";

const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || "0.0.0.0";

const PASSWORD = process.env.BLOX_PASSWORD;
const ACCESS_PATH = process.env.BLOX_ACCESS_PATH;
const SESSION_SECRET = process.env.BLOX_SESSION_SECRET;

if (!PASSWORD || !ACCESS_PATH || !SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error("Missing BLOX_PASSWORD, BLOX_ACCESS_PATH, or valid BLOX_SESSION_SECRET");
}

if (!/^\/[A-Za-z0-9_-]{16,128}$/.test(ACCESS_PATH)) {
  throw new Error("BLOX_ACCESS_PATH must be a private path containing 16-128 letters, numbers, underscores or hyphens");
}

const COOKIE = "blox_session";
const SESSION_SECONDS = 12 * 60 * 60;

function signature(expiry: string) {
  return createHmac("sha256", SESSION_SECRET!)
    .update(expiry)
    .digest("base64url");
}

function validSession(cookieHeader?: string) {
  const cookies = Object.fromEntries(
    (cookieHeader ?? "").split(";").map(part => {
      const index = part.indexOf("=");
      return index < 0 ? ["", ""] : [
        part.slice(0, index).trim(),
        part.slice(index + 1).trim()
      ];
    })
  );

  const value = cookies[COOKIE];
  if (!value) return false;

  const [expiry, supplied] = value.split(".");
  if (!expiry || !supplied || !/^\d+$/.test(expiry)) return false;
  if (Number(expiry) < Math.floor(Date.now() / 1000)) return false;

  const expected = signature(expiry);
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  return a.length === b.length && timingSafeEqual(a, b);
}

function noIndex(headers: Record<string, string> = {}) {
  return {
    ...headers,
    "X-Robots-Tag": "noindex, nofollow, noarchive"
  };
}

function loginPage(error = "") {
  return new Response(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Private Webblox</title>
<style>
body{background:#111;color:white;font:16px Arial;display:grid;place-items:center;min-height:90vh;margin:0}
main{width:min(340px,85vw);background:#202020;padding:28px;border-radius:16px}
input,button{box-sizing:border-box;width:100%;padding:13px;border-radius:8px;margin-top:12px}
input{background:#333;color:white;border:1px solid #555}
button{background:#fff;color:#111;border:0;font-weight:bold;cursor:pointer}
.error{color:#ff7777}
</style>
</head>
<body>
<main>
<h2>Private Webblox</h2>
<p>Enter your access password to continue.</p>
${error ? '<p class="error">Incorrect password. Try again.</p>' : ''}
<form method="POST">
<input name="password" type="password" placeholder="Password" required autofocus>
<button type="submit">Unlock Webblox</button>
</form>
</main>
</body>
</html>`, {
  status: 200,
  headers: noIndex({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store"
  })
});
}

async function readForm(req: import("node:http").IncomingMessage) {
  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of req) {
    const data = Buffer.from(chunk);
    size += data.length;
    if (size > 4096) throw new Error("Request too large");
    chunks.push(data);
  }

  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

function redirect(location: string, cookie?: string) {
  const headers: Record<string, string> = {
    Location: location,
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow"
  };
  if (cookie) headers["Set-Cookie"] = cookie;

  return new Response(null, { status: 303, headers });
}

function passwordMatches(input: string) {
  const a = createHash("sha256").update(input).digest();
  const b = createHash("sha256").update(PASSWORD!).digest();
  return timingSafeEqual(a, b);
}

wisp.options.hostname_whitelist = [
  /(^|\.)(roblox\.com|rbxcdn\.com|robloxlabs\.com)$/i
];
wisp.options.port_whitelist = [443];
logging.set_level(logging.WARN);

const handleBlox = createBloxHandler({
  host: resolve(import.meta.dir, "webblox"),
  engine: resolve(import.meta.dir, "vendor", "webblox", "engine"),
  epoxy: Bun.resolveSync("@mercuryworkshop/epoxy-transport", import.meta.dir),
});

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const path = url.pathname;
    const authenticated = validSession(req.headers.cookie);

    let response: Response;

    if (path === ACCESS_PATH) {
      if (authenticated) {
        response = redirect(BLOX_PREFIX);
      } else if (req.method === "GET") {
        response = loginPage();
      } else if (req.method === "POST") {
        const form = await readForm(req);
        const password = form.get("password") ?? "";

        if (!passwordMatches(password)) {
          response = loginPage("incorrect");
        } else {
          const expiry = String(Math.floor(Date.now() / 1000) + SESSION_SECONDS);
          const value = `${expiry}.${signature(expiry)}`;
          response = redirect(BLOX_PREFIX,
            `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`
          );
        }
      } else {
        response = new Response("Method not allowed", { status: 405 });
      }
    } else if (path === "/" || path === BLOX_PREFIX.slice(0, -1) || path.startsWith(BLOX_PREFIX)) {
      if (!authenticated) {
        response = new Response("Not found", {
          status: 404,
          headers: noIndex({ "Cache-Control": "no-store" })
        });
      } else if (path === "/" || path === BLOX_PREFIX.slice(0, -1)) {
        response = new Response(null, {
          status: 308,
          headers: noIndex({ Location: `${BLOX_PREFIX}${url.search}` })
        });
      } else {
        const headers = new Headers();
        for (const [name, value] of Object.entries(req.headers)) {
          if (typeof value === "string") headers.set(name, value);
        }

        const abort = new AbortController();
        res.on("close", () => abort.abort());

        response = await handleBlox(
          new Request(url, {
            method: req.method,
            headers,
            signal: abort.signal
          }),
          path
        );
      }
    } else {
      response = new Response("Not found", { status: 404 });
    }

    response.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");

    res.writeHead(response.status, Object.fromEntries(response.headers));
    if (response.body) {
      Readable.fromWeb(response.body as never).pipe(res);
    } else {
      res.end();
    }
  } catch (error) {
    console.error("[webblox]", error);
    if (!res.headersSent) res.writeHead(500);
    res.end("Internal server error");
  }
});

server.on("upgrade", (req, socket, head) => {
  let path: string;

  try {
    path = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`).pathname;
  } catch {
    socket.destroy();
    return;
  }

  if (path === "/wisp/" && validSession(req.headers.cookie)) {
    wisp.routeRequest(req, socket, head);
  } else {
    socket.destroy();
  }
});

server.listen(PORT, HOST, () => {
  console.log("[webblox] Private server ready");
});


// dasdadsd