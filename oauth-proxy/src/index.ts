interface Env {
  GITHUB_OAUTH_ID: string;
  GITHUB_OAUTH_SECRET: string;
  GITHUB_REPO_PRIVATE?: string;
}

function randomHex(bytes: number): string {
  const values = new Uint8Array(bytes);
  crypto.getRandomValues(values);
  return Array.from(values, (value) => value.toString(16).padStart(2, "0")).join("");
}

function htmlResponse(status: string, token = ""): Response {
  const payload = JSON.stringify({ token }).replace(/</g, "\\u003c");
  return new Response(`<!doctype html>
<html><head><meta charset="utf-8"><title>Decap CMS authorisation</title></head>
<body><p>Authorising Decap CMS…</p>
<script>
  if (window.opener) {
    window.opener.postMessage("authorization:github:${status}:${payload}", "*");
  }
  window.close();
</script></body></html>`, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/") {
      return new Response("Azulejo Heritage Lab — Decap OAuth proxy", {
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    if (url.pathname === "/auth") {
      if (url.searchParams.get("provider") !== "github") {
        return new Response("Invalid provider", { status: 400 });
      }
      if (!env.GITHUB_OAUTH_ID || !env.GITHUB_OAUTH_SECRET) {
        return new Response("OAuth secrets are not configured", { status: 503 });
      }
      const isPrivate = env.GITHUB_REPO_PRIVATE === "1";
      const scope = isPrivate ? "repo,user" : "public_repo,user";
      const callback = `https://${url.hostname}/callback?provider=github`;
      const state = randomHex(16);
      const target = new URL("https://github.com/login/oauth/authorize");
      target.searchParams.set("client_id", env.GITHUB_OAUTH_ID);
      target.searchParams.set("redirect_uri", callback);
      target.searchParams.set("scope", scope);
      target.searchParams.set("state", state);
      const headers = new Headers({ Location: target.toString(), "Cache-Control": "no-store" });
      headers.append("Set-Cookie", `decap_oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/callback; Max-Age=600`);
      return new Response(null, { status: 302, headers });
    }

    if (url.pathname === "/callback") {
      if (url.searchParams.get("provider") !== "github") {
        return new Response("Invalid provider", { status: 400 });
      }
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const cookie = request.headers.get("Cookie") ?? "";
      const storedState = cookie.match(/(?:^|;\s*)decap_oauth_state=([^;]+)/)?.[1];
      const storedState = cookie.match(/(?:^|;\s*)decap_oauth_state=([^;]+)/)?.[1];
        return new Response("OAuth state validation failed. Please close this window and try again.", { status: 400 });
      }
      const callback = `https://${url.hostname}/callback?provider=github`;
      const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: env.GITHUB_OAUTH_ID,
          client_secret: env.GITHUB_OAUTH_SECRET,
          code,
          redirect_uri: callback,
        }),
      });
      const result = await tokenResponse.json() as { access_token?: string; error?: string };
      if (!tokenResponse.ok || !result.access_token) {
        return htmlResponse("error");
      }
      const response = htmlResponse("success", result.access_token);
      const headers = new Headers(response.headers);
      headers.append("Set-Cookie", "decap_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/callback; Max-Age=0");
      return new Response(response.body, { status: response.status, headers });
    }

    return new Response("Not found", { status: 404 });
  },
};
