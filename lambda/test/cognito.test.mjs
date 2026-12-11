import { test } from "node:test";
import assert from "node:assert/strict";
import {
  callbackEvent,
  claims,
  config,
  cookieValue,
  HOST,
  location,
  makeEvent,
  makeHandler,
  makeKeyPair,
  signJwt,
  tokenRoute,
} from "./helpers.mjs";

const kp = makeKeyPair();
const overrides = {
  provider: "cognito",
  identity_provider: "Okta",
  authorize_endpoint: "https://auth.example.com/oauth2/authorize",
  logout_endpoint: "https://auth.example.com/logout",
};

test("login goes to the pool's authorize endpoint and straight on to its identity provider", async () => {
  const { handler } = makeHandler({ overrides });
  const url = new URL(location(await handler(makeEvent())));
  assert.equal(`${url.origin}${url.pathname}`, overrides.authorize_endpoint);
  assert.equal(url.searchParams.get("identity_provider"), "Okta");
  assert.equal(url.searchParams.get("redirect_uri"), `https://${HOST}/_auth/callback`);
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
});

test("login without an identity provider leaves the choice to the pool", async () => {
  const { handler } = makeHandler({ overrides: { ...overrides, identity_provider: null } });
  const url = new URL(location(await handler(makeEvent())));
  assert.equal(url.searchParams.has("identity_provider"), false);
});

test("callback accepts the pool's ID token and sets the session", async () => {
  const idToken = signJwt(kp.privateKey, claims({ nonce: "nonce1" }));
  const { handler } = makeHandler({ jwk: kp.jwk, routes: tokenRoute(idToken), overrides });
  const res = await handler(callbackEvent());
  assert.equal(res.statusCode, 302);
  assert.ok(cookieValue(res, config.session_cookie));
});

test("logout signs out of the pool with the client id and returns to the host", async () => {
  const { handler } = makeHandler({ overrides });
  const token = signJwt(kp.privateKey, claims());
  const res = await handler(makeEvent({ path: config.logout_path, cookies: [`${config.id_token_cookie}=${token}`] }));
  assert.equal(res.statusCode, 302);
  const url = new URL(location(res));
  assert.equal(`${url.origin}${url.pathname}`, overrides.logout_endpoint);
  assert.equal(url.searchParams.get("client_id"), config.client_id);
  assert.equal(url.searchParams.get("logout_uri"), `https://${HOST}/`);
  assert.equal(url.searchParams.has("id_token_hint"), false);
  assert.equal(cookieValue(res, config.session_cookie), "");
});

test("logout without an ID token still signs out of the pool", async () => {
  const { handler } = makeHandler({ overrides });
  const url = new URL(location(await handler(makeEvent({ path: config.logout_path }))));
  assert.equal(`${url.origin}${url.pathname}`, overrides.logout_endpoint);
});
